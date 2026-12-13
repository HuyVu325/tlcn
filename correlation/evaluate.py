#!/usr/bin/env python3
"""Đánh giá Snort, ML và Hybrid bằng ground-truth của testbed.

Đơn vị đếm là Ô = (IP, phút UTC). Một IP trong một phút được chấm một lần, dù hệ thống
báo 1 hay 1.000 alert, nên Snort (ít alert nhờ event_filter) và ML (nhiều alert theo
flow) được so công bằng.

    ground-truth (CSV)                         alert (Elasticsearch)
    attack_logs/attack_*.csv  -> ô TẤN CÔNG    ids-alerts-*     -> Snort báo ô nào
    benign_logs/benign_*.csv  -> ô BÌNH THƯỜNG ids-ml-alerts-*  -> ML báo ô nào
                      \\                           /
                       chấm từng ô: TP / FP / FN / TN
                                     |
                Precision, Recall, F1, FPR cho từng hệ thống

Các hệ thống được chấm:
    Snort       ô có alert Snort
    ML          ô có alert ML (flow hoặc cửa sổ)
    ML-flow     chỉ detector theo flow
    ML-window   chỉ detector theo cửa sổ 60 s
    Hybrid-AND  cả Snort và ML cùng báo ô đó   (= Confirmed)
    Hybrid-OR   Snort hoặc ML báo ô đó         (= Confirmed + Signature-only + Anomaly-only)

Quy ước (ghi rõ trong báo cáo):
    * Chỉ chấm các ô có trong ground-truth. IP khác (gateway, mDNS, ...) không được chấm
      vì không biết chắc là bình thường.
    * Một hoạt động kéo dài qua ranh giới phút thì mọi phút nó chạm tới đều được tính.
    * Một ô vừa có tấn công vừa có hoạt động bình thường thì tính là tấn công.
    * Alert ML có nguồn là Victim (Victim trả lời Hacker) được đảo chiều như correlation.

Cách chạy (trên IDS, sau khi lấy file CSV từ máy Hacker và Client về):
    python3 evaluate.py --config config.json \\
        --attack-logs attack_logs/ --benign-logs benign_logs/
    # tuỳ chọn: --since/--until (mặc định: theo thời gian trong ground-truth)
    #           --json-out ketqua.json  --cells-csv o.csv  (để vẽ biểu đồ)
"""

from __future__ import annotations

import argparse
import csv
import datetime as dt
import json
import logging
import math
import statistics
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

from config import load_config
from es_client import ElasticClient
from models import iso, parse_time
from normalize import Network, from_ml, from_snort, parse_networks

log = logging.getLogger("evaluate")

ATTACK = "attack"
BENIGN = "benign"
SYSTEMS = ["Snort", "ML", "ML-flow", "ML-window", "Hybrid-AND", "Hybrid-OR"]
MINUTE = dt.timedelta(minutes=1)

Cell = tuple[str, dt.datetime]   # (IP, đầu phút UTC)


# ---------------------------------------------------------------------------
# Thời gian -> phút
# ---------------------------------------------------------------------------

def minute_of(t: dt.datetime) -> dt.datetime:
    return t.replace(second=0, microsecond=0)


def minutes_covered(start: dt.datetime, end: dt.datetime) -> list[dt.datetime]:
    """Các phút mà khoảng [start, end] chạm tới.

    end được coi là mốc KẾT THÚC: cửa sổ ML 09:27:00 -> 09:28:00 chỉ thuộc phút 09:27,
    không lan sang 09:28.
    """
    first = minute_of(start)
    last = minute_of(max(start, end - dt.timedelta(microseconds=1)))
    minutes = []
    m = first
    while m <= last:
        minutes.append(m)
        m += MINUTE
    return minutes


# ---------------------------------------------------------------------------
# Bước 1: ground-truth -> nhãn từng ô
# ---------------------------------------------------------------------------

@dataclass
class Truth:
    """Nhãn thật của một ô."""
    label: str                                         # ATTACK hoặc BENIGN
    categories: set[str] = field(default_factory=set)  # ddos, port-scan, brute-force
    activities: set[str] = field(default_factory=set)  # syn_flood, ssh_brute, browse, ...


def read_ground_truth(paths: Iterable[str]) -> list[dict[str, str]]:
    """Đọc mọi file CSV ground-truth (đường dẫn file hoặc thư mục)."""
    rows: list[dict[str, str]] = []
    for raw in paths:
        path = Path(raw)
        files = sorted(path.glob("*.csv")) if path.is_dir() else [path]
        for f in files:
            with f.open(newline="", encoding="utf-8") as fh:
                for row in csv.DictReader(fh):
                    row["_file"] = f.name
                    rows.append(row)
    return rows


def build_truth(
    rows: Iterable[dict[str, str]],
    since: dt.datetime | None = None,
    until: dt.datetime | None = None,
) -> dict[Cell, Truth]:
    """Mỗi dòng CSV (một hoạt động) -> đánh nhãn các ô (IP, phút) mà nó chạm tới."""
    truth: dict[Cell, Truth] = {}
    for row in rows:
        start, end = parse_time(row["start_utc"]), parse_time(row["end_utc"])
        if since and end < since or until and start >= until:
            continue
        is_attack = row["label"] != BENIGN
        for minute in minutes_covered(start, end):
            cell = (row["client_ip"], minute)
            current = truth.get(cell)
            if current is None:
                current = truth[cell] = Truth(ATTACK if is_attack else BENIGN)
            elif is_attack and current.label == BENIGN:
                # ô vừa có tấn công vừa có hoạt động bình thường -> tính là tấn công
                current.label = ATTACK
                current.activities.clear()
            if is_attack:
                current.categories.add(row["label"])
                current.activities.add(row["activity"])
            elif current.label == BENIGN:
                current.activities.add(row["activity"])
    return truth


# ---------------------------------------------------------------------------
# Bước 2: alert -> ô mà mỗi hệ thống báo
# ---------------------------------------------------------------------------

@dataclass
class Detection:
    """Những gì một hệ thống thấy ở một ô (để giải thích FP/FN)."""
    snort_rules: set[str] = field(default_factory=set)    # "1:1000001"
    snort_categories: set[str] = field(default_factory=set)
    ml_detectors: set[str] = field(default_factory=set)


def build_detections(
    snort_docs: Iterable[tuple[str, dict[str, Any]]],
    ml_docs: Iterable[tuple[str, dict[str, Any]]],
    home_net: list[Network],
) -> dict[Cell, Detection]:
    """Gom alert của hai nhánh theo ô (IP kẻ tấn công, phút)."""
    cells: dict[Cell, Detection] = {}

    for doc_id, doc in snort_docs:
        try:
            alert = from_snort(doc_id, doc)
        except (KeyError, ValueError) as exc:
            log.warning("bỏ qua alert Snort %s: %s", doc_id, exc)
            continue
        d = cells.setdefault((alert.attacker_ip, minute_of(alert.start)), Detection())
        if alert.detector:
            d.snort_rules.add(alert.detector)
        d.snort_categories.add(alert.category or "unknown")

    for doc_id, doc in ml_docs:
        try:
            alert = from_ml(doc_id, doc, home_net)
        except (KeyError, ValueError) as exc:
            log.warning("bỏ qua alert ML %s: %s", doc_id, exc)
            continue
        for minute in minutes_covered(alert.start, alert.end):
            d = cells.setdefault((alert.attacker_ip, minute), Detection())
            d.ml_detectors.add(alert.detector or "unknown")
    return cells


def is_window_detector(name: str) -> bool:
    return name.startswith("isolation_forest_window")


def system_flags(d: Detection | None) -> dict[str, bool]:
    """Hệ thống nào báo ô này."""
    if d is None:
        return {s: False for s in SYSTEMS}
    snort = bool(d.snort_rules or d.snort_categories)
    ml_window = any(is_window_detector(x) for x in d.ml_detectors)
    ml_flow = any(not is_window_detector(x) for x in d.ml_detectors)
    ml = ml_window or ml_flow
    return {
        "Snort": snort,
        "ML": ml,
        "ML-flow": ml_flow,
        "ML-window": ml_window,
        "Hybrid-AND": snort and ml,
        "Hybrid-OR": snort or ml,
    }


# ---------------------------------------------------------------------------
# Bước 3: chấm điểm
# ---------------------------------------------------------------------------

@dataclass
class Score:
    tp: int = 0
    fp: int = 0
    fn: int = 0
    tn: int = 0

    @property
    def precision(self) -> float | None:
        return ratio(self.tp, self.tp + self.fp)

    @property
    def recall(self) -> float | None:
        return ratio(self.tp, self.tp + self.fn)

    @property
    def f1(self) -> float | None:
        p, r = self.precision, self.recall
        if p is None or r is None or p + r == 0:
            return None
        return 2 * p * r / (p + r)

    @property
    def fpr(self) -> float | None:
        return ratio(self.fp, self.fp + self.tn)

    @property
    def fpr_upper95(self) -> float | None:
        """Cận trên 95% của FPR (Wilson) — cho biết FPR thật có thể cao tới đâu."""
        return wilson_upper(self.fp, self.fp + self.tn)

    def as_dict(self) -> dict[str, Any]:
        return {"tp": self.tp, "fp": self.fp, "fn": self.fn, "tn": self.tn,
                "precision": self.precision, "recall": self.recall, "f1": self.f1,
                "fpr": self.fpr, "fpr_upper95": self.fpr_upper95}


def ratio(a: int, b: int) -> float | None:
    return a / b if b else None


def wilson_upper(k: int, n: int, z: float = 1.96) -> float | None:
    if n == 0:
        return None
    p = k / n
    centre = p + z * z / (2 * n)
    margin = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return min(1.0, (centre + margin) / (1 + z * z / n))


@dataclass
class Result:
    scores: dict[str, Score]
    # Recall theo loại tấn công / từng bước: {nhóm: {hệ thống: (bắt được, tổng)}}
    by_category: dict[str, dict[str, tuple[int, int]]]
    by_activity: dict[str, dict[str, tuple[int, int]]]
    false_positives: list[dict[str, Any]]
    missed: list[dict[str, Any]]
    cells: list[dict[str, Any]]
    attack_cells: int
    benign_cells: int


def evaluate(truth: dict[Cell, Truth], detections: dict[Cell, Detection]) -> Result:
    scores = {s: Score() for s in SYSTEMS}
    by_category: dict[str, dict[str, list[int]]] = {}
    by_activity: dict[str, dict[str, list[int]]] = {}
    false_positives, missed, cells = [], [], []

    for cell in sorted(truth, key=lambda c: (c[1], c[0])):
        t = truth[cell]
        d = detections.get(cell)
        flags = system_flags(d)
        ip, minute = cell

        for system, flagged in flags.items():
            s = scores[system]
            if t.label == ATTACK:
                if flagged:
                    s.tp += 1
                else:
                    s.fn += 1
            elif flagged:
                s.fp += 1
            else:
                s.tn += 1

        if t.label == ATTACK:
            for group, keys in ((by_category, t.categories), (by_activity, t.activities)):
                for key in keys:
                    row = group.setdefault(key, {s: [0, 0] for s in SYSTEMS})
                    for system, flagged in flags.items():
                        row[system][1] += 1
                        row[system][0] += int(flagged)
            if not flags["Hybrid-OR"]:
                missed.append({"ip": ip, "minute": iso(minute),
                               "categories": sorted(t.categories),
                               "activities": sorted(t.activities)})
        elif flags["Hybrid-OR"]:
            false_positives.append({
                "ip": ip, "minute": iso(minute),
                "systems": [s for s in ("Snort", "ML") if flags[s]],
                "snort_rules": sorted(d.snort_rules) if d else [],
                "ml_detectors": sorted(d.ml_detectors) if d else [],
                "activities": sorted(t.activities),
            })

        cells.append({"ip": ip, "minute": iso(minute), "truth": t.label,
                      "categories": "|".join(sorted(t.categories)),
                      "activities": "|".join(sorted(t.activities)),
                      **{s: int(f) for s, f in flags.items()}})

    def freeze(group: dict[str, dict[str, list[int]]]) -> dict[str, dict[str, tuple[int, int]]]:
        return {k: {s: (v[0], v[1]) for s, v in row.items()} for k, row in sorted(group.items())}

    return Result(
        scores=scores,
        by_category=freeze(by_category),
        by_activity=freeze(by_activity),
        false_positives=false_positives,
        missed=missed,
        cells=cells,
        attack_cells=sum(1 for t in truth.values() if t.label == ATTACK),
        benign_cells=sum(1 for t in truth.values() if t.label == BENIGN),
    )


def fpr_reduction(base: Score, new: Score) -> float | None:
    """FPR giảm bao nhiêu % so với base (mục tiêu đề cương: >= 20%)."""
    if base.fpr in (None, 0) or new.fpr is None:
        return None
    return (base.fpr - new.fpr) / base.fpr


def ml_latency(ml_docs: Iterable[tuple[str, dict[str, Any]]]) -> dict[str, dict[str, float]]:
    """Độ trễ của ML = lúc alert được ghi - lúc flow/cửa sổ kết thúc (để chọn grace period)."""
    delays: dict[str, list[float]] = {"flow": [], "window": []}
    for _, doc in ml_docs:
        try:
            written = parse_time(doc["@timestamp"])
            ended = parse_time(doc.get("flow_end_time") or doc["flow_start_time"])
        except (KeyError, ValueError):
            continue
        kind = "window" if is_window_detector(doc.get("detector", "")) else "flow"
        delays[kind].append((written - ended).total_seconds())
    out = {}
    for kind, values in delays.items():
        if values:
            values.sort()
            out[kind] = {"n": len(values), "median": statistics.median(values),
                         "p95": values[max(0, math.ceil(0.95 * len(values)) - 1)],
                         "max": values[-1]}
    return out


# ---------------------------------------------------------------------------
# In kết quả
# ---------------------------------------------------------------------------

def pct(x: float | None) -> str:
    return "  -  " if x is None else f"{100 * x:5.1f}%"


def print_report(result: Result, latency: dict[str, dict[str, float]],
                 since: dt.datetime, until: dt.datetime) -> None:
    print(f"Khoảng đánh giá: {iso(since)} -> {iso(until)}")
    print(f"Số ô: {result.attack_cells} ô tấn công, {result.benign_cells} ô bình thường "
          f"(ô = IP x phút)\n")

    print("== Bảng 1. Tổng thể ==")
    print(f"{'':12}{'TP':>5}{'FP':>5}{'FN':>5}{'TN':>6}  {'Precision':>9} {'Recall':>7} "
          f"{'F1':>6} {'FPR':>7} {'FPR≤(95%)':>10}")
    for system in SYSTEMS:
        s = result.scores[system]
        f1 = "  -  " if s.f1 is None else f"{s.f1:.3f}"
        print(f"{system:12}{s.tp:5}{s.fp:5}{s.fn:5}{s.tn:6}  {pct(s.precision):>9} "
              f"{pct(s.recall):>7} {f1:>6} {pct(s.fpr):>7} {pct(s.fpr_upper95):>10}")

    print()
    for base in ("ML", "Snort"):
        red = fpr_reduction(result.scores[base], result.scores["Hybrid-AND"])
        if red is None:
            print(f"FPR giảm ({base} -> Hybrid-AND): không tính được "
                  f"(FPR của {base} = 0 hoặc không có ô bình thường)")
        else:
            verdict = "ĐẠT" if red >= 0.20 else "CHƯA ĐẠT"
            print(f"FPR giảm ({base} -> Hybrid-AND): {100 * red:.1f}%  "
                  f"-> {verdict} mục tiêu >= 20%")

    for title, group in (("Bảng 2. Recall theo loại tấn công", result.by_category),
                         ("Bảng 3. Recall theo từng bước tấn công", result.by_activity)):
        print(f"\n== {title} (số ô bắt được / tổng) ==")
        shown = ["Snort", "ML", "ML-flow", "ML-window", "Hybrid-AND", "Hybrid-OR"]
        width = max([20] + [len(k) + 2 for k in group])
        print(f"{'':{width}}" + "".join(f"{s:>12}" for s in shown))
        for key, row in group.items():
            print(f"{key:{width}}" + "".join(f"{row[s][0]:>8}/{row[s][1]:<3}" for s in shown))

    print(f"\n== Bảng 4. Ô bình thường bị báo nhầm ({len(result.false_positives)}) ==")
    for fp in result.false_positives:
        print(f"  {fp['minute'][11:16]}  {fp['ip']:16} {'+'.join(fp['systems']):10} "
              f"snort={','.join(fp['snort_rules']) or '-'}  "
              f"ml={','.join(fp['ml_detectors']) or '-'}  hoạt động={','.join(fp['activities'])}")

    print(f"\n== Bảng 5. Ô tấn công cả hai nhánh đều bỏ sót ({len(result.missed)}) ==")
    for m in result.missed:
        print(f"  {m['minute'][11:16]}  {m['ip']:16} {','.join(m['categories'])}: "
              f"{','.join(m['activities'])}")

    print("\n== Độ trễ của ML (giây, từ lúc flow/cửa sổ kết thúc tới lúc ghi alert) ==")
    for kind, v in latency.items():
        print(f"  {kind:7} n={v['n']:<6} trung vị={v['median']:.0f}  P95={v['p95']:.0f}  "
              f"max={v['max']:.0f}")


# ---------------------------------------------------------------------------
# Chạy
# ---------------------------------------------------------------------------

SNORT_FIELDS = ["@timestamp", "attacker_ip", "target_ip", "src_ip", "dst_ip",
                "gid", "sid", "category", "msg"]
ML_FIELDS = ["@timestamp", "flow_start_time", "flow_end_time", "src_ip", "dst_ip",
             "detector", "anomaly_score"]


def time_range_of(rows: list[dict[str, str]]) -> tuple[dt.datetime, dt.datetime]:
    starts = [parse_time(r["start_utc"]) for r in rows]
    ends = [parse_time(r["end_utc"]) for r in rows]
    return minute_of(min(starts)), minute_of(max(ends)) + MINUTE


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Đánh giá Snort / ML / Hybrid theo ô (IP, phút)")
    parser.add_argument("--config", help="config.json của correlation (es_url, index, home_net)")
    parser.add_argument("--attack-logs", nargs="+", required=True,
                        help="file hoặc thư mục CSV của test_attacks.sh")
    parser.add_argument("--benign-logs", nargs="+", required=True,
                        help="file hoặc thư mục CSV của benign_traffic.sh")
    parser.add_argument("--since", help="chỉ đánh giá từ thời điểm này (ISO, có Z)")
    parser.add_argument("--until", help="chỉ đánh giá tới thời điểm này (ISO, có Z)")
    parser.add_argument("--json-out", help="ghi toàn bộ kết quả ra file JSON")
    parser.add_argument("--cells-csv", help="ghi kết quả từng ô ra CSV (để vẽ biểu đồ)")
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")

    cfg = load_config(args.config)
    rows = read_ground_truth(args.attack_logs) + read_ground_truth(args.benign_logs)
    if not rows:
        print("Không có dòng ground-truth nào", file=sys.stderr)
        return 1

    since, until = time_range_of(rows)
    if args.since:
        since = minute_of(parse_time(args.since))
    if args.until:
        until = parse_time(args.until)
    truth = build_truth(rows, since, until)

    # Đọc alert rộng hơn một chút để không hụt ở hai đầu khoảng đánh giá.
    es = ElasticClient(cfg["es_url"])
    snort_docs = es.scan_time_range(cfg["snort_index"], "@timestamp",
                                    since - MINUTE, until + MINUTE, SNORT_FIELDS)
    ml_docs = es.scan_time_range(cfg["ml_index"], "flow_start_time",
                                 since - 2 * MINUTE, until + MINUTE, ML_FIELDS)
    log.info("đọc %d alert Snort, %d alert ML, %d dòng ground-truth",
             len(snort_docs), len(ml_docs), len(rows))

    detections = build_detections(snort_docs, ml_docs, parse_networks(cfg["home_net"]))
    result = evaluate(truth, detections)
    latency = ml_latency(ml_docs)
    print_report(result, latency, since, until)

    if args.json_out:
        Path(args.json_out).write_text(json.dumps({
            "since": iso(since), "until": iso(until),
            "attack_cells": result.attack_cells, "benign_cells": result.benign_cells,
            "scores": {s: sc.as_dict() for s, sc in result.scores.items()},
            "fpr_reduction_ml_to_hybrid_and": fpr_reduction(result.scores["ML"],
                                                             result.scores["Hybrid-AND"]),
            "fpr_reduction_snort_to_hybrid_and": fpr_reduction(result.scores["Snort"],
                                                               result.scores["Hybrid-AND"]),
            "by_category": result.by_category, "by_activity": result.by_activity,
            "false_positives": result.false_positives, "missed": result.missed,
            "ml_latency_seconds": latency,
        }, ensure_ascii=False, indent=2), encoding="utf-8")
        print(f"\nĐã ghi {args.json_out}")
    if args.cells_csv:
        with open(args.cells_csv, "w", newline="", encoding="utf-8") as fh:
            writer = csv.DictWriter(fh, fieldnames=list(result.cells[0]) if result.cells else ["ip"])
            writer.writeheader()
            writer.writerows(result.cells)
        print(f"Đã ghi {args.cells_csv}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
