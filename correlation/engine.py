"""Lõi đối chiếu: alert gốc -> danh sách sự cố đã phân loại.

    alert gốc (Snort + ML)
        |  Bước 1. chuẩn hóa          normalize_all()
        v
    Alert chung
        |  Bước 2. lọc phạm vi        keep_in_scope()
        v
    Alert nhắm vào Victim
        |  Bước 3. ghép + gom sự cố   group_into_incidents()
        v
    Incident (đang mở hoặc đã xong)
        |  Bước 4. chốt sự cố         pick_finished()
        v
    Incident đã chốt -> Confirmed / Signature-only / Anomaly-only
"""

from __future__ import annotations

import bisect
import datetime as dt
import itertools
import logging
from dataclasses import asdict, dataclass
from typing import Any, Iterable

from models import ANOMALY_ONLY, CONFIRMED, SIGNATURE_ONLY, Alert, Incident, iso
from normalize import Network, from_ml, from_snort, ip_in, parse_networks

WORKER_VERSION = "1.1.0"

log = logging.getLogger("correlate")

# Alert gốc đọc từ Elasticsearch: cặp (_id, _source)
RawDoc = tuple[str, dict[str, Any]]


@dataclass
class Stats:
    """Thống kê một vòng đối chiếu, in ra log để biết worker đã làm gì."""

    snort_in: int = 0        # số alert Snort đọc vào
    ml_in: int = 0           # số alert ML đọc vào
    bad: int = 0             # alert sai định dạng, đã bỏ qua
    out_of_scope: int = 0    # alert không nhắm vào home_net, đã bỏ qua
    truncated: int = 0       # sự cố sát mép đầu khoảng đọc, đã xử lý ở vòng trước
    still_open: int = 0      # sự cố chưa qua grace period, chờ vòng sau
    finished: int = 0        # sự cố đã chốt
    confirmed: int = 0
    signature_only: int = 0
    anomaly_only: int = 0

    def as_dict(self) -> dict[str, int]:
        return asdict(self)


# ---------------------------------------------------------------------------
# Hàm chính
# ---------------------------------------------------------------------------

def correlate(
    snort_docs: Iterable[RawDoc],
    ml_docs: Iterable[RawDoc],
    cfg: dict[str, Any],
    now: dt.datetime,
    *,
    window_start: dt.datetime | None = None,
    finalize_all: bool = False,
) -> tuple[list[Incident], Stats]:
    """Chạy đủ 4 bước, trả về các sự cố đã chốt kèm thống kê.

    window_start: đầu khoảng thời gian đã đọc (chế độ chạy liên tục).
    finalize_all: True ở chế độ batch, khi mọi alert đã có đủ nên không cần chờ.
    """
    stats = Stats()
    home_net = parse_networks(cfg["home_net"])
    merge_gap = dt.timedelta(seconds=cfg["merge_gap_seconds"])
    grace_period = dt.timedelta(seconds=cfg["finalize_delay_seconds"])

    alerts = normalize_all(snort_docs, ml_docs, home_net, stats)

    if cfg["require_target_in_home_net"]:
        alerts = keep_in_scope(alerts, home_net, stats)

    tolerance = dt.timedelta(seconds=cfg["match_tolerance_seconds"])
    incidents = group_into_incidents(alerts, merge_gap, tolerance)

    finished = pick_finished(incidents, now, grace_period, merge_gap,
                             window_start, finalize_all, stats)

    statuses = [incident.status for incident in finished]
    stats.confirmed = statuses.count(CONFIRMED)
    stats.signature_only = statuses.count(SIGNATURE_ONLY)
    stats.anomaly_only = statuses.count(ANOMALY_ONLY)
    return finished, stats


# ---------------------------------------------------------------------------
# Bước 1: chuẩn hóa
# ---------------------------------------------------------------------------

def normalize_all(
    snort_docs: Iterable[RawDoc],
    ml_docs: Iterable[RawDoc],
    home_net: list[Network],
    stats: Stats,
) -> list[Alert]:
    """Chuyển mọi alert gốc thành Alert. Alert lỗi bị bỏ qua chứ không làm dừng worker."""
    alerts: list[Alert] = []

    for doc_id, doc in snort_docs:
        stats.snort_in += 1
        try:
            alerts.append(from_snort(doc_id, doc))
        except (KeyError, ValueError) as exc:
            stats.bad += 1
            log.warning("bỏ qua alert Snort %s: %s", doc_id, exc)

    for doc_id, doc in ml_docs:
        stats.ml_in += 1
        try:
            alerts.append(from_ml(doc_id, doc, home_net))
        except (KeyError, ValueError) as exc:
            stats.bad += 1
            log.warning("bỏ qua alert ML %s: %s", doc_id, exc)

    return alerts


# ---------------------------------------------------------------------------
# Bước 2: lọc phạm vi
# ---------------------------------------------------------------------------

def keep_in_scope(alerts: list[Alert], home_net: list[Network], stats: Stats) -> list[Alert]:
    """Chỉ giữ alert có target thuộc home_net (cùng phạm vi với HOME_NET của Snort)."""
    kept = [a for a in alerts if ip_in(a.target_ip, home_net)]
    stats.out_of_scope = len(alerts) - len(kept)
    return kept


# ---------------------------------------------------------------------------
# Bước 3: ghép hai nhánh và gom thành sự cố
# ---------------------------------------------------------------------------

def group_into_incidents(
    alerts: Iterable[Alert],
    merge_gap: dt.timedelta,
    tolerance: dt.timedelta,
) -> list[Incident]:
    """Ghép hai nhánh rồi gom alert thành sự cố.

    1. Với từng cặp (attacker, target), gắn nhãn cho mỗi alert:
         "both"  - alert đã ghép với alert của nhánh kia (xem _match_by_overlap);
         "snort" / "ml" - chưa ghép.
    2. Gom theo khóa (attacker, target, nhãn): xếp alert theo thời gian rồi duyệt lần lượt;
       alert bắt đầu trước khi sự cố hiện tại kết thúc + merge_gap thì vào cùng sự cố,
       ngược lại mở sự cố mới.

    Sự cố nhãn "both" là Confirmed, "snort" là Signature-only, "ml" là Anomaly-only.
    Hai alert chỉ nằm gần nhau (vd cách 20 s) không thành Confirmed, và phần tấn công chỉ
    ML thấy (vd slowloris chạy liền sau một đợt flood) thành sự cố Anomaly-only riêng.

    Ví dụ, merge_gap = 60 s, alert ML là cửa sổ [60, 120], Snort ở giây 70, 100 và 300:
        Snort 70, 100 + ML [60, 120]  -> Confirmed
        Snort 300                     -> Signature-only (không có alert ML nào chứa nó)
    """
    groups: dict[tuple[str, str, str], list[Alert]] = {}
    for (attacker, target), pair_alerts in group_by_pair(alerts).items():
        matched = _match_by_overlap(pair_alerts, tolerance)
        for alert in pair_alerts:
            label = "both" if alert in matched else alert.source
            groups.setdefault((attacker, target, label), []).append(alert)

    incidents: list[Incident] = []
    for group in groups.values():
        group.sort(key=lambda a: (a.start, a.end, a.source, a.alert_id))
        current = Incident.starting_with(group[0])
        for alert in group[1:]:
            if alert.start <= current.end + merge_gap:
                current.add(alert)
            else:
                incidents.append(current)
                current = Incident.starting_with(alert)
        incidents.append(current)

    incidents.sort(key=lambda i: (i.start, i.attacker_ip, i.target_ip))
    return incidents


def _match_by_overlap(alerts: list[Alert], tolerance: dt.timedelta) -> set[Alert]:
    """Trả về các alert (của một cặp IP) đã ghép được với alert của nhánh kia.

      * alert Snort đã ghép nếu thời điểm của nó nằm trong khoảng [start, end] của ít nhất
        một alert ML, nới mỗi bên thêm tolerance;
      * alert ML đã ghép nếu trong khoảng của nó có ít nhất một alert Snort.

    Khi bị flood, mỗi nhánh có hàng nghìn alert. So từng cặp (O(n*m)) mất khoảng 2s, 
	nên dùng tìm nhị phân trên danh sách đã sắp xếp (khoảng 0,01 s).
    """
    snort = [a for a in alerts if a.source == "snort"]
    ml = sorted((a for a in alerts if a.source == "ml"), key=lambda m: m.start)
    if not snort or not ml:
        return set()

    # Alert ML: có thời điểm Snort nào nằm trong [start - tolerance, end + tolerance] không?
    snort_times = sorted(s.start for s in snort)
    matched = {
        m for m in ml
        if bisect.bisect_right(snort_times, m.end + tolerance)
        > bisect.bisect_left(snort_times, m.start - tolerance)
    }

    # Alert Snort: trong các alert ML bắt đầu không muộn hơn s + tolerance, alert kết thúc
    # muộn nhất có kết thúc không sớm hơn s - tolerance không?
    ml_starts = [m.start for m in ml]
    latest_end = list(itertools.accumulate((m.end for m in ml), max))
    for s in snort:
        idx = bisect.bisect_right(ml_starts, s.start + tolerance)
        if idx > 0 and latest_end[idx - 1] >= s.start - tolerance:
            matched.add(s)

    return matched


def group_by_pair(alerts: Iterable[Alert]) -> dict[tuple[str, str], list[Alert]]:
    """{(attacker_ip, target_ip): [alert, ...]}"""
    pairs: dict[tuple[str, str], list[Alert]] = {}
    for alert in alerts:
        pairs.setdefault((alert.attacker_ip, alert.target_ip), []).append(alert)
    return pairs


# ---------------------------------------------------------------------------
# Bước 4: chốt sự cố
# ---------------------------------------------------------------------------

def pick_finished(
    incidents: list[Incident],
    now: dt.datetime,
    grace_period: dt.timedelta,
    merge_gap: dt.timedelta,
    window_start: dt.datetime | None,
    finalize_all: bool,
    stats: Stats,
) -> list[Incident]:
    """Chỉ trả về sự cố đã chốt được.

    * Bỏ sự cố bắt đầu sát đầu khoảng đọc: phần đầu của nó có thể nằm ngoài khoảng
      đọc, và nó đã được xử lý đầy đủ ở các vòng trước.
    * Sự cố còn trong grace period thì để vòng sau, vì alert ML có thể đang đến.
    """
    finished: list[Incident] = []

    for incident in incidents:
        if window_start is not None and incident.start < window_start + merge_gap:
            stats.truncated += 1
        elif finalize_all or now >= incident.end + grace_period:
            finished.append(incident)
        else:
            stats.still_open += 1

    stats.finished = len(finished)
    return finished


# ---------------------------------------------------------------------------
# Bước 5: sự cố -> document để ghi vào Elasticsearch
# ---------------------------------------------------------------------------

def to_document(incident: Incident, cfg: dict[str, Any], now: dt.datetime) -> dict[str, Any]:
    """Tóm tắt một sự cố thành document của index ids-correlated-*."""
    status = incident.status
    confidence = cfg["confidence"][status]
    snort = incident.snort_alerts
    ml = incident.ml_alerts

    categories = sorted({a.category for a in incident.alerts if a.category})
    if len(categories) == 1:
        category = categories[0]
    elif categories:
        category = "multiple"
    else:
        category = "unknown"       # sự cố chỉ có ML: ML không biết loại tấn công

    ml_scores = [a.score for a in ml if a.score is not None]

    return {
        # Khi nào, ai tấn công ai
        "@timestamp": iso(incident.start),
        "incident_start": iso(incident.start),
        "incident_end": iso(incident.end),
        "duration_seconds": round((incident.end - incident.start).total_seconds(), 3),
        "attacker_ip": incident.attacker_ip,
        "target_ip": incident.target_ip,
        # Kết luận
        "status": status,
        "confidence": confidence["level"],
        "confidence_score": confidence["score"],
        "categories": categories,
        "category": category,
        # Bằng chứng phía Snort
        "snort_alert_count": len(snort),
        "snort_sids": sorted({a.detector for a in snort if a.detector}),
        "snort_msgs": sorted({a.message for a in snort if a.message}),
        "snort_alert_ids": [a.alert_id for a in snort],
        # Bằng chứng phía ML
        "ml_alert_count": len(ml),
        "ml_detectors": sorted({a.detector for a in ml if a.detector}),
        "ml_max_score": max(ml_scores) if ml_scores else None,
        "ml_direction_swapped": any(a.swapped for a in ml),
        "ml_alert_ids": [a.alert_id for a in ml],
        # Thông tin để truy vết
        "correlated_at": iso(now),
        "worker_version": WORKER_VERSION,
        "merge_gap_seconds": cfg["merge_gap_seconds"],
        "finalize_delay_seconds": cfg["finalize_delay_seconds"],
    }
