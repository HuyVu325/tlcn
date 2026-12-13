#!/usr/bin/env python3
"""Alert Correlation worker cho Hybrid IDS (Snort 3 + Isolation Forest).

Đọc alert của Snort và ML từ Elasticsearch, gom thành sự cố theo cặp
(attacker_ip, target_ip) và thời gian, phân loại Confirmed / Signature-only /
Anomaly-only, rồi ghi vào ids-correlated-YYYY.MM.DD.

Các file:
    correlate.py  — file này: dòng lệnh và vòng lặp chạy
    config.py     — cấu hình mặc định, đọc config.json
    models.py     — Alert, Incident, ba trạng thái
    normalize.py  — alert Snort/ML gốc -> Alert chung
    engine.py     — lõi đối chiếu (4 bước)
    es_client.py  — đọc/ghi Elasticsearch

Cách chạy:
    python3 correlate.py --setup                         # tạo index template (1 lần)
    python3 correlate.py --config config.json            # chạy liên tục
    python3 correlate.py --config config.json --once     # chạy một vòng
    python3 correlate.py --config config.json --since 2026-12-11T09:20:00Z --until ...
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import logging
import sys
import time
from typing import Any, Sequence

from config import load_config
from engine import Stats, correlate, to_document
from es_client import ElasticClient
from models import UTC, iso, parse_time

log = logging.getLogger("correlate")


def run_once(
    es: ElasticClient,
    cfg: dict[str, Any],
    *,
    since: dt.datetime,
    until: dt.datetime,
    finalize_all: bool,
    ml_time_shift: dt.timedelta,
    dry_run: bool,
    window_start: dt.datetime | None,
) -> Stats:
    """Một vòng: đọc alert -> đối chiếu -> ghi (hoặc in) sự cố."""
    now = dt.datetime.now(UTC)
    size = cfg["max_alerts_per_query"]

    # 1. Đọc alert của hai nhánh
    snort_docs = es.search_time_range(cfg["snort_index"], "@timestamp", since, until, size)

    # Alert ML đọc theo flow_start_time. Lùi mép đầu thêm merge_gap để không sót flow
    # bắt đầu hơi sớm nhưng vẫn thuộc sự cố. Trừ ml_time_shift vì thời gian trong ES
    # là thời gian chưa dịch.
    merge_gap = dt.timedelta(seconds=cfg["merge_gap_seconds"])
    ml_docs = es.search_time_range(cfg["ml_index"], "flow_start_time",
                                   since - ml_time_shift - merge_gap,
                                   until - ml_time_shift, size)

    # 2. Đối chiếu
    incidents, stats = correlate(snort_docs, ml_docs, cfg, now,
                                 window_start=window_start, finalize_all=finalize_all,
                                 ml_time_shift=ml_time_shift)

    # 3. Ghi kết quả, mỗi sự cố vào index của ngày nó bắt đầu
    output = []
    for incident in incidents:
        index = f"{cfg['output_index_prefix']}-{incident.start.strftime('%Y.%m.%d')}"
        output.append((index, incident.incident_id, to_document(incident, cfg, now)))

    if dry_run:
        for _, _, doc in output:
            print(json.dumps(doc, ensure_ascii=False))
    else:
        es.write_documents(output)

    return stats


def parse_args(argv: Sequence[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Alert Correlation worker (Snort + ML)")
    parser.add_argument("--config", help="file JSON ghi đè cấu hình mặc định")
    parser.add_argument("--setup", action="store_true",
                        help="tạo index template ids-correlated-* rồi thoát")
    parser.add_argument("--once", action="store_true", help="chạy một vòng rồi thoát")
    parser.add_argument("--since", help="chế độ batch: thời điểm bắt đầu (ISO, có Z)")
    parser.add_argument("--until", help="chế độ batch: thời điểm kết thúc (mặc định: bây giờ)")
    parser.add_argument("--dry-run", action="store_true",
                        help="in kết quả ra màn hình, không ghi Elasticsearch")
    parser.add_argument("--ml-time-shift-seconds", type=float, default=0.0,
                        help="CHỈ ĐỂ THỬ NGHIỆM: cộng vào thời gian alert ML (vd -14400 khi "
                             "detect.py còn lệch múi giờ). Không dùng cho số liệu báo cáo.")
    parser.add_argument("-v", "--verbose", action="store_true")
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
                        format="%(asctime)s %(levelname)s %(message)s")

    cfg = load_config(args.config)
    es = ElasticClient(cfg["es_url"])

    ml_time_shift = dt.timedelta(seconds=args.ml_time_shift_seconds)
    if ml_time_shift:
        log.warning("đang dịch thời gian alert ML %+.0f s (chỉ để thử nghiệm)",
                    ml_time_shift.total_seconds())

    # --- Chế độ 1: tạo index template ---
    if args.setup:
        es.create_template()
        log.info("đã tạo index template ids-correlated-*")
        return 0

    # --- Chế độ 2: batch, xử lý trọn một khoảng thời gian (sau một lần thí nghiệm) ---
    if args.since:
        since = parse_time(args.since)
        until = parse_time(args.until) if args.until else dt.datetime.now(UTC)
        stats = run_once(es, cfg, since=since, until=until, finalize_all=True,
                         ml_time_shift=ml_time_shift, dry_run=args.dry_run, window_start=None)
        log.info("batch %s -> %s: %s", iso(since), iso(until), stats.as_dict())
        return 0

    # --- Chế độ 3: chạy liên tục, mỗi vòng đọc lại lookback_seconds gần nhất ---
    while True:
        until = dt.datetime.now(UTC)
        since = until - dt.timedelta(seconds=cfg["lookback_seconds"])
        try:
            stats = run_once(es, cfg, since=since, until=until, finalize_all=False,
                             ml_time_shift=ml_time_shift, dry_run=args.dry_run,
                             window_start=since)
            log.info("vòng đối chiếu: %s", stats.as_dict())
        except (RuntimeError, OSError) as exc:
            # Elasticsearch tạm lỗi -> ghi log rồi thử lại ở vòng sau, không dừng worker.
            log.error("vòng đối chiếu lỗi: %s", exc)
        if args.once:
            return 0
        time.sleep(cfg["poll_seconds"])


if __name__ == "__main__":
    sys.exit(main())
