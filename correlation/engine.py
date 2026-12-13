"""Lõi đối chiếu: alert gốc -> danh sách sự cố đã phân loại.

    alert gốc (Snort + ML)
        |  Bước 1. chuẩn hóa          normalize_all()
        v
    Alert chung
        |  Bước 2. lọc phạm vi        keep_in_scope()
        v
    Alert nhắm vào Victim
        |  Bước 3. gom thành sự cố    group_into_incidents()
        v
    Incident (đang mở hoặc đã xong)
        |  Bước 4. chốt sự cố         pick_finished()
        v
    Incident đã chốt -> Confirmed / Signature-only / Anomaly-only

File này không đọc hay ghi Elasticsearch, nên test được hoàn toàn bằng dữ liệu giả.
"""

from __future__ import annotations

import datetime as dt
import logging
from dataclasses import asdict, dataclass
from typing import Any, Iterable

from models import ANOMALY_ONLY, CONFIRMED, SIGNATURE_ONLY, Alert, Incident, iso
from normalize import Network, from_ml, from_snort, ip_in, parse_networks

WORKER_VERSION = "1.0.0"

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
    ml_time_shift: dt.timedelta = dt.timedelta(0),
) -> tuple[list[Incident], Stats]:
    """Chạy đủ 4 bước, trả về các sự cố đã chốt kèm thống kê.

    window_start: đầu khoảng thời gian đã đọc (chế độ chạy liên tục).
    finalize_all: True ở chế độ batch, khi mọi alert đã có đủ nên không cần chờ.
    """
    stats = Stats()
    home_net = parse_networks(cfg["home_net"])
    merge_gap = dt.timedelta(seconds=cfg["merge_gap_seconds"])
    grace_period = dt.timedelta(seconds=cfg["finalize_delay_seconds"])

    alerts = normalize_all(snort_docs, ml_docs, home_net, ml_time_shift, stats)

    if cfg["require_target_in_home_net"]:
        alerts = keep_in_scope(alerts, home_net, stats)

    incidents = group_into_incidents(alerts, merge_gap)

    finished = pick_finished(incidents, now, grace_period, merge_gap,
                             window_start, finalize_all, stats)

    count_statuses(finished, stats)
    return finished, stats


# ---------------------------------------------------------------------------
# Bước 1: chuẩn hóa
# ---------------------------------------------------------------------------

def normalize_all(
    snort_docs: Iterable[RawDoc],
    ml_docs: Iterable[RawDoc],
    home_net: list[Network],
    ml_time_shift: dt.timedelta,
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
            alerts.append(from_ml(doc_id, doc, home_net, ml_time_shift))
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
# Bước 3: gom thành sự cố
# ---------------------------------------------------------------------------

def group_into_incidents(alerts: Iterable[Alert], merge_gap: dt.timedelta) -> list[Incident]:
    """Gom alert thành sự cố.

    Với từng cặp (attacker, target), xếp alert theo thời gian rồi duyệt lần lượt:
      * alert bắt đầu trước khi sự cố hiện tại kết thúc + merge_gap -> cùng sự cố;
      * ngược lại -> đóng sự cố hiện tại, mở sự cố mới.

    Ví dụ, merge_gap = 60 s, các alert ở giây 0, 50, 100, 400:
        0, 50, 100 -> sự cố 1 (mỗi alert cách alert trước <= 60 s)
        400        -> sự cố 2 (cách 300 s)
    """
    incidents: list[Incident] = []

    for pair_alerts in group_by_pair(alerts).values():
        pair_alerts.sort(key=lambda a: (a.start, a.end, a.source, a.alert_id))

        current = Incident.starting_with(pair_alerts[0])
        for alert in pair_alerts[1:]:
            if alert.start <= current.end + merge_gap:
                current.add(alert)
            else:
                incidents.append(current)
                current = Incident.starting_with(alert)
        incidents.append(current)

    incidents.sort(key=lambda i: (i.start, i.attacker_ip, i.target_ip))
    return incidents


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


def count_statuses(incidents: list[Incident], stats: Stats) -> None:
    for incident in incidents:
        if incident.status == CONFIRMED:
            stats.confirmed += 1
        elif incident.status == SIGNATURE_ONLY:
            stats.signature_only += 1
        elif incident.status == ANOMALY_ONLY:
            stats.anomaly_only += 1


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
