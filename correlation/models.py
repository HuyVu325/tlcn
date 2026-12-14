"""Các kiểu dữ liệu chính: Alert (một cảnh báo) và Incident (một sự cố).

Một Incident là một nhóm Alert cùng cặp (attacker_ip, target_ip), xảy ra gần nhau về
thời gian. Trạng thái của Incident phụ thuộc vào việc nhóm đó có alert của nhánh nào.
"""

from __future__ import annotations

import datetime as dt
import hashlib
from dataclasses import dataclass, field
from typing import Any

UTC = dt.timezone.utc

# Ba trạng thái của một sự cố
CONFIRMED = "Confirmed"            # cả Snort và ML cùng phát hiện
SIGNATURE_ONLY = "Signature-only"  # chỉ Snort phát hiện
ANOMALY_ONLY = "Anomaly-only"      # chỉ ML phát hiện


# ---------------------------------------------------------------------------
# Thời gian: mọi thời điểm trong worker đều là datetime có múi giờ UTC
# ---------------------------------------------------------------------------

def parse_time(value: Any) -> dt.datetime:
    """Chuỗi ISO-8601 ("...Z" hoặc "...+07:00") -> datetime UTC.

    Chuỗi không ghi múi giờ bị từ chối thay vì đoán: đoán sai múi giờ sẽ làm alert hai
    nhánh lệch nhau hàng giờ và không bao giờ ghép được.
    """
    if isinstance(value, dt.datetime):
        parsed = value
    else:
        text = str(value).strip()
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"   # Python 3.10 chưa hiểu hậu tố "Z"
        parsed = dt.datetime.fromisoformat(text)

    if parsed.tzinfo is None:
        raise ValueError(f"thời điểm không có múi giờ: {value!r}")
    return parsed.astimezone(UTC)


def iso(value: dt.datetime) -> str:
    """datetime -> chuỗi ISO UTC có hậu tố Z, vd 2026-12-11T09:26:34Z."""
    return value.astimezone(UTC).isoformat().replace("+00:00", "Z")


# ---------------------------------------------------------------------------
# Alert
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Alert:
    """Một cảnh báo của Snort hoặc ML, đã chuẩn hóa về cùng một dạng."""

    source: str                  # "snort" hoặc "ml"
    alert_id: str                # _id của alert gốc trong Elasticsearch
    attacker_ip: str             # bên tấn công (luôn là bên ngoài)
    target_ip: str               # bên bị tấn công
    start: dt.datetime           # thời điểm sự kiện bắt đầu (UTC)
    end: dt.datetime             # Snort: = start; ML: hết flow / hết cửa sổ 60 s
    category: str | None = None  # loại tấn công (chỉ Snort có, ML luôn None)
    detector: str | None = None  # Snort: "gid:sid"; ML: tên detector
    message: str | None = None   # Snort: nội dung rule
    score: float | None = None   # ML: anomaly_score
    swapped: bool = False        # ML: đã đảo chiều vì src_ip là Victim


# ---------------------------------------------------------------------------
# Incident
# ---------------------------------------------------------------------------

@dataclass
class Incident:
    """Một sự cố = nhóm alert cùng (attacker_ip, target_ip), gần nhau về thời gian."""

    attacker_ip: str
    target_ip: str
    alerts: list[Alert] = field(default_factory=list)
    start: dt.datetime | None = None   # alert sớm nhất
    end: dt.datetime | None = None     # alert muộn nhất

    @classmethod
    def starting_with(cls, alert: Alert) -> "Incident":
        """Mở một sự cố mới, bắt đầu bằng alert này."""
        incident = cls(alert.attacker_ip, alert.target_ip)
        incident.add(alert)
        return incident

    def add(self, alert: Alert) -> None:
        """Thêm alert vào sự cố, nới rộng khoảng thời gian nếu cần."""
        self.alerts.append(alert)
        self.start = alert.start if self.start is None else min(self.start, alert.start)
        self.end = alert.end if self.end is None else max(self.end, alert.end)

    @property
    def snort_alerts(self) -> list[Alert]:
        return [a for a in self.alerts if a.source == "snort"]

    @property
    def ml_alerts(self) -> list[Alert]:
        return [a for a in self.alerts if a.source == "ml"]

    @property
    def status(self) -> str:
        """Đây là chỗ phân loại: nhóm có alert của nhánh nào?"""
        has_snort = len(self.snort_alerts) > 0
        has_ml = len(self.ml_alerts) > 0
        if has_snort and has_ml:
            return CONFIRMED
        if has_snort:
            return SIGNATURE_ONLY
        return ANOMALY_ONLY

    @property
    def incident_id(self) -> str:
        """ID cố định từ (attacker, target, lúc bắt đầu).

        Chạy lại worker trên cùng dữ liệu sẽ ghi đè đúng document cũ thay vì tạo
        bản trùng.
        """
        key = f"{self.attacker_ip}|{self.target_ip}|{iso(self.start)}"
        return hashlib.sha256(key.encode("utf-8")).hexdigest()
