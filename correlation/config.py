"""Cấu hình của correlation worker.

Mọi giá trị đều có mặc định ở đây. File config.json chỉ cần ghi những khóa muốn đổi.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

from models import ANOMALY_ONLY, CONFIRMED, SIGNATURE_ONLY

DEFAULT_CONFIG: dict[str, Any] = {
    # --- Elasticsearch ---
    "es_url": "http://localhost:9200",
    "snort_index": "ids-alerts-*",          # alert Snort (do ship_to_es.py ghi)
    "ml_index": "ids-ml-alerts-*",          # alert ML (do detect.py ghi)
    "output_index_prefix": "ids-correlated",  # kết quả: ids-correlated-YYYY.MM.DD

    # --- Phạm vi ---
    # Tài sản cần bảo vệ, giống HOME_NET trong snort.lua.
    "home_net": ["192.168.189.138/32"],
    # True: bỏ alert không nhắm vào home_net (vd mDNS tới 224.0.0.251).
    "require_target_in_home_net": True,

    # --- Đối chiếu ---
    # Hai alert cùng cặp IP cách nhau tối đa bấy nhiêu giây thì gộp chung một sự cố.
    "merge_gap_seconds": 60,
    # Grace period: chờ bấy nhiêu giây sau alert cuối rồi mới chốt sự cố, vì ML đến trễ.
    # Đề cương: tạm đặt 2 x chu kỳ xoay pcap (120 s) cho tới khi đo được P95 độ trễ.
    "finalize_delay_seconds": 120,
    # Alert Snort và alert ML được ghép khi thời điểm alert Snort nằm trong khoảng
    # flow/cửa sổ của alert ML, nới mỗi bên thêm bấy nhiêu giây (lệch đồng hồ, làm tròn).
    "match_tolerance_seconds": 5,

    # --- Chế độ chạy liên tục ---
    "lookback_seconds": 7200,      # mỗi vòng đọc lại alert trong 2 giờ gần nhất
    "poll_seconds": 30,            # 30 giây chạy một vòng
    "max_alerts_per_query": 10000,

    # --- Mức tin cậy cho từng trạng thái ---
    "confidence": {
        CONFIRMED: {"level": "high", "score": 0.9},
        SIGNATURE_ONLY: {"level": "medium", "score": 0.7},
        ANOMALY_ONLY: {"level": "low", "score": 0.4},
    },
}


def load_config(path: str | None = None) -> dict[str, Any]:
    """Trả về cấu hình mặc định, ghi đè bằng các khóa trong file JSON (nếu có)."""
    cfg = copy.deepcopy(DEFAULT_CONFIG)
    if not path:
        return cfg

    user_cfg = json.loads(Path(path).read_text(encoding="utf-8"))
    user_cfg.pop("_comment", None)

    unknown_keys = set(user_cfg) - set(cfg)
    if unknown_keys:
        # Báo lỗi ngay để không gõ sai tên khóa mà không biết.
        raise SystemExit(f"config: khóa không hợp lệ {sorted(unknown_keys)}")

    cfg.update(user_cfg)
    return cfg
