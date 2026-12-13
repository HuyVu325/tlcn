"""Đọc và ghi Elasticsearch qua REST API, dùng urllib nên không cần cài thêm gói."""

from __future__ import annotations

import datetime as dt
import json
import logging
import urllib.error
import urllib.request
from typing import Any

from models import iso

log = logging.getLogger("correlate")

TEMPLATE_NAME = "ids-correlated-template"

# Kiểu dữ liệu của từng trường trong index ids-correlated-*.
# "ip" cho phép Kibana lọc theo dải mạng; "keyword" để thống kê, nhóm theo giá trị.
INDEX_TEMPLATE: dict[str, Any] = {
    "index_patterns": ["ids-correlated-*"],
    "template": {
        "settings": {"number_of_shards": 1, "number_of_replicas": 0},
        "mappings": {
            "dynamic": False,
            "properties": {
                "@timestamp": {"type": "date"},
                "incident_start": {"type": "date"},
                "incident_end": {"type": "date"},
                "duration_seconds": {"type": "float"},
                "attacker_ip": {"type": "ip"},
                "target_ip": {"type": "ip"},
                "status": {"type": "keyword"},
                "confidence": {"type": "keyword"},
                "confidence_score": {"type": "float"},
                "categories": {"type": "keyword"},
                "category": {"type": "keyword"},
                "snort_alert_count": {"type": "integer"},
                "snort_sids": {"type": "keyword"},
                "snort_msgs": {"type": "keyword"},
                "snort_alert_ids": {"type": "keyword"},
                "ml_alert_count": {"type": "integer"},
                "ml_detectors": {"type": "keyword"},
                "ml_max_score": {"type": "float"},
                "ml_direction_swapped": {"type": "boolean"},
                "ml_alert_ids": {"type": "keyword"},
                "correlated_at": {"type": "date"},
                "worker_version": {"type": "keyword"},
                "merge_gap_seconds": {"type": "float"},
                "finalize_delay_seconds": {"type": "float"},
            },
        },
    },
}


class ElasticClient:
    def __init__(self, url: str, timeout: float = 30.0) -> None:
        self.url = url.rstrip("/")
        self.timeout = timeout

    # --- Gửi request ---------------------------------------------------------

    def _send(self, method: str, path: str, data: bytes | None, content_type: str) -> Any:
        """Gửi một request; trả về JSON, hoặc None nếu 404 (vd index chưa có)."""
        headers = {"Content-Type": content_type} if data is not None else {}
        request = urllib.request.Request(self.url + path, data=data, method=method, headers=headers)
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                return json.loads(response.read().decode("utf-8") or "{}")
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                return None
            detail = exc.read()[:500]
            raise RuntimeError(f"{method} {path} -> HTTP {exc.code}: {detail!r}") from exc

    def send_json(self, method: str, path: str, body: Any = None) -> Any:
        data = json.dumps(body).encode("utf-8") if body is not None else None
        return self._send(method, path, data, "application/json")

    # --- Các thao tác worker dùng --------------------------------------------

    def create_template(self) -> None:
        self.send_json("PUT", f"/_index_template/{TEMPLATE_NAME}", INDEX_TEMPLATE)

    def search_time_range(
        self, index: str, time_field: str, since: dt.datetime, until: dt.datetime, size: int,
    ) -> list[tuple[str, dict[str, Any]]]:
        """Lấy alert có time_field trong [since, until), xếp theo thời gian."""
        query = {
            "size": size,
            "sort": [{time_field: "asc"}],
            "query": {"range": {time_field: {"gte": iso(since), "lt": iso(until)}}},
        }
        # ignore_unavailable: index của ngày đó chưa có thì trả rỗng thay vì báo lỗi.
        path = f"/{index}/_search?ignore_unavailable=true&allow_no_indices=true"
        result = self.send_json("POST", path, query) or {}
        hits = result.get("hits", {}).get("hits", [])

        if len(hits) >= size:
            log.warning("%s: chạm giới hạn %d alert một lần đọc; tăng max_alerts_per_query "
                        "hoặc giảm lookback_seconds", index, size)
        return [(hit["_id"], hit["_source"]) for hit in hits]

    def scan_time_range(
        self, index: str, time_field: str, since: dt.datetime, until: dt.datetime,
        fields: list[str] | None = None, page_size: int = 5000,
    ) -> list[tuple[str, dict[str, Any]]]:
        """Như search_time_range nhưng đọc HẾT (dùng scroll, không giới hạn 10.000).

        Dùng cho đánh giá: một lượt flood có thể sinh hàng nghìn alert ML.
        """
        query: dict[str, Any] = {
            "size": page_size,
            "sort": ["_doc"],   # thứ tự nhanh nhất cho scroll
            "query": {"range": {time_field: {"gte": iso(since), "lt": iso(until)}}},
        }
        if fields:
            query["_source"] = fields
        path = f"/{index}/_search?scroll=2m&ignore_unavailable=true&allow_no_indices=true"
        result = self.send_json("POST", path, query) or {}

        docs: list[tuple[str, dict[str, Any]]] = []
        scroll_id = result.get("_scroll_id")
        hits = result.get("hits", {}).get("hits", [])
        while hits:
            docs.extend((hit["_id"], hit["_source"]) for hit in hits)
            result = self.send_json("POST", "/_search/scroll",
                                    {"scroll": "2m", "scroll_id": scroll_id}) or {}
            scroll_id = result.get("_scroll_id", scroll_id)
            hits = result.get("hits", {}).get("hits", [])
        if scroll_id:
            self.send_json("DELETE", "/_search/scroll", {"scroll_id": scroll_id})
        return docs

    def write_documents(self, docs: list[tuple[str, str, dict[str, Any]]]) -> None:
        """Ghi nhiều document một lần bằng _bulk. Mỗi phần tử: (index, _id, document).

        Ghi cùng _id thì document cũ bị thay, nên chạy lại không tạo bản trùng.
        """
        if not docs:
            return
        lines = []
        for index, doc_id, doc in docs:
            lines.append(json.dumps({"index": {"_index": index, "_id": doc_id}}))
            lines.append(json.dumps(doc, ensure_ascii=False))
        body = ("\n".join(lines) + "\n").encode("utf-8")

        result = self._send("POST", "/_bulk?refresh=wait_for", body, "application/x-ndjson")
        if result and result.get("errors"):
            failed = [item for item in result.get("items", []) if item.get("index", {}).get("error")]
            raise RuntimeError(f"bulk: {len(failed)} document lỗi, vd {failed[:1]}")
