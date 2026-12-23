#!/usr/bin/env python3
"""Tạo và import dashboard Kibana cho index ``ids-correlated-*``.

Dashboard được dựng sẵn dưới dạng saved objects (data view + saved search +
dashboard chứa các panel Lens) rồi gửi lên Kibana qua API
``POST /api/saved_objects/_import``.

Chỉ dùng thư viện chuẩn Python 3.10+ (không cần cài thêm gói).

Ví dụ:
    # Import dashboard vào Kibana đang chạy
    python3 setup_kibana.py --kibana-url http://localhost:5601

    # Chờ Kibana khởi động xong rồi mới import (tối đa 180 giây)
    python3 setup_kibana.py --kibana-url http://localhost:5601 --wait 180

    # Chỉ xuất file NDJSON để import thủ công trong Kibana UI
    python3 setup_kibana.py --write-ndjson ids-correlation-dashboard.ndjson

    # Kibana có bật security (Basic Auth / API key)
    python3 setup_kibana.py --username elastic --password 'matkhau'
    python3 setup_kibana.py --api-key 'base64(id:key)'
"""

from __future__ import annotations

import argparse
import base64
import datetime as dt
import json
import os
import ssl
import sys
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path
from typing import Any

# ---------------------------------------------------------------------------
# Saved object ids / constants
# ---------------------------------------------------------------------------

DATA_VIEW_ID = "ids-correlated-data-view"
SEARCH_ID = "ids-correlated-recent-incidents-search"
DASHBOARD_ID = "ids-correlated-dashboard"
INDEX_PATTERN = "ids-correlated-*"

DEFAULT_KIBANA_URL = "http://localhost:5601"
DEFAULT_NDJSON = Path(__file__).resolve().with_name("ids-correlation-dashboard.ndjson")

# Kibana 8.x: giữ coreMigrationVersion thấp để Kibana tự chạy migration nếu
# phiên bản mới hơn. Các typeMigrationVersion lấy theo format export của Kibana
# 8.18/8.19 (index-pattern: 8.0.0, search: 10.5.0, dashboard: 10.2.0).
CORE_MIGRATION_VERSION = "8.8.0"
INDEX_PATTERN_MIGRATION_VERSION = "8.0.0"
SEARCH_MIGRATION_VERSION = "10.5.0"
DASHBOARD_MIGRATION_VERSION = "10.2.0"
DEFAULT_SO_VERSION = "WzEsMV0="


# ---------------------------------------------------------------------------
# Saved object builders
# ---------------------------------------------------------------------------


def _now_iso() -> str:
    return (
        dt.datetime.now(dt.timezone.utc)
        .isoformat(timespec="milliseconds")
        .replace("+00:00", "Z")
    )


def _object(
    *,
    obj_type: str,
    obj_id: str,
    attributes: dict[str, Any],
    references: list[dict[str, str]],
    type_migration_version: str,
    now: str,
) -> dict[str, Any]:
    return {
        "type": obj_type,
        "id": obj_id,
        "attributes": attributes,
        "references": references,
        "coreMigrationVersion": CORE_MIGRATION_VERSION,
        "typeMigrationVersion": type_migration_version,
        "managed": False,
        "created_at": now,
        "updated_at": now,
        "version": DEFAULT_SO_VERSION,
    }


def _data_view_object(now: str) -> dict[str, Any]:
    return _object(
        obj_type="index-pattern",
        obj_id=DATA_VIEW_ID,
        attributes={
            "allowHidden": False,
            "fieldAttrs": "{}",
            "fieldFormatMap": "{}",
            "fields": "[]",
            "name": "Hybrid IDS — Correlated Incidents",
            "runtimeFieldMap": "{}",
            "sourceFilters": "[]",
            "timeFieldName": "@timestamp",
            "title": INDEX_PATTERN,
        },
        references=[],
        type_migration_version=INDEX_PATTERN_MIGRATION_VERSION,
        now=now,
    )


def _search_object(now: str) -> dict[str, Any]:
    columns = [
        "@timestamp",
        "status",
        "category",
        "attacker_ip",
        "target_ip",
        "confidence",
        "snort_alert_count",
        "ml_alert_count",
        "ml_max_score",
        "duration_seconds",
    ]
    search_source = {
        "query": {"query": "", "language": "kuery"},
        "filter": [],
        "indexRefName": "kibanaSavedObjectMeta.searchSourceJSON.index",
    }
    return _object(
        obj_type="search",
        obj_id=SEARCH_ID,
        attributes={
            "columns": columns,
            "description": (
                "Danh sách sự cố đã đối chiếu Snort + ML, sắp xếp theo thời gian"
            ),
            "grid": {},
            "hideChart": True,
            "isTextBasedQuery": False,
            "kibanaSavedObjectMeta": {
                "searchSourceJSON": json.dumps(search_source, ensure_ascii=False)
            },
            "rowsPerPage": 25,
            "sort": [["@timestamp", "desc"]],
            "timeRestore": False,
            "title": "Hybrid IDS — Sự cố gần đây",
        },
        references=[
            {
                "id": DATA_VIEW_ID,
                "name": "kibanaSavedObjectMeta.searchSourceJSON.index",
                "type": "index-pattern",
            }
        ],
        type_migration_version=SEARCH_MIGRATION_VERSION,
        now=now,
    )


# -- Lens column helpers -----------------------------------------------------


def _count_column(label: str = "Count of records") -> dict[str, Any]:
    return {
        "label": label,
        "dataType": "number",
        "operationType": "count",
        "isBucketed": False,
        "scale": "ratio",
        "sourceField": "___records___",
        "params": {"emptyAsNull": True},
        "customLabel": True,
    }


def _terms_column(
    label: str,
    field: str,
    order_column_id: str,
    *,
    size: int = 10,
    other_bucket: bool = False,
) -> dict[str, Any]:
    return {
        "label": label,
        "dataType": "string",
        "operationType": "terms",
        "scale": "ordinal",
        "sourceField": field,
        "isBucketed": True,
        "params": {
            "size": size,
            "orderBy": {"type": "column", "columnId": order_column_id},
            "orderDirection": "desc",
            "otherBucket": other_bucket,
            "missingBucket": False,
            "parentFormat": {"id": "terms"},
            "include": [],
            "exclude": [],
            "includeIsRegex": False,
            "excludeIsRegex": False,
        },
        "customLabel": True,
    }


def _date_histogram_column(field: str = "@timestamp") -> dict[str, Any]:
    return {
        "label": field,
        "dataType": "date",
        "operationType": "date_histogram",
        "sourceField": field,
        "isBucketed": True,
        "scale": "interval",
        "params": {
            "interval": "auto",
            "includeEmptyRows": True,
            "dropPartials": False,
        },
    }


def _layer(
    layer_id: str,
    columns: dict[str, Any],
    column_order: list[str],
) -> dict[str, Any]:
    return {
        "layerId": layer_id,
        "columns": columns,
        "columnOrder": column_order,
        "sampling": 1,
        "ignoreGlobalFilters": False,
        "incompleteColumns": {},
    }


def _lens_attributes(
    *,
    title: str,
    visualization_type: str,
    layer_id: str,
    layer_columns: dict[str, Any],
    column_order: list[str],
    visualization: dict[str, Any],
    query: str = "",
) -> dict[str, Any]:
    return {
        "title": title,
        "visualizationType": visualization_type,
        "type": "lens",
        "references": [
            {
                "id": DATA_VIEW_ID,
                "name": f"indexpattern-datasource-layer-{layer_id}",
                "type": "index-pattern",
            }
        ],
        "state": {
            "visualization": visualization,
            "query": {"query": query, "language": "kuery"},
            "filters": [],
            "datasourceStates": {
                "formBased": {
                    "layers": {
                        layer_id: _layer(layer_id, layer_columns, column_order)
                    }
                },
                "indexpattern": {"layers": {}},
                "textBased": {"layers": {}},
            },
            "internalReferences": [],
            "adHocDataViews": {},
        },
    }


def _lens_panel(
    panel_id: str,
    title: str,
    attributes: dict[str, Any],
    *,
    x: int,
    y: int,
    w: int,
    h: int,
    query: str = "",
    hide_title: bool = False,
) -> dict[str, Any]:
    return {
        "type": "lens",
        "title": title,
        "embeddableConfig": {
            "enhancements": {"dynamicActions": {"events": []}},
            "hidePanelTitles": hide_title,
            "syncColors": False,
            "syncCursor": True,
            "syncTooltips": False,
            "filters": [],
            "query": {"query": query, "language": "kuery"},
            "attributes": attributes,
        },
        "panelIndex": panel_id,
        "gridData": {"i": panel_id, "y": y, "x": x, "w": w, "h": h},
    }


# -- Panel builders ----------------------------------------------------------


def _metric_panel(
    panel_id: str,
    title: str,
    label: str,
    query: str,
    *,
    x: int,
    y: int,
    w: int = 12,
    h: int = 6,
) -> dict[str, Any]:
    layer_id = f"layer-{panel_id}"
    count_id = f"count-{panel_id}"
    attributes = _lens_attributes(
        title=title,
        visualization_type="lnsMetric",
        layer_id=layer_id,
        layer_columns={count_id: _count_column(label)},
        column_order=[count_id],
        visualization={
            "layerId": layer_id,
            "layerType": "data",
            "metricAccessor": count_id,
            "showBar": False,
        },
        query=query,
    )
    return _lens_panel(
        panel_id, title, attributes, x=x, y=y, w=w, h=h, query=query
    )


def _xy_panel(
    panel_id: str,
    title: str,
    *,
    layer_id: str,
    columns: dict[str, Any],
    column_order: list[str],
    visualization: dict[str, Any],
    x: int,
    y: int,
    w: int = 24,
    h: int = 12,
) -> dict[str, Any]:
    attributes = _lens_attributes(
        title=title,
        visualization_type="lnsXY",
        layer_id=layer_id,
        layer_columns=columns,
        column_order=column_order,
        visualization=visualization,
    )
    return _lens_panel(panel_id, title, attributes, x=x, y=y, w=w, h=h)


def _timeseries_panel(panel_id: str, title: str, *, x: int, y: int) -> dict[str, Any]:
    layer_id = f"layer-{panel_id}"
    time_id = f"time-{panel_id}"
    status_id = f"status-{panel_id}"
    count_id = f"count-{panel_id}"
    columns = {
        time_id: _date_histogram_column(),
        status_id: _terms_column(
            "Trạng thái", "status", count_id, size=5, other_bucket=False
        ),
        count_id: _count_column("Số sự cố"),
    }
    visualization = {
        "legend": {"isVisible": True, "position": "right"},
        "valueLabels": "hide",
        "axisTitlesVisibilitySettings": {"x": True, "yLeft": True, "yRight": True},
        "tickLabelsVisibilitySettings": {"x": True, "yLeft": True, "yRight": True},
        "labelsOrientation": {"x": 0, "yLeft": 0, "yRight": 0},
        "gridlinesVisibilitySettings": {"x": True, "yLeft": True, "yRight": True},
        "preferredSeriesType": "bar_stacked",
        "layers": [
            {
                "layerId": layer_id,
                "seriesType": "bar_stacked",
                "accessors": [count_id],
                "layerType": "data",
                "splitAccessor": status_id,
                "xAccessor": time_id,
            }
        ],
    }
    return _xy_panel(
        panel_id,
        title,
        layer_id=layer_id,
        columns=columns,
        column_order=[status_id, time_id, count_id],
        visualization=visualization,
        x=x,
        y=y,
        w=24,
        h=12,
    )


def _horizontal_bar_panel(
    panel_id: str,
    title: str,
    *,
    field: str,
    column_label: str,
    metric_label: str,
    size: int,
    x: int,
    y: int,
) -> dict[str, Any]:
    layer_id = f"layer-{panel_id}"
    terms_id = f"terms-{panel_id}"
    count_id = f"count-{panel_id}"
    columns = {
        terms_id: _terms_column(
            column_label, field, count_id, size=size, other_bucket=True
        ),
        count_id: _count_column(metric_label),
    }
    visualization = {
        "legend": {"isVisible": True, "position": "right"},
        "valueLabels": "hide",
        "axisTitlesVisibilitySettings": {"x": True, "yLeft": True, "yRight": True},
        "tickLabelsVisibilitySettings": {"x": True, "yLeft": True, "yRight": True},
        "labelsOrientation": {"x": 0, "yLeft": 0, "yRight": 0},
        "gridlinesVisibilitySettings": {"x": True, "yLeft": True, "yRight": True},
        "preferredSeriesType": "bar_horizontal",
        "layers": [
            {
                "layerId": layer_id,
                "seriesType": "bar_horizontal",
                "accessors": [count_id],
                "layerType": "data",
                "xAccessor": terms_id,
            }
        ],
    }
    return _xy_panel(
        panel_id,
        title,
        layer_id=layer_id,
        columns=columns,
        column_order=[terms_id, count_id],
        visualization=visualization,
        x=x,
        y=y,
        w=24,
        h=12,
    )


def _donut_panel(
    panel_id: str,
    title: str,
    *,
    field: str,
    column_label: str,
    size: int,
    x: int,
    y: int,
) -> dict[str, Any]:
    layer_id = f"layer-{panel_id}"
    terms_id = f"terms-{panel_id}"
    count_id = f"count-{panel_id}"
    columns = {
        terms_id: _terms_column(
            column_label, field, count_id, size=size, other_bucket=True
        ),
        count_id: _count_column("Số sự cố"),
    }
    visualization = {
        "shape": "donut",
        "layers": [
            {
                "layerId": layer_id,
                "primaryGroups": [terms_id],
                "metrics": [count_id],
                "numberDisplay": "percent",
                "categoryDisplay": "default",
                "legendDisplay": "default",
                "nestedLegend": False,
                "layerType": "data",
                "colorMapping": {
                    "assignments": [],
                    "specialAssignments": [
                        {
                            "rule": {"type": "other"},
                            "color": {"type": "loop"},
                            "touched": False,
                        }
                    ],
                    "paletteId": "default",
                    "colorMode": {"type": "categorical"},
                },
            }
        ],
    }
    attributes = _lens_attributes(
        title=title,
        visualization_type="lnsPie",
        layer_id=layer_id,
        layer_columns=columns,
        column_order=[terms_id, count_id],
        visualization=visualization,
    )
    return _lens_panel(panel_id, title, attributes, x=x, y=y, w=24, h=12)


def _search_panel(panel_id: str, title: str, *, y: int) -> dict[str, Any]:
    return {
        "type": "search",
        "title": title,
        "panelRefName": f"panel_{panel_id}",
        "embeddableConfig": {
            "description": "",
            "enhancements": {"dynamicActions": {"events": []}},
        },
        "panelIndex": panel_id,
        "gridData": {"i": panel_id, "y": y, "x": 0, "w": 48, "h": 18},
    }


# ---------------------------------------------------------------------------
# Dashboard
# ---------------------------------------------------------------------------


def build_dashboard_objects() -> list[dict[str, Any]]:
    """Return saved objects: data view, saved search and dashboard."""
    now = _now_iso()

    lens_panels = [
        # Hàng 1: 4 KPI metric (grid rộng 48 cột)
        _metric_panel(
            "p-metric-total",
            "Tổng sự cố",
            "Sự cố",
            "",
            x=0,
            y=0,
        ),
        _metric_panel(
            "p-metric-confirmed",
            "Confirmed (Snort + ML)",
            "Confirmed",
            'status: "Confirmed"',
            x=12,
            y=0,
        ),
        _metric_panel(
            "p-metric-signature",
            "Signature-only (chỉ Snort)",
            "Signature-only",
            'status: "Signature-only"',
            x=24,
            y=0,
        ),
        _metric_panel(
            "p-metric-anomaly",
            "Anomaly-only (chỉ ML)",
            "Anomaly-only",
            'status: "Anomaly-only"',
            x=36,
            y=0,
        ),
        # Hàng 2: timeline + donut trạng thái
        _timeseries_panel(
            "p-timeseries",
            "Sự cố theo thời gian & trạng thái",
            x=0,
            y=6,
        ),
        _donut_panel(
            "p-status-donut",
            "Phân bố theo trạng thái",
            field="status",
            column_label="Trạng thái",
            size=5,
            x=24,
            y=6,
        ),
        # Hàng 3: top attacker + category
        _horizontal_bar_panel(
            "p-top-attackers",
            "Top 10 IP tấn công",
            field="attacker_ip",
            column_label="IP tấn công",
            metric_label="Số sự cố",
            size=10,
            x=0,
            y=18,
        ),
        _donut_panel(
            "p-category-donut",
            "Phân bố loại tấn công",
            field="category",
            column_label="Loại tấn công",
            size=10,
            x=24,
            y=18,
        ),
        # Hàng 4: top target + mức ưu tiên (confidence)
        _horizontal_bar_panel(
            "p-top-targets",
            "Top 10 IP mục tiêu",
            field="target_ip",
            column_label="IP mục tiêu",
            metric_label="Số sự cố",
            size=10,
            x=0,
            y=30,
        ),
        _donut_panel(
            "p-confidence-donut",
            "Mức ưu tiên",
            field="confidence",
            column_label="Mức ưu tiên",
            size=5,
            x=24,
            y=30,
        ),
    ]

    search_panel_id = "p-recent-incidents"
    search_panel = _search_panel(
        search_panel_id, "Chi tiết sự cố gần đây", y=42
    )

    dashboard_references: list[dict[str, str]] = []
    for panel in lens_panels:
        panel_id = panel["panelIndex"]
        attributes = panel["embeddableConfig"]["attributes"]
        for ref in attributes["references"]:
            dashboard_references.append(
                {
                    "id": ref["id"],
                    "name": f"{panel_id}:{ref['name']}",
                    "type": ref["type"],
                }
            )
    dashboard_references.append(
        {
            "id": SEARCH_ID,
            "name": f"{search_panel_id}:{search_panel['panelRefName']}",
            "type": "search",
        }
    )

    panels = lens_panels + [search_panel]
    dashboard = _object(
        obj_type="dashboard",
        obj_id=DASHBOARD_ID,
        attributes={
            "controlGroupInput": {
                "chainingSystem": "HIERARCHICAL",
                "controlStyle": "oneLine",
                "ignoreParentSettingsJSON": (
                    '{"ignoreFilters":false,"ignoreQuery":false,'
                    '"ignoreTimerange":false,"ignoreValidations":false}'
                ),
                "panelsJSON": "{}",
                "showApplySelections": False,
            },
            "description": (
                "Tổng hợp các sự cố đã đối chiếu giữa Snort 3 và nhánh ML "
                "(index ids-correlated-*)"
            ),
            "kibanaSavedObjectMeta": {
                "searchSourceJSON": (
                    '{"filter":[],"query":{"query":"","language":"kuery"}}'
                )
            },
            "optionsJSON": (
                '{"useMargins":true,"syncColors":false,"syncCursor":true,'
                '"syncTooltips":false,"hidePanelTitles":false}'
            ),
            "panelsJSON": json.dumps(panels, ensure_ascii=False, separators=(",", ":")),
            "refreshInterval": {"pause": False, "value": 30000},
            "timeFrom": "now-30d",
            "timeRestore": True,
            "timeTo": "now",
            "title": "Hybrid IDS — Alert Correlation",
            "version": 3,
        },
        references=dashboard_references,
        type_migration_version=DASHBOARD_MIGRATION_VERSION,
        now=now,
    )

    return [_data_view_object(now), _search_object(now), dashboard]


def objects_to_ndjson(objects: list[dict[str, Any]]) -> str:
    lines = [
        json.dumps(obj, ensure_ascii=False, separators=(",", ":"))
        for obj in objects
    ]
    return "\n".join(lines) + "\n"


def write_ndjson(path: str | Path) -> None:
    content = objects_to_ndjson(build_dashboard_objects())
    if str(path) == "-":
        sys.stdout.write(content)
        return
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(content, encoding="utf-8")
    print(f"Đã ghi {destination} ({len(content.splitlines())} saved objects)")


# ---------------------------------------------------------------------------
# HTTP / Kibana
# ---------------------------------------------------------------------------


def _ssl_context(insecure: bool) -> ssl.SSLContext | None:
    if not insecure:
        return None
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def _request(
    method: str,
    url: str,
    *,
    body: bytes | str | None = None,
    headers: dict[str, str] | None = None,
    username: str | None = None,
    password: str | None = None,
    api_key: str | None = None,
    insecure: bool = False,
    timeout: float = 30.0,
) -> tuple[int, str]:
    hdrs = dict(headers or {})
    if username:
        token = base64.b64encode(
            f"{username}:{password or ''}".encode("utf-8")
        ).decode("ascii")
        hdrs["Authorization"] = f"Basic {token}"
    elif api_key:
        hdrs["Authorization"] = (
            api_key if api_key.lower().startswith("apikey ") else f"ApiKey {api_key}"
        )

    data = body.encode("utf-8") if isinstance(body, str) else body
    request = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    ctx = _ssl_context(insecure) if url.startswith("https://") else None
    kwargs: dict[str, Any] = {"timeout": timeout}
    if ctx is not None:
        kwargs["context"] = ctx
    try:
        with urllib.request.urlopen(request, **kwargs) as response:
            return response.status, response.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")
    except urllib.error.URLError as exc:
        return 0, str(exc.reason)


def _base_url(url: str, space_id: str | None) -> str:
    base = url.rstrip("/")
    if space_id:
        base = f"{base}/s/{space_id}"
    return base


def wait_for_kibana(
    base_url: str,
    *,
    timeout: float,
    username: str | None,
    password: str | None,
    api_key: str | None,
    insecure: bool,
) -> None:
    deadline = time.time() + max(0.0, timeout)
    attempt = 0
    last = "chưa gọi được API"
    while True:
        attempt += 1
        status, body = _request(
            "GET",
            f"{base_url}/api/status",
            username=username,
            password=password,
            api_key=api_key,
            insecure=insecure,
            timeout=10.0,
        )
        if status == 200:
            version = ""
            try:
                payload = json.loads(body)
                version = str(payload.get("version", {}).get("number") or "")
            except (ValueError, AttributeError):
                pass
            suffix = f" (Kibana {version})" if version else ""
            print(f"Kibana sẵn sàng tại {base_url}{suffix}")
            return
        if status in (401, 403):
            raise RuntimeError(
                f"Kibana trả HTTP {status}. Kiểm tra --username/--password "
                f"hoặc --api-key."
            )
        last = f"HTTP {status}: {body[:200]}" if status else f"lỗi kết nối: {body}"
        if time.time() >= deadline:
            raise RuntimeError(
                f"Kibana chưa sẵn sàng tại {base_url} ({last}). "
                f"Kiểm tra systemctl status kibana hoặc thử lại với --wait."
            )
        if attempt == 1:
            print(f"Đang chờ Kibana tại {base_url} ...")
        time.sleep(2.0)


def import_dashboard(
    base_url: str,
    ndjson_content: str,
    *,
    filename: str,
    username: str | None,
    password: str | None,
    api_key: str | None,
    insecure: bool,
) -> dict[str, Any]:
    boundary = f"----hybrid-ids-kibana-{uuid.uuid4().hex}"
    b = boundary.encode("ascii")
    content = ndjson_content.encode("utf-8")
    body = b"".join(
        [
            b"--" + b + b"\r\n",
            (
                f'Content-Disposition: form-data; name="file"; '
                f'filename="{filename}"\r\n'
            ).encode("utf-8"),
            b"Content-Type: application/x-ndjson\r\n\r\n",
            content,
            b"\r\n--" + b + b"--\r\n",
        ]
    )
    url = f"{base_url}/api/saved_objects/_import?overwrite=true"
    status, response = _request(
        "POST",
        url,
        body=body,
        headers={
            "kbn-xsrf": "true",
            "Content-Type": f"multipart/form-data; boundary={boundary}",
        },
        username=username,
        password=password,
        api_key=api_key,
        insecure=insecure,
        timeout=60.0,
    )
    try:
        payload = json.loads(response)
    except ValueError:
        raise RuntimeError(
            f"Import thất bại (HTTP {status}): {response[:1000]}"
        ) from None
    if status != 200 or not payload.get("success"):
        errors = payload.get("errors") or []
        raise RuntimeError(
            f"Import thất bại (HTTP {status}): "
            f"{json.dumps(errors or payload, ensure_ascii=False)[:1500]}"
        )
    return payload


def refresh_data_view_fields(
    base_url: str,
    *,
    username: str | None,
    password: str | None,
    api_key: str | None,
    insecure: bool,
) -> bool:
    """Reload field list của data view từ mapping Elasticsearch.

    Bắt buộc sau khi import nếu index ``ids-correlated-*`` chưa tồn tại lúc
    import: data view sẽ có field list rỗng và Lens báo "Saved field ...
    invalid for use with Terms aggregation".
    """
    status, response = _request(
        "POST",
        f"{base_url}/api/data_views/data_view/{DATA_VIEW_ID}",
        body=json.dumps({"data_view": {}, "refresh_fields": True}),
        headers={"kbn-xsrf": "true", "Content-Type": "application/json"},
        username=username,
        password=password,
        api_key=api_key,
        insecure=insecure,
        timeout=30.0,
    )
    if status == 200:
        print(f"Đã refresh fields cho data view {INDEX_PATTERN}")
        return True
    print(
        f"[warn] Không refresh được fields data view (HTTP {status}): "
        f"{response[:300]}",
        file=sys.stderr,
    )
    return False


def delete_dashboard(
    base_url: str,
    *,
    username: str | None,
    password: str | None,
    api_key: str | None,
    insecure: bool,
) -> None:
    targets = [
        ("dashboard", DASHBOARD_ID),
        ("search", SEARCH_ID),
        ("index-pattern", DATA_VIEW_ID),
    ]
    for obj_type, obj_id in targets:
        status, body = _request(
            "DELETE",
            f"{base_url}/api/saved_objects/{obj_type}/{obj_id}",
            headers={"kbn-xsrf": "true"},
            username=username,
            password=password,
            api_key=api_key,
            insecure=insecure,
        )
        if status == 200:
            print(f"Đã xoá {obj_type}/{obj_id}")
        elif status == 404:
            print(f"Không tồn tại {obj_type}/{obj_id} (bỏ qua)")
        else:
            print(
                f"[warn] Không xoá được {obj_type}/{obj_id}: HTTP {status} "
                f"{body[:200]}",
                file=sys.stderr,
            )


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Tạo / import dashboard Kibana cho index ids-correlated-*"
    )
    parser.add_argument(
        "--kibana-url",
        default=os.environ.get("KIBANA_URL", DEFAULT_KIBANA_URL),
        help=f"URL Kibana (mặc định {DEFAULT_KIBANA_URL}, env KIBANA_URL)",
    )
    parser.add_argument(
        "--username",
        default=os.environ.get("KIBANA_USERNAME"),
        help="Basic Auth username (env KIBANA_USERNAME)",
    )
    parser.add_argument(
        "--password",
        default=os.environ.get("KIBANA_PASSWORD"),
        help="Basic Auth password (env KIBANA_PASSWORD)",
    )
    parser.add_argument(
        "--api-key",
        default=os.environ.get("KIBANA_API_KEY"),
        help="Kibana API key (env KIBANA_API_KEY)",
    )
    parser.add_argument(
        "--space-id",
        default=os.environ.get("KIBANA_SPACE_ID"),
        help="Kibana space id (mặc định: default space)",
    )
    parser.add_argument(
        "--insecure",
        action="store_true",
        help="Bỏ kiểm tra TLS (chỉ dùng cho lab có chứng chỉ tự ký)",
    )
    parser.add_argument(
        "--wait",
        type=float,
        default=0.0,
        help="Chờ Kibana sẵn sàng tối đa bao nhiêu giây (0 = không chờ)",
    )
    parser.add_argument(
        "--write-ndjson",
        metavar="PATH",
        default=None,
        help=(
            "Chỉ ghi saved objects ra file NDJSON (dùng '-' để in ra stdout) "
            "để import thủ công trong Kibana UI"
        ),
    )
    parser.add_argument(
        "--delete",
        action="store_true",
        help="Xoá dashboard/data view đã tạo (không xoá dữ liệu trong ES)",
    )
    parser.add_argument(
        "--refresh-fields",
        action="store_true",
        help=(
            "Chỉ refresh danh sách fields của data view ids-correlated-* "
            "(dùng khi Lens báo field invalid for Terms aggregation)"
        ),
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")

    args = build_parser().parse_args(argv)

    if args.write_ndjson is not None:
        write_ndjson(args.write_ndjson)
        return 0

    base_url = _base_url(args.kibana_url, args.space_id)
    auth = {
        "username": args.username,
        "password": args.password,
        "api_key": args.api_key,
        "insecure": args.insecure,
    }
    try:
        if args.delete:
            delete_dashboard(base_url, **auth)
            return 0

        wait_for_kibana(base_url, timeout=args.wait, **auth)
        if args.refresh_fields:
            ok = refresh_data_view_fields(base_url, **auth)
            return 0 if ok else 1

        ndjson_content = objects_to_ndjson(build_dashboard_objects())
        payload = import_dashboard(
            base_url,
            ndjson_content,
            filename=DEFAULT_NDJSON.name,
            **auth,
        )
        count = payload.get("successCount", len(payload.get("successResults", [])))
        print(f"Đã import {count} saved objects vào Kibana")
        if not refresh_data_view_fields(base_url, **auth):
            print(
                "Gợi ý: chạy lại sau khi index ids-correlated-* đã có dữ liệu: "
                "python3 setup_kibana.py --kibana-url ... --refresh-fields",
                file=sys.stderr,
            )
        print(f"Dashboard: {base_url}/app/dashboards#/view/{DASHBOARD_ID}")
        print(f"Data view: {INDEX_PATTERN} (time field: @timestamp)")
        print(
            "Lưu ý: dashboard mặc định xem 30 ngày gần nhất; dữ liệu nằm trong "
            "index ids-correlated-*."
        )
        return 0
    except (RuntimeError, OSError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
