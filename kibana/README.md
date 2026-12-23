# Kibana — Dashboard Alert Correlation

Bộ cấu hình Kibana để hiển thị các sự cố đã đối chiếu trong Elasticsearch
(index `ids-correlated-*`, do `correlation/correlate.py` ghi).

## Dashboard có gì

Dashboard **Hybrid IDS — Alert Correlation** (`ids-correlated-dashboard`) gồm:

| Panel | Nội dung |
|---|---|
| 4 thẻ KPI | Tổng sự cố, `Confirmed`, `Signature-only`, `Anomaly-only` |
| Sự cố theo thời gian & trạng thái | Bar chart theo thời gian (`@timestamp`), tô theo `status` |
| Phân bố theo trạng thái | Donut theo `status` |
| Top 10 IP tấn công | Horizontal bar theo `attacker_ip` |
| Phân bố loại tấn công | Donut theo `category` (`ddos`, `port-scan`, `brute-force`, `multiple`, `unknown`) |
| Top 10 IP mục tiêu | Horizontal bar theo `target_ip` |
| Mức ưu tiên | Donut theo `confidence` (`high`, `medium`, `low`) |
| Chi tiết sự cố gần đây | Bảng Discover (saved search) các sự cố mới nhất |

Các trường hiển thị trong bảng chi tiết: `@timestamp`, `status`, `category`,
`attacker_ip`, `target_ip`, `confidence`, `snort_alert_count`,
`ml_alert_count`, `ml_max_score`, `duration_seconds`.

Mặc định dashboard xem **30 ngày gần nhất**, tự refresh mỗi **30 giây**.
Đổi khoảng thời gian ở thanh time picker phía trên bên phải.

## Cài đặt nhanh trên máy IDS (Ubuntu 22.04)

Một lệnh cài Kibana 8.x (ưu tiên đúng phiên bản với Elasticsearch đã cài),
cấu hình trỏ về `http://localhost:9200` rồi tự import dashboard:

```bash
cd /path/to/repo
sudo bash kibana/install_kibana.sh
```

Tùy chọn:

```bash
# Kibana lắng nghe localhost thay vì 0.0.0.0
sudo KIBANA_HOST=127.0.0.1 bash kibana/install_kibana.sh

# Chỉ cài Kibana, không import dashboard
sudo SKIP_DASHBOARD=1 bash kibana/install_kibana.sh

# Elasticsearch ở máy khác
sudo ES_URL=http://192.168.189.174:9200 bash kibana/install_kibana.sh
```

Sau khi xong, mở:

```text
http://<IP-máy-IDS>:5601/app/dashboards#/view/ids-correlated-dashboard
```

> **Lab không bật xác thực** (giống `snort/scripts/setup.sh` đang tắt security
> cho Elasticsearch) nên Kibana cũng không có login. Chỉ dùng trong mạng lab;
> nếu mở ra mạng ngoài, hãy bật security hoặc đổi `KIBANA_HOST=127.0.0.1`.

## Đã có Kibana sẵn

### Cách 1: Import bằng script (khuyên dùng)

Script chỉ dùng thư viện chuẩn Python, tự tạo data view + saved search +
dashboard rồi gọi `POST /api/saved_objects/_import?overwrite=true`:

```bash
# Kibana không bật security
python3 kibana/setup_kibana.py --kibana-url http://localhost:5601

# Chờ Kibana vừa khởi động xong (tối đa 180 giây)
python3 kibana/setup_kibana.py --kibana-url http://localhost:5601 --wait 180

# Kibana bật Basic Auth hoặc API key
python3 kibana/setup_kibana.py \
    --kibana-url http://localhost:5601 \
    --username elastic --password 'matkhau'
python3 kibana/setup_kibana.py \
    --kibana-url http://localhost:5601 \
    --api-key 'base64(id:key)'

# Dùng space khác space mặc định
python3 kibana/setup_kibana.py \
    --kibana-url http://localhost:5601 --space-id hybrid-ids
```

Có thể truyền qua biến môi trường: `KIBANA_URL`, `KIBANA_USERNAME`,
`KIBANA_PASSWORD`, `KIBANA_API_KEY`, `KIBANA_SPACE_ID`; thêm `--insecure` nếu
Kibana dùng HTTPS chứng chỉ tự ký.

Gỡ dashboard (không xoá dữ liệu trong Elasticsearch):

```bash
python3 kibana/setup_kibana.py --kibana-url http://localhost:5601 --delete
```

### Cách 2: Import thủ công trong Kibana UI

File `kibana/ids-correlation-dashboard.ndjson` đã được tạo sẵn, gồm 3 saved
objects: data view `ids-correlated-*`, saved search bảng sự cố và dashboard.

1. Vào **Stack Management → Saved Objects → Import**
2. Chọn `kibana/ids-correlation-dashboard.ndjson`
3. Chọn **Overwrite** nếu đã import trước đó
4. Mở **Analytics → Dashboard → Hybrid IDS — Alert Correlation**

## Cập nhật / chỉnh sửa dashboard

Toàn bộ định nghĩa dashboard nằm trong `kibana/setup_kibana.py`. Muốn sửa
panel/thêm biểu đồ thì sửa code rồi sinh lại file NDJSON:

```bash
python3 kibana/setup_kibana.py --write-ndjson kibana/ids-correlation-dashboard.ndjson
# rồi import lại
python3 kibana/setup_kibana.py --kibana-url http://localhost:5601
```

Các saved object id cố định:

| Loại | ID | Vai trò |
|---|---|---|
| `index-pattern` (data view) | `ids-correlated-data-view` | Data view `ids-correlated-*`, time field `@timestamp` |
| `search` | `ids-correlated-recent-incidents-search` | Bảng Discover các sự cố gần đây |
| `dashboard` | `ids-correlated-dashboard` | Dashboard tổng hợp |

Dashboard dùng panel Lens **by value** (nhúng trong `panelsJSON`), nên không
cần tạo saved object `lens` riêng.

## Kiểm tra & xử lý sự cố

```bash
# Kibana đã chạy chưa?
curl -s http://localhost:5601/api/status | python3 -m json.tool | head

# Service Kibana
systemctl status kibana --no-pager
journalctl -u kibana -n 100 --no-pager

# Có dữ liệu correlation trong ES chưa?
curl -s 'http://localhost:9200/_cat/indices/ids-correlated-*?v'
curl -s 'http://localhost:9200/ids-correlated-*/_search?size=1&pretty'
```

- **Dashboard trống**: kiểm tra đã chạy `correlation/correlate.py` ít nhất một
  lần và index `ids-correlated-*` có document; mở rộng time picker (mặc định
  30 ngày). Xem `python3 correlation/correlate.py --config correlation/config.json --since ... --until ...`.
- **Import lỗi 400/409**: chạy lại với `--kibana-url` và kiểm tra Kibana đã
  sẵn sàng (`--wait 180`); script đã dùng `overwrite=true` nên import lại an
  toàn.
- **401/403**: Kibana đang bật security — truyền `--username/--password` hoặc
  `--api-key`.
- **Lỗi `Saved field "status" ... is invalid for use with the "Terms" aggregation`**:
  có 2 nguyên nhân thường gặp:
  1. Data view được import lúc index `ids-correlated-*` chưa tồn tại nên field
     list rỗng/cũ. Refresh fields:
     ```bash
     python3 kibana/setup_kibana.py \
       --kibana-url http://localhost:5601 --refresh-fields
     ```
     (hoặc **Stack Management → Data Views → Hybrid IDS — Correlated Incidents →
     Refresh fields**).
  2. Index `ids-correlated-*` bị tạo bằng dynamic mapping (không có index
     template) nên `status`/`category`/`confidence` bị map thành `text` thay vì
     `keyword`. Kiểm tra mapping:
     ```bash
     curl -s 'http://localhost:9200/ids-correlated-*/_mapping?pretty'
     ```
     Nếu thấy `status` là `text` + subfield `.keyword`, cần tạo template rồi
     xoá index cũ và chạy lại correlation để tạo lại index đúng mapping:
     ```bash
     cd correlation
     python3 correlate.py --config config.json --setup
     curl -s -X DELETE 'http://localhost:9200/ids-correlated-*'
     python3 correlate.py --config config.json \
       --since 2026-12-15T08:00:00Z
     curl -s -X POST 'http://localhost:5601/api/data_views/data_view/ids-correlated-data-view' \
       -H 'kbn-xsrf: true' -H 'Content-Type: application/json' \
       -d '{"data_view": {}, "refresh_fields": true}'
     ```
     Mapping đúng phải có `status`, `category`, `confidence` là `keyword`;
     `attacker_ip`, `target_ip` là `ip`; `@timestamp` là `date`.
- **Sai dữ liệu hiển thị**: refresh data view trong
  **Stack Management → Data Views → Hybrid IDS — Correlated Incidents** (nút
  Refresh fields) sau khi index mapping thay đổi; dữ liệu trong ES vẫn giữ
  nguyên.
- **Phiên bản Kibana**: bộ saved objects dùng format Kibana 8.x (đã đối chiếu
  format export của Kibana 8.18/8.19). `install_kibana.sh` tự cài đúng phiên
  bản với Elasticsearch đang dùng (ví dụ 8.19.26).
