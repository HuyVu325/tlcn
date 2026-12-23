# Alert Correlation worker

Đối chiếu alert của **Snort 3** (`ids-alerts-*`) và **nhánh ML** (`ids-ml-alerts-*`) trong
Elasticsearch, gom thành *sự cố* (incident) và ghi vào `ids-correlated-YYYY.MM.DD`.

| Trạng thái | Khi nào | Mức ưu tiên (`confidence`) |
|---|---|---|
| `Confirmed` | cả Snort và ML cùng phát hiện | high |
| `Signature-only` | chỉ Snort phát hiện | medium |
| `Anomaly-only` | chỉ ML phát hiện — có thể là tấn công chưa có rule **hoặc** báo động giả | low |

`high`/`medium`/`low`.

Chỉ dùng thư viện chuẩn Python 3.10+.

## Các file

| File | Nhiệm vụ |
|---|---|
| `correlate.py` | Dòng lệnh, chọn chế độ chạy (`--setup`, `--once`, `--since`…) |
| `config.py` | Cấu hình mặc định, đọc `config.json` |
| `models.py` | `Alert` (một cảnh báo), `Incident` (một sự cố), ba trạng thái |
| `normalize.py` | Chuyển alert Snort/ML gốc thành `Alert` chung, đảo chiều alert ML |
| `engine.py` | Lõi đối chiếu: chuẩn hóa → lọc phạm vi → ghép từng cặp alert → gom sự cố → chốt sự cố |
| `es_client.py` | Đọc/ghi Elasticsearch, index template |
| `evaluate.py` | Chấm Snort / ML / Hybrid bằng ground-truth: Precision, Recall, F1, FPR |
| `ids-correlation.service`, `install_service.sh` | Chạy worker nền bằng systemd trên máy IDS |

## Cách đối chiếu

1. **Chuẩn hóa chiều tấn công.**
   - Snort: dùng `attacker_ip`/`target_ip` mà shipper đã chuẩn hóa theo trường `dir`.
   - ML: `src_ip` → attacker, `dst_ip` → target. Nếu nguồn thuộc `home_net` còn đích ở ngoài
     (vd Victim trả lời Hacker trong alert cửa sổ) thì **đảo chiều** (`ml_direction_swapped`).
     Không đảo khi đích là multicast/broadcast (mDNS `224.0.0.251`, DHCP `255.255.255.255`…),
     vì đó không phải một máy nên không thể là kẻ tấn công.
2. **Phạm vi.** Mặc định chỉ giữ alert có target thuộc `home_net`, cùng phạm vi với `HOME_NET`
   của Snort. Alert ngoài phạm vi (vd mDNS tới `224.0.0.251`) được đếm vào `out_of_scope`.
3. **Khóa đối chiếu = (attacker_ip, target_ip)**, không dùng 5-tuple: alert Snort theo tốc độ
   chỉ mang 5-tuple của một gói, alert cửa sổ của ML không có cổng nguồn.
4. **Thời gian = thời điểm sự kiện**: Snort `@timestamp` (một thời điểm); ML
   `[flow_start_time, flow_end_time]` (một khoảng: flow, hoặc cửa sổ 60 s).
5. **Ghép từng cặp alert theo thời gian chồng nhau.** Trong mỗi cặp (attacker, target):
   - alert Snort **đã ghép** nếu thời điểm của nó nằm trong khoảng của ít nhất một alert ML,
     nới mỗi bên `match_tolerance_seconds` (mặc định 5 s, bù lệch đồng hồ);
   - alert ML **đã ghép** nếu trong khoảng của nó có ít nhất một alert Snort.
6. **Gom thành sự cố.** Alert được chia ba nhóm — đã ghép, chỉ Snort, chỉ ML — rồi trong từng
   nhóm, alert cách nhau ≤ `merge_gap_seconds` (60 s) được gộp thành một sự cố. Nhóm đã ghép cho
   sự cố `Confirmed`, hai nhóm còn lại cho `Signature-only` và `Anomaly-only`. Ví dụ:

   ```
   Phút:          02:47        02:48        02:49        02:50
   ML (cửa sổ):  [=========]  [=========]  [=========]
   Snort:          x  x x                                  x
   Kết quả:      Confirmed    Anomaly-only (02:48–02:49)    Signature-only
                 (flood)      (slowloris, không có rule)     (brute force)
   ```

   Hai alert chỉ nằm *gần* nhau (vd báo nhầm của Snort và của ML cách nhau 20 s) không thành
   `Confirmed`; phần tấn công chỉ ML thấy chạy liền sau một đợt có rule vẫn hiện thành
   `Anomaly-only` riêng.
7. **Grace period** (`finalize_delay_seconds`): nhánh ML trễ hơn Snort (pcap 60 s +
   CICFlowMeter + suy luận), nên sự cố chỉ được chốt khi đã qua khoảng này kể từ alert cuối.
   Mặc định 120 s, lớn hơn P95 độ trễ ML đo được ở lượt 16/12 (89 s).
8. **Ghi kết quả.** Mỗi vòng đọc lại `lookback_seconds` gần nhất và tính lại từ đầu. Sự cố có
   `_id` cố định = SHA-256 của (attacker, target, thời điểm bắt đầu), nên chạy lại chỉ ghi đè,
   không tạo bản trùng.

### Tham số chính (`config.py`, ghi đè trong `config.json`)

| Khóa | Mặc định | Ý nghĩa |
|---|---|---|
| `home_net` | `["192.168.189.138/32"]` | Tài sản cần bảo vệ, giống `HOME_NET` của Snort |
| `match_tolerance_seconds` | 5 | Sai số khi ghép alert Snort với khoảng của alert ML |
| `merge_gap_seconds` | 60 | Khoảng cách tối đa giữa hai alert để gộp chung một sự cố |
| `finalize_delay_seconds` | 120 | Grace period trước khi chốt sự cố |
| `poll_seconds` | 30 | Chu kỳ chạy |
| `lookback_seconds` | 7200 | Mỗi vòng đọc lại bao nhiêu giây gần nhất |
| `max_alerts_per_query` | 10000 | Số alert tối đa đọc mỗi nhánh một lần |

## Chạy

```bash
cd correlation
python3 correlate.py --setup                          # tạo index template (1 lần)
python3 correlate.py --config config.json             # chạy liên tục, mỗi 30 s một vòng
python3 correlate.py --config config.json --once      # chạy một vòng
```

Chạy nền bằng service (trên máy IDS, giống `ids-shipper`):

```bash
sudo bash install_service.sh            # chép code vào /opt/hybrid-ids/correlation, bật service
systemctl status ids-correlation
journalctl -u ids-correlation -f        # mỗi 30 s một dòng "vòng đối chiếu: {...}"
sudo bash install_service.sh --remove   # gỡ
```

Service tự tạo index template mỗi lần khởi động, chạy bằng user tạm (không cần root).
Sửa code xong thì chạy lại `sudo bash install_service.sh` để cập nhật. `config.json` trong
`/opt/hybrid-ids/correlation` chỉ được chép lần đầu; muốn đổi cấu hình thì sửa file đó rồi
`sudo systemctl restart ids-correlation`.

Chế độ batch — xử lý trọn một khoảng thời gian sau một lần thí nghiệm:

```bash
python3 correlate.py --config config.json \
    --since 2026-12-11T09:20:00Z --until 2026-12-11T09:40:00Z
python3 correlate.py ... --dry-run                     # chỉ in kết quả, không ghi ES
```

Xem kết quả:

```bash
curl -s 'localhost:9200/ids-correlated-*/_search?size=0' -H 'Content-Type: application/json' \
  -d '{"aggs":{"s":{"terms":{"field":"status"}}}}'
```

## Hiển thị trên Kibana

Dashboard **Hybrid IDS — Alert Correlation** hiển thị dữ liệu `ids-correlated-*`
(KPI theo trạng thái, timeline, top attacker/target, phân bố category/confidence
và bảng chi tiết sự cố). Cài đặt và import tự động:

```bash
sudo bash ../kibana/install_kibana.sh
# hoặc nếu đã có Kibana:
python3 ../kibana/setup_kibana.py --kibana-url http://localhost:5601
```

Mở `http://<IP-máy-IDS>:5601/app/dashboards#/view/ids-correlated-dashboard`.
Chi tiết xem [`../kibana/README.md`](../kibana/README.md).

## Đánh giá (`evaluate.py`)

Chấm từng **ô = (IP, phút UTC)**: một IP trong một phút tính một lần, dù có 1 hay 1.000 alert,
nên Snort (ít alert nhờ `event_filter`) và ML (nhiều alert theo flow) được so công bằng.

| Nguồn | Dùng để |
|---|---|
| `attack_logs/attack_*.csv` (`test_attacks.sh`, máy Hacker) | đánh dấu ô **tấn công** + loại tấn công |
| `benign_logs/benign_*.csv` (`benign_traffic.sh`, máy Client) | đánh dấu ô **bình thường** |
| `ids-alerts-*`, `ids-ml-alerts-*` | ô nào Snort / ML báo |

Hệ thống được chấm: `Snort`, `ML` (cùng `ML-flow`, `ML-window`), `Hybrid-AND` (cả hai cùng báo
trong ô, tương ứng *Confirmed*), `Hybrid-OR` (một trong hai báo). `evaluate.py` tự tính từ alert
gốc theo ô, không đọc `ids-correlated-*`, nên đổi cách ghép của worker không làm đổi bảng điểm.
Quy ước:

- Chỉ chấm ô có trong ground-truth; IP khác (gateway, mDNS…) không được chấm.
- Hoạt động kéo dài qua ranh giới phút thì mọi phút nó chạm tới đều được tính.
- Ô vừa có tấn công vừa có hoạt động bình thường tính là tấn công.
- Alert ML có nguồn là Victim được đảo chiều như worker.

Mỗi lần thí nghiệm lưu trong một thư mục `~/eval/run_<ngày>_<giờ>/` trên máy IDS
(ngày giờ UTC lúc bắt đầu tấn công, vd `run_20261213_0816`):

```
~/eval/run_20261213_0816/
├── attack/        # attack_*.csv chép từ máy Hacker (snort/scripts/attack_logs/)
├── benign/        # benign_*.csv chép từ máy Client (snort/scripts/benign_logs/)
├── ketqua.json    # do evaluate.py ghi
├── ketqua.txt     # bảng kết quả (tee)
└── o.csv          # kết quả từng ô
```

```bash
R=~/eval/run_20261213_0816
mkdir -p $R/attack $R/benign
# chép CSV về, vd: scp <hacker>:tlcn/snort/scripts/attack_logs/*.csv $R/attack/
#                  scp <client>:tlcn/snort/scripts/benign_logs/*.csv $R/benign/
python3 evaluate.py --config config.json \
    --attack-logs $R/attack --benign-logs $R/benign \
    --json-out $R/ketqua.json --cells-csv $R/o.csv | tee $R/ketqua.txt
```

**Chấm trước khi reset.** `evaluate.py` đọc alert trong Elasticsearch; `snort/scripts/reset_demo.sh`
xoá các index đó nên sau reset không chấm lại được.

In ra: (1) TP/FP/FN/TN, Precision, Recall, F1, FPR và cận trên 95% của FPR cho từng hệ thống,
kèm "FPR giảm (ML → Hybrid-AND)" so với mục tiêu ≥ 20%; (2) Recall theo loại tấn công;
(3) Recall theo từng bước tấn công; (4) các ô bình thường bị báo nhầm; (5) các ô tấn công cả
hai nhánh bỏ sót; và độ trễ của ML (để chọn grace period). Khoảng thời gian mặc định lấy theo
ground-truth; đổi bằng `--since` / `--until`.

## Hạn chế đã biết

- Một đợt tấn công bị tách thành nhiều sự cố theo trạng thái. Muốn xem cả 
  chiến dịch thì lọc theo `attacker_ip` trên Kibana.
- Ghép chỉ dựa vào cặp IP và thời gian, không xét loại tấn công: alert SSH của Snort và alert
  flood của ML trong cùng khoảng thời gian vẫn thành `Confirmed`.
- Nếu alert ML đến muộn hơn grace period, sự cố đã chốt (vd `Signature-only`) có thể được tính
  lại thành `Confirmed` với thời điểm bắt đầu khác, tức `_id` khác; document cũ vẫn nằm lại trong
  ES. Grace period đặt lớn hơn P95 độ trễ ML để giảm trường hợp này.
- Mỗi lần đọc tối đa `max_alerts_per_query` alert mỗi nhánh (mặc định 10.000); vượt quá sẽ có
  cảnh báo trong log.

## Test

Chạy bằng pytest có sẵn trong môi trường của ML:

```bash
cd correlation
~/tlcn/ML_Branch/.venv/bin/python -m pytest -q -p no:cacheprovider tests   # mong đợi: 36 passed
```

Hoặc cài pytest cho Python hệ thống: `sudo apt-get install -y python3-pytest` rồi
`python3 -m pytest -q -p no:cacheprovider tests`.
