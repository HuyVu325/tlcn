# Alert Correlation worker

Đối chiếu alert của **Snort 3** (`ids-alerts-*`) và **nhánh ML** (`ids-ml-alerts-*`) trong
Elasticsearch, gom thành *sự cố* (incident) và ghi vào `ids-correlated-YYYY.MM.DD`.

| Trạng thái | Khi nào | Tin cậy |
|---|---|---|
| `Confirmed` | cả Snort và ML cùng phát hiện | high (0.9) |
| `Signature-only` | chỉ Snort phát hiện | medium (0.7) |
| `Anomaly-only` | chỉ ML phát hiện — có thể là tấn công chưa có rule **hoặc** báo động giả | low (0.4) |

Chỉ dùng thư viện chuẩn Python 3.10+.

## Các file

| File | Nhiệm vụ |
|---|---|
| `correlate.py` | Dòng lệnh, chọn chế độ chạy (`--setup`, `--once`, `--since`…) |
| `config.py` | Cấu hình mặc định, đọc `config.json` |
| `models.py` | `Alert` (một cảnh báo), `Incident` (một sự cố), ba trạng thái |
| `normalize.py` | Chuyển alert Snort/ML gốc thành `Alert` chung, đảo chiều alert ML |
| `engine.py` | Lõi đối chiếu: chuẩn hóa → lọc phạm vi → gom sự cố → chốt sự cố |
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
4. **Thời gian = thời điểm sự kiện**: Snort `@timestamp`; ML `[flow_start_time, flow_end_time]`
   (flow, hoặc cửa sổ 60 s). Alert cùng cặp IP chồng nhau hoặc cách nhau ≤ `merge_gap_seconds`
   được gộp thành một sự cố.
5. **Grace period** (`finalize_delay_seconds`): nhánh ML trễ hơn Snort (pcap 60 s +
   CICFlowMeter + suy luận), nên sự cố chỉ được chốt khi đã qua khoảng này kể từ sự kiện cuối.
   Mặc định 120 s (= 2 × chu kỳ xoay pcap, theo đề cương) cho tới khi đo được P95 độ trễ thật.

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
= *Confirmed*), `Hybrid-OR` (một trong hai báo). Quy ước:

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

- Tấn công liên tục từ một IP được gộp thành **một** sự cố dài (vd cả `test_attacks.sh` trong
  4 phút → 1 sự cố `Confirmed` gồm `ddos`, `port-scan`, `brute-force`). Để đánh giá Precision/
  Recall theo từng loại tấn công nên dùng đơn vị nhỏ hơn (attacker, target, cửa sổ 60 s).
- Nếu một alert ML đến muộn hơn grace period **và** có thời điểm bắt đầu sớm hơn alert đầu tiên
  của sự cố, sự cố có thể bị ghi thành hai document. Grace period đặt theo P95 độ trễ đo được
  để giảm trường hợp này.
- Mỗi lần đọc tối đa `max_alerts_per_query` alert mỗi nhánh (mặc định 10.000); vượt quá sẽ có
  cảnh báo trong log.

## Test

Chạy bằng pytest có sẵn trong môi trường của ML:

```bash
cd correlation
~/tlcn/ML_Branch/.venv/bin/python -m pytest -q -p no:cacheprovider tests   # mong đợi: 31 passed
```

Hoặc cài pytest cho Python hệ thống: `sudo apt-get install -y python3-pytest` rồi
`python3 -m pytest -q -p no:cacheprovider tests`.