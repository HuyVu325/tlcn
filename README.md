# Hybrid IDS — Snort 3 + Isolation Forest + Alert Correlation

Tiểu luận chuyên ngành (TLCN): hệ thống phát hiện xâm nhập lai, kết hợp hai nhánh:

- **Signature-based — Snort 3:** bắt nhanh, chính xác các tấn công đã có luật.
- **Anomaly-based — Isolation Forest:** phát hiện hành vi bất thường từ flow mạng (CICFlowMeter).

Alert của cả hai nhánh được ghi vào **Elasticsearch**. Một **correlation worker** đối chiếu
chúng thành sự cố với ba trạng thái `Confirmed` / `Signature-only` / `Anomaly-only`, rồi hiển
thị trên **Kibana**. Mục tiêu: giảm báo động giả (FPR) so với từng nhánh riêng lẻ, trong khi
vẫn giữ độ phủ với ba nhóm tấn công **DDoS/DoS**, **Port Scanning**, **Brute Force**.

## Kiến trúc

```mermaid
flowchart TD
    SPAN["Switch SPAN / mirror port<br/>card capture ens4 trên IDS"]

    subgraph SIG["Nhánh signature"]
        SN["Snort 3<br/>đọc trực tiếp interface, 15 luật"]
        SH["ids-shipper<br/>chuẩn hóa attacker_ip / target_ip, category"]
    end

    subgraph ANO["Nhánh anomaly"]
        TD["tcpdump<br/>pcap xoay vòng 60 s"]
        CF["CICFlowMeter<br/>pcap → flow CSV"]
        IF["Isolation Forest<br/>flow model + window model"]
    end

    ES[("Elasticsearch<br/>ids-alerts-* · ids-ml-alerts-*")]

    CW["Correlation worker (30 s một vòng)<br/>khóa = (attacker_ip, target_ip), chồng thời gian<br/>gộp nếu cách ≤ 60 s, chốt sau 120 s"]

    C1["Confirmed<br/>cả hai cùng báo"]
    C2["Signature-only<br/>chỉ Snort"]
    C3["Anomaly-only<br/>chỉ ML"]

    OUT[("ids-correlated-*")]
    KB["Kibana dashboard"]

    SPAN --> SN --> SH --> ES
    SPAN --> TD --> CF --> IF --> ES
    ES --> CW
    CW --> C1 & C2 & C3
    C1 & C2 & C3 --> OUT --> KB
```

| Trạng thái sự cố | Khi nào | Tin cậy |
|---|---|---|
| `Confirmed` | cả Snort và ML cùng phát hiện | high |
| `Signature-only` | chỉ Snort phát hiện | medium |
| `Anomaly-only` | chỉ ML phát hiện (tấn công chưa có luật hoặc báo động giả) | low |

## Cấu trúc thư mục

| Thư mục | Nội dung | Tài liệu |
|---|---|---|
| [`snort/`](snort/) | Cấu hình Snort 3, 15 luật cho 3 nhóm tấn công, shipper đẩy alert lên ES, script dựng testbed và sinh traffic tấn công / bình thường | [snort/README.md](snort/README.md) |
| [`ML_Branch/`](ML_Branch/) | Nhánh ML: tiền xử lý CICIDS2017, train/evaluate Isolation Forest (flow + window), runtime `tcpdump` → CICFlowMeter → `detect` → ES | [ML_Branch/README.md](ML_Branch/README.md) |
| [`correlation/`](correlation/) | Worker đối chiếu alert Snort ↔ ML, ghi `ids-correlated-*`; script `evaluate.py` chấm Snort / ML / Hybrid | [correlation/README.md](correlation/README.md) |
| [`kibana/`](kibana/) | Cài Kibana và import dashboard *Hybrid IDS — Alert Correlation* | [kibana/README.md](kibana/README.md) |

## Testbed

Mạng lab `192.168.189.0/24` trên EVE-NG. Switch mirror (SPAN) cổng của Victim sang card
capture của IDS:

| Máy | IP | Vai trò |
|---|---|---|
| IDS | 192.168.189.174 (`ens3` quản trị), `ens4` nhận SPAN | Snort 3, nhánh ML, Elasticsearch, correlation worker, Kibana |
| Victim | 192.168.189.138 | Máy bị giám sát (`HOME_NET`), chạy FTP/HTTP/SSH/Telnet/RDP |
| Hacker | 192.168.189.139 | Sinh tấn công (`snort/scripts/test_attacks.sh`) |
| Client | 192.168.189.161 (+ IP phụ `.101–.105`) | Nhiều người dùng hợp lệ sinh traffic bình thường (`snort/scripts/benign_traffic.sh`) |

Sơ đồ chi tiết và cấu hình SPAN: [snort/README.md, mục 3](snort/README.md#3-testbed-và-span).

## Chạy toàn hệ thống

Môi trường đã kiểm chứng: Ubuntu 22.04, Snort 3.13.2.0, Elasticsearch 8.19.26, Kibana 8.19.26, Python 3.10.
Mỗi bước chỉ ghi lệnh chính, phần chi tiết nằm trong README của từng thư mục.

**1. Cài đặt (máy IDS, một lần)**

```bash
sudo bash snort/scripts/setup.sh                 # Snort 3 + Elasticsearch + ids-shipper
bash ML_Branch/scripts/setup_all.sh              # venv, CICFlowMeter, model ML
sudo bash correlation/install_service.sh         # service ids-correlation
sudo bash kibana/install_kibana.sh               # Kibana + dashboard
```

**2. Bật hai nhánh phát hiện (máy IDS)**

```bash
sudo snort -c /usr/local/etc/snort/snort.lua -i ens4 -l /var/log/snort -k none -D
(cd ML_Branch && IFACE=ens4 ./idsctl start)
```

`ids-shipper` và `ids-correlation` chạy nền bằng systemd, tự đẩy và đối chiếu alert.

**3. Sinh traffic**

```bash
sudo bash snort/scripts/setup_victim.sh                      # Victim, một lần
sudo bash snort/scripts/test_attacks.sh 192.168.189.138      # Hacker
bash snort/scripts/benign_traffic.sh 192.168.189.138         # Client
```

**4. Xem kết quả**

Mở `http://192.168.189.174:5601/app/dashboards#/view/ids-correlated-dashboard`.

## Đánh giá

`correlation/evaluate.py` chấm theo **ô = (IP, phút)**, dùng ground-truth do `test_attacks.sh`
và `benign_traffic.sh` ghi ra:

Mỗi lần thí nghiệm lưu trong `~/eval/run_<ngày>_<giờ>/` trên máy IDS:

1. Chép `attack_logs/*.csv` từ máy Hacker vào `attack/`, `benign_logs/*.csv` từ máy Client vào `benign/`.
2. Chấm (ghi kết quả vào cùng thư mục):

   ```bash
   R=~/eval/run_20261213_0816
   cd correlation
   python3 evaluate.py --config config.json \
       --attack-logs $R/attack --benign-logs $R/benign \
       --json-out $R/ketqua.json --cells-csv $R/o.csv | tee $R/ketqua.txt
   ```
3. Dọn để chạy lần sau: `sudo bash snort/scripts/reset_demo.sh`. Phải chấm **trước** bước này,
   vì reset xoá alert trong Elasticsearch.

Kết quả lần chạy ngày 13/12/2026 (08:16–08:47 UTC, 4 ô tấn công, 155 ô bình thường):

| Hệ thống | Precision | Recall | F1 | FPR |
|---|---|---|---|---|
| Snort | 80.0% | 100.0% | 0.889 | 0.6% |
| ML | 5.8% | 75.0% | 0.107 | 31.6% |
| **Hybrid-AND** (`Confirmed`) | **100.0%** | 75.0% | 0.857 | **0.0%** |
| Hybrid-OR | 7.4% | 100.0% | 0.138 | 32.3% |

Hybrid-AND loại hết báo động giả của cả hai nhánh trong lần chạy này, nên đạt mục tiêu giảm
FPR ≥ 20%. Đổi lại, Hybrid-AND bỏ sót các bước tấn công mà ML không bắt được (HTTP login POST,
Telnet brute, RDP flood). Mẫu nhỏ (4 ô tấn công), nên các con số chỉ mang tính minh họa.
Phân tích đầy đủ nằm trong báo cáo TLCN.

## Thành viên

- Tran Huy Vu - 23162115 ([@HuyVu325](https://github.com/HuyVu325))
- Le Nhat Nam - 23162057 ([@NamLee149](https://github.com/NamLee149))
