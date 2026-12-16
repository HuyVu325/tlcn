# Snort 3 — Nhánh Signature-based của Hybrid IDS

Đây là nhánh phát hiện theo dấu hiệu (signature-based) của đồ án, dùng **Snort 3** để
bắt 3 nhóm tấn công: **DDoS/DoS**, **Port Scanning**, **Brute Force**. Snort ghi cảnh
báo ra JSON, một shipper đẩy cảnh báo lên **Elasticsearch** để module Alert Correlation
đối chiếu với nhánh Machine Learning.

Môi trường kiểm chứng: **Snort 3.13.2.0**, **Elasticsearch 8.19.26**, Ubuntu 22.04.

## Cấu trúc thư mục

```
snort/
├── Config/
│   ├── snort.lua               # cấu hình Snort 3 (inspectors + output JSON)
│   ├── category_map.json       # ánh xạ SID/classtype -> category (cho Correlation)
│   └── es_index_template.json  # index template/mapping cho Elasticsearch
├── rules/
│   ├── local.rules             # entry point, include 3 file rules bên dưới
│   ├── ddos.rules              # SID 1000001 - 1000006 (6 rule)
│   ├── portscan.rules          # SID 1001001, 1001003 (2 rule bổ trợ)
│   └── brute_force.rules       # SID 1002001 - 1002007 (7 rule)
└── scripts/
    ├── setup.sh                # cài trọn gói trên IDS (Snort + Elasticsearch + shipper)
    ├── setup_victim.sh         # bật dịch vụ FTP/HTTP/Telnet/RDP trên máy VICTIM
    ├── test_attacks.sh         # sinh traffic tấn công thật trên máy HACKER (hping3/nmap/hydra)
    ├── benign_traffic.sh       # sinh traffic bình thường trên máy CLIENT (nhiều người dùng, mỗi người một IP)
    ├── reset_demo.sh           # dọn dữ liệu ES + log cũ trước demo
    ├── wordlists/
    │   └── small.txt           # wordlist cho hydra (brute force demo)
    ├── ship_to_es.py           # đẩy alert_json.txt lên Elasticsearch
    └── ids-shipper.service     # systemd unit mẫu cho shipper
```

Mỗi script chạy trên một máy khác nhau: `setup.sh` (IDS), `setup_victim.sh` (Victim),
`test_attacks.sh` (Hacker), `benign_traffic.sh` (Client).

## 1. Cài đặt Snort

**Cài đặt** một lệnh cài hết Snort + Elasticsearch + shipper:
```bash
cd snort
sudo bash scripts/setup.sh
```
Lưu ý: tổng có thể 20–40 phút.

**Hoặc chỉ cài Snort** (nếu đã có Elasticsearch riêng):
```bash
cd snort
sudo bash scripts/setup.sh --snort
```

Script build **libdaq** + **Snort 3** từ source, tạo user `snort`, copy Config/rules vào
`/usr/local/etc/snort/`, tạo thư mục log `/var/log/snort/`. Build mất khoảng 15–30 phút.

Vị trí sau khi cài:

- Binary: `/usr/local/bin/snort`
- Config: `/usr/local/etc/snort/snort.lua`
- Rules:  `/usr/local/etc/snort/rules/`
- Logs:   `/var/log/snort/`

Kiểm tra: `snort -V`.

## 2. Cấu hình (`Config/snort.lua`)

| Phần | Vai trò |
|------|---------|
| `HOME_NET` / `EXTERNAL_NET` | Mạng nội bộ / bên ngoài (theo sơ đồ testbed) |
| `ips` | Bật `enable_builtin_rules` + include `local.rules` |
| `stream` / `stream_tcp` | Tái hợp luồng TCP (`require_3whs=-1` để bắt midstream) |
| `normalizer.tcp` / `normalizer.ip4` | Chuẩn hóa gói tin (Snort 3.13 gộp chung module `normalizer`) |
| `http_inspect` | Chuẩn hóa & giải mã HTTP (cho sticky buffer `http_*`) |
| `appid` | Nhận diện dịch vụ/ứng dụng |
| `port_scan` | Inspector phát hiện quét cổng (cơ chế chính cho Port Scan) |
| `alert_fast` | Log cảnh báo dạng text dễ đọc |
| `alert_json` | Log cảnh báo JSON → nguồn cho shipper/Elasticsearch |

Config theo đúng khung chính thức của Snort 3: `include 'snort_defaults.lua'`,
`references`/`classifications = default_*`, `wizard = default_wizard`; riêng
`RULE_PATH` override thành đường dẫn tuyệt đối.

Phần cần chỉnh theo testbed là biến mạng:

```lua
HOME_NET = '192.168.189.138'      -- chỉ tài sản cần bảo vệ (Victim)
EXTERNAL_NET = '!$HOME_NET'       -- mọi IP còn lại (gồm Hacker)
```

## 3. Testbed và SPAN

```
                       +----------------+
                       |  Hacker        |  192.168.189.139
                       +-------+--------+
                               | e0
                          +----+----+
                          |  Net    |  (cloud)
                          +----+----+
                               | e1/1
                  +------------+-------------+
                  |         Switch R4        |
                  |  e0/1  e0/3  e0/2  e0/0  |
                  +---+-----+-----+-----+----+
                      |     |     |     |
                   e0 |  e1 |  e0 |     | e0
                  +---+-----+--+  |  +--+-----------+
                  |  IDS .174  |  |  | Client .161  |
                  | Snort + AI |  |  | (traffic     |
                  +------------+  |  |  bình thường)|
                                  |  +--------------+
                          +-------+------+
                          | Victim .138  |
                          | (bị tấn công)|
                          +--------------+
       IDS e0 <-> e0/1 : quản trị (có IP .174)
       IDS e1 <-> e0/3 : nhận SPAN = bản sao traffic của e0/2 (không gán IP)
                  Mạng: 192.168.189.0/24
```

| Card trên IDS | Cổng R4 | Vai trò |
|---|---|---|
| `e0` (Linux: `ens3`, 192.168.189.174) | `e0/1` | Quản trị: SSH, Elasticsearch, Kibana |
| `e1` (Linux: `ens4`, không gán IP) | `e0/3` | Capture: nhận bản sao SPAN; Snort và tcpdump (nhánh ML) nghe ở đây |

| Máy | IP | Cổng R4 | Vai trò |
|-----|----|---------|---------|
| Hacker | 192.168.189.139 | `e1/1` (qua Net cloud) | Sinh traffic tấn công (`test_attacks.sh`) |
| IDS | 192.168.189.174 | `e0/1` + `e0/3` | Chạy Snort + mô hình AI |
| Victim | 192.168.189.138 | `e0/2` | Máy nạn nhân, tài sản cần bảo vệ (`HOME_NET`) |
| Client | 192.168.189.161 | `e0/0` | Người dùng hợp lệ, sinh traffic bình thường (`benign_traffic.sh`) để đo báo động giả |

Switch cấu hình port mirroring để nhân bản traffic cho IDS:

```
monitor session 1 source interface Et0/2        ! cổng bị giám sát (nhân bản)
monitor session 1 destination interface Et0/3   ! cổng cắm máy IDS (nhận bản sao)
```

- Card `e1` của IDS cắm vào Et0/3 → Snort nghe card này.
- Mirror mặc định cả 2 chiều (rx+tx) → IDS thấy đủ request/response.
- Card capture không gán IP; card quản trị `e0` (Et0/1) tách riêng.
- Switch vẫn phát multicast/broadcast ra Et0/2 (vd IGMP từ `.1`), nên IDS thấy cả
  traffic nền này; các alert nhiễu từ nó đã được `suppress`.
- Nhánh ML dùng cùng card capture đó cho `tcpdump -w` ghi pcap xoay vòng; Snort và tcpdump đọc song song được.

## 4. Rules và phân loại (category)

Mỗi rule custom được gắn `classtype` và `metadata:category <loại>` để alert mang theo
loại tấn công rõ ràng, phục vụ đối chiếu ở module Alert Correlation.

| Nhóm | `metadata:category` | `classtype` | Dải SID |
|------|---------------------|-------------|---------|
| DDoS/DoS | `ddos` | `attempted-dos` | 1000001 - 1000006 |
| Port Scan | `port-scan` | `attempted-recon` | 1001001, 1001003 |
| Brute Force | `brute-force` | `attempted-admin` | 1002001 - 1002007 |

Quy ước SID: rule tự viết dùng sid ≥ 1.000.000 (dưới mức này dành cho rule chính thức
Snort/Talos/Community), mỗi nhóm một dải.

**DDoS/DoS (6 rule):** SYN flood, RST flood, ICMP echo flood, UDP flood, DNS
amplification, HTTP GET flood. Dùng `detection_filter` để phát hiện theo tốc độ.

**Port Scan (2 rule custom + inspector + built-in):**
- Rule custom: FIN scan (`flags:F`), NULL scan (`flags:0`).
- Inspector `port_scan`: quét SYN/connect/ACK, quét nhiều cổng/nhiều host.
- XMAS scan: dùng built-in `(tcp) Nmap XMAS attack detected` (gid 116, sid 401). Gói
  XMAS midstream bị stream inspector xử lý trước nên rule custom (sid 1001002 cũ) không
  khớp được.

| Kiểu quét (`test_attacks.sh`) | Bị bắt bởi |
|---|---|
| `nmap -sS` (SYN) | inspector `port_scan` → `122:1` |
| `nmap -sF` (FIN) | rule `1001001` |
| `nmap -sX` (XMAS) | built-in `116:401` |
| `nmap -sN` (NULL) | rule `1001003` |

**Brute Force (7 rule):** SSH/RDP dùng rate-based (payload mã hóa); FTP/HTTP/Telnet
match trực tiếp dấu hiệu login failure/attempt. Ba rule FTP 530 / HTTP 401 / Telnet bắt
ở **phản hồi của server** (chiều Victim → Hacker), nên `src_addr` của alert là Victim —
shipper chuẩn hóa lại thành `attacker_ip`/`target_ip`.

Hiện mới `include $RULE_PATH/local.rules` (15 rule custom + built-in).

**Gid và built-in rule.** Mỗi alert có định danh `gid:sid:rev`; gid cho biết bộ phận
sinh alert: `1` = rule text (file `.rules`), `116` = decoder, `119` = http_inspect,
`122` = inspector `port_scan`, `129` = stream_tcp. Built-in (gid ≠ 1) nằm sẵn trong mã
nguồn Snort (bật bằng `ips.enable_builtin_rules = true`), không có file `.rules`; xem
danh sách bằng `snort --list-builtin` (hoặc `snort --list-builtin port_scan`). Chỉ điều
khiển được bằng `suppress` / `event_filter`.

## 5. Kiểm tra cấu hình snort

```bash
sudo snort -c /usr/local/etc/snort/snort.lua -T
```
Kỳ vọng: `Snort successfully validated the configuration (with 0 warnings)`.

## 6. Kiểm tra Elasticsearch

```bash
curl -s http://localhost:9200     # kỳ vọng có "You Know, for Search"
```

### 6.1 Định dạng alert và shipper

Mỗi dòng trong `alert_json.txt` là 1 document. Shipper làm giàu thêm `@timestamp`
(lấy từ trường `seconds` = thời điểm sự kiện, đúng cho đối chiếu theo thời gian),
`source=snort`, `host`, `category`
(tra `Config/category_map.json`), 5-tuple phẳng, rồi ghi vào index
`ids-alerts-YYYY.MM.DD`.

**Chuẩn hóa chiều tấn công.** Ngoài 5-tuple gốc (`src_ip`, `src_port`, `dst_ip`,
`dst_port`, `proto`), shipper thêm 5-tuple đã xếp theo vai
trò, dựa vào trường `dir` của Snort:

| `dir` | attacker | target |
|---|---|---|
| `C2S` (client → server) | src | dst |
| `S2C` (server → client) | **dst** | **src** |
| `UNK` / không có | src | dst |

→ thêm `attacker_ip`, `attacker_port`, `target_ip`, `target_port`, `direction`. Nhờ
đó alert FTP 530 / HTTP 401 / Telnet / `122:1` (bắt ở phản hồi của Victim) vẫn có
`attacker_ip` = Hacker. Giả định: kẻ tấn công là bên mở kết nối — đúng với cả 3 nhóm
tấn công của đề tài. Module Correlation khớp theo `attacker_ip`/`target_ip` (= `src_ip`/
`dst_ip` của flow bên ML), không dùng 5-tuple gốc.

Ví dụ một document:
```json
{"@timestamp": "2026-12-09T02:36:17.830662Z", "category": "brute-force",
 "msg": "[BruteForce] FTP login failure", "gid": 1, "sid": 1002003,
 "src_ip": "192.168.189.138", "src_port": 21, "dst_ip": "192.168.189.139", "dst_port": 56180, "proto": "TCP",
 "direction": "S2C", "attacker_ip": "192.168.189.139", "attacker_port": 56180,
 "target_ip": "192.168.189.138", "target_port": 21, "raw": {"...": "JSON gốc của Snort"}}
```

`scripts/ship_to_es.py` chỉ dùng thư viện chuẩn Python (không cần `requests`). Chỉ cần
tạo mapping **một lần**:

```bash
python3 scripts/ship_to_es.py --setup --es-url http://localhost:9200
```

Việc đẩy alert tự động do service `ids-shipper`.

Kiểm tra dữ liệu:
```bash
curl -s "http://localhost:9200/_cat/indices?v"
curl -s "http://localhost:9200/ids-alerts-*/_count?pretty"
curl -s "http://localhost:9200/ids-alerts-*/_search?pretty&size=1"
```

### 6.2 Chạy shipper như service

```bash
sudo bash scripts/setup.sh --runtime         # cài shipper thành systemd service
sudo systemctl enable --now ids-shipper
systemctl status ids-shipper --no-pager
sudo journalctl -u ids-shipper -f
```

## 7. Demo

### 7.1 Dọn dữ liệu cũ (trên IDS)

```bash
cd ~/tlcn/snort
sudo bash scripts/reset_demo.sh        # hỏi xác nhận; thêm -y để bỏ qua
```

Script dọn **toàn bộ** dữ liệu cũ trên máy IDS:

- dừng Snort live, `ids-shipper`, `ids-correlation` và pipeline ML (`idsctl stop`);
- xoá index `ids-alerts-*`, `ids-ml-alerts-*`, `ids-ml-flows-*`, `ids-correlated-*`;
- xoá `alert_json.txt`, `alert_fast.txt` và vị trí đọc của shipper (`/var/lib/ids-shipper.state`);
- xoá pcap, flow CSV, spool, state và log runtime của ML (`ML_Branch/data/runtime/`, `ML_Branch/logs/`);
- bật lại `ids-shipper` và `ids-correlation`.

Giữ nguyên model ML, cấu hình, rules, index template, dashboard Kibana và `~/eval`. Nhánh ML ở chỗ
khác repo thì chỉ đường bằng `ML_DIR=...`; `~/eval` ở chỗ khác thì `EVAL_DIR=...`.

### 7.2 Chạy Snort live + tấn công từ máy Hacker

Trên **IDS (.174)** — chạy Snort LIVE để bắt traffic từ cổng SPAN, ghi alert vào
`/var/log/snort`:

```bash
sudo snort -c /usr/local/etc/snort/snort.lua -i ens4 -l /var/log/snort -k none
```

- `-i ens4`: card capture (`e1`) nối Et0/3 (xem tên bằng `ip -br link`).
- `-l /var/log/snort`: thư mục ghi alert — **đúng thư mục shipper đang tail**.
- `-k none`: bỏ kiểm tra checksum.
- Muốn chạy nền thêm `-D`.

Trên **Victim (.138)** — bật dịch vụ để phủ các rule FTP/HTTP/Telnet/RDP (1 lần):

```bash
sudo bash scripts/setup_victim.sh
```

Trên **Hacker (.139)** — sinh tấn công thật (flood → quét cổng → brute force dịch vụ):

```bash
sudo bash scripts/test_attacks.sh 192.168.189.138
sudo bash scripts/test_attacks.sh 192.168.189.138 --rounds 3 --pause 120   # lặp 3 vòng
sudo bash scripts/test_attacks.sh 192.168.189.138 --unknown                # thêm 4 bước không có rule
sudo bash scripts/test_attacks.sh 192.168.189.138 --only-unknown           # chỉ 4 bước không có rule
```

4 bước **không có rule Snort** (để kiểm tra nhánh ML bắt được tấn công ngoài chữ ký,
tức sự cố `Anomaly-only`). Vẫn thuộc 3 nhóm tấn công, nhưng nằm ngoài các rule hiện có:

| Bước (`activity`) | Nhóm | Vì sao Snort không bắt |
|---|---|---|
| `ack_flood` — `hping3 -A --flood` | ddos | rule flood chỉ bắt SYN (1000001) và RST (1000002) |
| `icmp_ts_flood` — ICMP timestamp (type 13) | ddos | rule 1000003 chỉ bắt `itype:8` |
| `slowloris` — 200 kết nối HTTP giữ dở, 90 s | ddos | mở ~5 kết nối/s, dưới ngưỡng 100 GET / 5 s của 1000006 |
| `http_signin_brute` — POST `/signin`, 60 s | brute-force | URI không chứa `login` (1002004), Apache trả 404 chứ không phải 401 (1002005) |

Cần chạy thử từng bước một lần để xác nhận Snort thật sự không báo (built-in/inspector
có thể bắt ngoài dự kiến).

Trên **Client (.161)** — sinh traffic bình thường để đo báo động giả. Script chạy
**nhiều người dùng song song, mỗi người một IP**. Script tự gắn IP phụ
`.101–.105`:

```bash
sudo apt-get install -y curl sshpass openssh-client
bash scripts/benign_traffic.sh 192.168.189.138                       # mặc định: 5 người, 30 phút, mixed
bash scripts/benign_traffic.sh 192.168.189.138 30 --rounds 3 --pause 300   # 3 vòng x 30 phút
```

Mode: `low` (nghỉ 5–20 s, người dùng thường), `high` (nghỉ 1–5 s, admin bận), `mixed`
(người lẻ `low`, người chẵn `high`). Mỗi người một file ground-truth
`scripts/benign_logs/benign_<thời gian>_<ip>.csv`.

Alert ghi vào `/var/log/snort/alert_json.txt`, shipper tự đẩy lên ES. Xem alert thô:
```bash
sudo tail -f /var/log/snort/alert_fast.txt
```

### 7.3 Đẩy alert lên Elasticsearch (tự động)

`ids-shipper` đẩy alert lên ES tự động; chỉ cần tạo mapping một lần:
```bash
python3 scripts/ship_to_es.py --setup --es-url http://localhost:9200
```
Theo dõi nó đẩy realtime:
```bash
sudo journalctl -u ids-shipper -f        # thấy các dòng [ok] index N document
```

### 7.4 Kiểm tra kết quả trên Elasticsearch

```bash
curl -s "http://localhost:9200/ids-alerts-*/_count?pretty"
curl -s "http://localhost:9200/ids-alerts-*/_search?pretty&size=3"
curl -s "http://localhost:9200/ids-alerts-*/_search" -H 'Content-Type: application/json' -d '
{"size":0,"aggs":{"theo_nhom":{"terms":{"field":"category"}}}}' | python3 -m json.tool

# đếm theo từng rule (sid) — kiểm tra đủ 15 rule đã báo
curl -s "http://localhost:9200/ids-alerts-*/_search" -H 'Content-Type: application/json' -d '
{"size":0,"aggs":{"theo_sid":{"terms":{"field":"sid","size":30}}}}' | python3 -m json.tool

# kẻ tấn công / mục tiêu — kỳ vọng chỉ có 192.168.189.139 -> 192.168.189.138
curl -s "http://localhost:9200/ids-alerts-*/_search" -H 'Content-Type: application/json' -d '
{"size":0,"aggs":{"attacker":{"terms":{"field":"attacker_ip"}},"target":{"terms":{"field":"target_ip"}}}}' | python3 -m json.tool
```

## 8. Luồng tổng thể

```
switch mirror (Et0/3) -> máy IDS
  Snort 3            -> /var/log/snort/alert_json.txt -> ship_to_es.py (ids-shipper) -> Elasticsearch
  tcpdump + CICFlowMeter + model ML -> alert ML -> Elasticsearch
  Elasticsearch -> worker đối chiếu (attacker_ip/target_ip + category + thời gian) -> Kibana
```
