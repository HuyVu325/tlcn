#!/usr/bin/env bash
# benign_traffic.sh — sinh traffic BÌNH THƯỜNG tới máy Victim để đo báo động giả
# Mô phỏng NHIỀU người dùng hợp lệ chạy song song, mỗi người một IP: duyệt web, đăng nhập
# SSH/FTP/HTTP bằng mật khẩu ĐÚNG, thỉnh thoảng gõ sai mật khẩu 1 lần (như người thật),
# nghỉ ngẫu nhiên giữa các thao tác.
#
# Chạy trên máy CLIENT bằng user thường (script tự gọi sudo để gắn/gỡ IP phụ).
# Cần cài: sudo apt-get install -y curl sshpass openssh-client iputils-ping
#
# Dùng:    bash scripts/benign_traffic.sh <victim-ip> [số-phút] [mode] [số-người] [ip-đầu] [tuỳ chọn]
#   vd:    bash scripts/benign_traffic.sh 192.168.189.138             # 5 người, 30 phút, mixed
#          bash scripts/benign_traffic.sh 192.168.189.138 2 high 2    # thử nhanh
#          bash scripts/benign_traffic.sh 192.168.189.138 30 --rounds 3 --pause 300
#
#   --rounds N  chạy lặp N vòng, mỗi vòng <số-phút> phút (mặc định 1)
#   --pause S   nghỉ S giây giữa hai vòng (mặc định 60); IP phụ giữ nguyên suốt các vòng
#   Mỗi vòng ghi file ground-truth mới cho từng người.
#
#   mode (mặc định mixed):
#     low  : nhịp người dùng bình thường, nghỉ 5–20 s giữa các thao tác
#     high : nhịp người dùng bận (admin chạy lệnh liên tục), nghỉ 1–5 s
#     mixed: người lẻ chạy low, người chẵn chạy high
#   số-người (mặc định 5): mỗi người một IP phụ, bắt đầu từ ip-đầu (mặc định 192.168.189.101).
#     Script tự gắn IP phụ, chạy các người song song, và tự gỡ IP khi xong hoặc khi Ctrl+C.
#
# Vì sao nhiều người: Snort và ML đều xét theo IP nguồn; đánh giá đếm theo ô (IP, phút).
# 5 người x 30 phút = 150 ô bình thường, thay vì 30 ô với một người.
# IP phụ chọn ngoài dải DHCP của VMware NAT (.128-.254) để không trùng máy khác.
#
# Ground-truth: scripts/benign_logs/benign_<thời gian UTC>_<ip>.csv, mỗi người một file.
# Tài khoản lấy theo setup_victim.sh (user mồi test / admin HTTP Basic).
set -uo pipefail

# Tách tuỳ chọn --rounds/--pause khỏi tham số vị trí (đặt ở đâu cũng được)
ROUNDS=1
PAUSE=60
POS=()
while [ $# -gt 0 ]; do
    case "$1" in
        --rounds) ROUNDS="${2:-}"; shift 2 ;;
        --pause)  PAUSE="${2:-}"; shift 2 ;;
        -h|--help) sed -n '2,30p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        -*)       echo "Tuỳ chọn lạ: $1"; exit 1 ;;
        *)        POS+=("$1"); shift ;;
    esac
done
set -- "${POS[@]}"

TARGET="${1:-192.168.189.138}"
MINUTES="${2:-30}"
MODE="${3:-mixed}"
USERS="${4:-5}"
FIRST_IP="${5:-192.168.189.101}"

# Khi script tự gọi lại chính nó cho từng người, IP của người đó nằm trong biến này.
SRC_IP="${BENIGN_SRC_IP:-}"

case "$MODE" in low|high|mixed) ;; *) echo "Mode phải là low, high hoặc mixed"; exit 1 ;; esac
case "$USERS" in ""|*[!0-9]*|0) echo "Số người phải là số nguyên >= 1"; exit 1 ;; esac
case "$ROUNDS" in ""|*[!0-9]*|0) echo "--rounds phải là số nguyên >= 1"; exit 1 ;; esac
case "$PAUSE" in ""|*[!0-9]*) echo "--pause phải là số giây (số nguyên >= 0)"; exit 1 ;; esac

command -v curl    >/dev/null || { echo "Thiếu curl: sudo apt-get install -y curl"; exit 1; }
command -v sshpass >/dev/null || { echo "Thiếu sshpass: sudo apt-get install -y sshpass"; exit 1; }
command -v ssh     >/dev/null || { echo "Thiếu ssh: sudo apt-get install -y openssh-client"; exit 1; }

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LOG_DIR="$SCRIPT_DIR/benign_logs"
mkdir -p "$LOG_DIR"

now() { date -u +%Y-%m-%dT%H:%M:%S.%3NZ; }


# ===========================================================================
# PHẦN 1: MỘT NGƯỜI DÙNG (một IP phụ; do Phần 2 gọi cho từng người)
# ===========================================================================

run_one_user() {
    local mode="$1"
    local min_sleep max_sleep
    case "$mode" in
        high) min_sleep=1; max_sleep=5 ;;
        *)    min_sleep=5; max_sleep=20 ;;     # low
    esac

    USER_NAME="test"
    USER_PASS="Kh0ngDoan@Duoc"
    HTTP_USER="admin"
    HTTP_PASS="Kh0ngDoan@Duoc"
    SSH_OPTS=(-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5 -o LogLevel=ERROR)

    # Mọi lệnh (curl/ssh/ping) của người này đều gửi từ IP phụ của họ.
    ip -4 -o addr show | grep -qw "inet $SRC_IP" \
        || { echo "IP nguồn $SRC_IP chưa gắn trên máy này"; exit 1; }
    CLIENT_IP="$SRC_IP"
    CURL_BIND=(--interface "$SRC_IP"); SSH_BIND=(-b "$SRC_IP"); PING_BIND=(-I "$SRC_IP")
    GT_FILE="$LOG_DIR/benign_$(date -u +%Y%m%dT%H%M%SZ)_${SRC_IP}.csv"
    echo "start_utc,end_utc,label,client_ip,target_ip,activity,result" > "$GT_FILE"

    echo "== Traffic benign -> $TARGET trong $MINUTES phút (mode=$mode), client=$CLIENT_IP =="
    echo "== Ground-truth: $GT_FILE =="

    local end_ts action
    end_ts=$(( $(date +%s) + MINUTES * 60 ))
    while [ "$(date +%s)" -lt "$end_ts" ]; do
        action="${ACTIONS[$((RANDOM % ${#ACTIONS[@]}))]}"
        record "$action" "$action"
        sleep $(( min_sleep + RANDOM % (max_sleep - min_sleep + 1) ))
    done
    echo
    echo "Xong"
}

# Ghi một dòng ground-truth: record <activity> <lệnh...>
record() {
    local activity="$1"; shift
    local start end result
    start="$(now)"
    if "$@" >/dev/null 2>&1; then result="ok"; else result="fail"; fi
    end="$(now)"
    echo "$start,$end,benign,$CLIENT_IP,$TARGET,$activity,$result" >> "$GT_FILE"
    printf '%s  %-22s %s\n' "$start" "$activity" "$result"
}

# curl/ping luôn gửi từ IP nguồn đã chọn (ssh dùng SSH_BIND trong ssh_cmd)
CURL_BIND=(); PING_BIND=()
curl() { command curl "${CURL_BIND[@]}" "$@"; }
ping() { command ping "${PING_BIND[@]}" "$@"; }

# --- Các hành vi bình thường ---

# Mở một trang web: tải trang chính rồi vài tài nguyên (như trình duyệt)
browse() {
    curl -s -o /dev/null -m 5 "http://$TARGET/" || return 1
    for _ in $(seq $((RANDOM % 4 + 1))); do
        curl -s -o /dev/null -m 5 "http://$TARGET/?r=$RANDOM"
        sleep 0.$((RANDOM % 9 + 1))
    done
}
http_404()       { curl -s -o /dev/null -m 5 "http://$TARGET/khong-ton-tai-$RANDOM.html"; }
http_auth_ok()   { curl -sf -o /dev/null -m 5 -u "$HTTP_USER:$HTTP_PASS" "http://$TARGET/protected/"; }
# Người dùng gõ sai mật khẩu 1 lần rồi gõ lại đúng
http_auth_typo() {
    curl -s -o /dev/null -m 5 -u "$HTTP_USER:saimatkhau" "http://$TARGET/protected/"
    sleep 2
    http_auth_ok
}
ssh_cmd() {
    local cmds=("uptime" "ls -la" "df -h" "whoami" "cat /etc/os-release" "free -m")
    sshpass -p "$USER_PASS" ssh "${SSH_OPTS[@]}" "${SSH_BIND[@]}" "$USER_NAME@$TARGET" "${cmds[$((RANDOM % ${#cmds[@]}))]}"
}
ftp_list()  { curl -sf -m 10 --user "$USER_NAME:$USER_PASS" "ftp://$TARGET/"; }
ftp_typo() {
    curl -s -m 10 --user "$USER_NAME:saimatkhau" "ftp://$TARGET/"
    sleep 3
    ftp_list
}
ping_check() { ping -c 3 -W 2 "$TARGET"; }

# Trọng số: duyệt web nhiều nhất, gõ sai mật khẩu hiếm
ACTIONS=(browse browse browse browse http_404 http_auth_ok http_auth_ok ssh_cmd ssh_cmd ftp_list ping_check http_auth_typo ftp_typo)


# ===========================================================================
# PHẦN 2: QUẢN LÝ NHÓM (gắn IP phụ, chạy các người song song, dọn dẹp)
# ===========================================================================

run_many_users() {
    # Card mạng và độ dài prefix (vd ens3, 24) lấy theo đường tới Victim
    IFACE="$(ip -4 route get "$TARGET" | awk '{for(i=1;i<=NF;i++) if($i=="dev") print $(i+1)}')"
    PREFIX="$(ip -4 -o addr show dev "$IFACE" | awk '{split($4,a,"/"); print a[2]; exit}')"
    [ -n "$IFACE" ] && [ -n "$PREFIX" ] || { echo "Không xác định được card mạng tới $TARGET"; exit 1; }

    # Danh sách IP: FIRST_IP, FIRST_IP+1, ...
    local base="${FIRST_IP%.*}" start="${FIRST_IP##*.}" i
    IPS=()
    for i in $(seq 0 $((USERS - 1))); do IPS+=("$base.$((start + i))"); done

    ADDED=()   # IP do script gắn (chỉ gỡ những IP này)
    PIDS=()    # tiến trình của từng người dùng
    CLEANED=0
    trap cleanup_many EXIT
    trap 'cleanup_many; exit 130' INT TERM   # Ctrl+C: dọn dẹp rồi thoát hẳn

    echo "== $USERS người dùng -> $TARGET, $ROUNDS vòng x $MINUTES phút (mode=$MODE), card $IFACE =="
    sudo -v || { echo "Cần quyền sudo để gắn IP phụ"; exit 1; }

    # 1. Gắn IP phụ (sau khi chắc chắn không máy nào đang dùng)
    local ip
    for ip in "${IPS[@]}"; do
        if ip -4 -o addr show | grep -qw "inet $ip"; then
            echo "  $ip đã có sẵn trên máy này"
            continue
        fi
        if ping -c 2 -W 1 "$ip" >/dev/null 2>&1; then
            echo "  (!) $ip đang được máy khác dùng -> chọn ip-đầu khác"; exit 1
        fi
        sudo ip addr add "$ip/$PREFIX" dev "$IFACE" || exit 1
        ADDED+=("$ip")
        echo "  đã gắn $ip"
    done

    # File màn hình mỗi người: xoá trắng một lần, các vòng ghi nối tiếp
    for ip in "${IPS[@]}"; do : > "$LOG_DIR/output_${ip}.txt"; done

    local round
    for round in $(seq 1 "$ROUNDS"); do
        echo
        echo "======== Vòng $round/$ROUNDS ========"
        run_round
        if [ "$round" -lt "$ROUNDS" ] && [ "$PAUSE" -gt 0 ]; then
            echo
            echo "== Nghỉ $PAUSE s trước vòng tiếp theo =="
            sleep "$PAUSE"
        fi
    done
}

# Một vòng: khởi động tất cả người dùng, chờ xong, in tóm tắt
run_round() {
    PIDS=()
    # 2. Khởi động từng người dùng (script tự gọi lại chính nó), lệch nhau vài giây
    local n=0 user_mode out ip
    for ip in "${IPS[@]}"; do
        n=$((n + 1))
        if [ "$MODE" = "mixed" ]; then
            if [ $((n % 2)) -eq 1 ]; then user_mode=low; else user_mode=high; fi
        else
            user_mode="$MODE"
        fi
        out="$LOG_DIR/output_${ip}.txt"
        BENIGN_SRC_IP="$ip" bash "$SCRIPT_DIR/benign_traffic.sh" "$TARGET" "$MINUTES" "$user_mode" \
            >> "$out" 2>&1 &
        PIDS+=("$!")
        echo "  người dùng $n: $ip  mode=$user_mode  (màn hình: $out)"
        sleep $((RANDOM % 5 + 1))
    done

    echo
    echo "== Đang chạy. Ctrl+C để dừng sớm. Vòng này kết thúc lúc khoảng $(date -d "+$MINUTES min" +%H:%M) =="
    wait "${PIDS[@]}"

    # 3. Tóm tắt: mỗi người bao nhiêu thao tác, bao nhiêu lỗi (file mới nhất = vòng này)
    echo
    echo "== Tóm tắt vòng =="
    local f total fails
    for ip in "${IPS[@]}"; do
        f="$(ls -t "$LOG_DIR"/benign_*_"$ip".csv 2>/dev/null | head -1)"
        [ -n "$f" ] || { echo "  $ip: không có file ground-truth"; continue; }
        total=$(($(wc -l < "$f") - 1))
        fails=$(grep -c ',fail$' "$f")
        echo "  $ip: $total thao tác, $fails lỗi  ($f)"
    done
}

# Dừng các người dùng và gỡ IP phụ (khi xong, lỗi, hoặc Ctrl+C)
cleanup_many() {
    [ "$CLEANED" = 1 ] && return    # chỉ dọn một lần
    CLEANED=1
    echo
    echo "== Dừng các người dùng và gỡ IP phụ =="
    local pid ip
    for pid in "${PIDS[@]}"; do
        pkill -TERM -P "$pid" 2>/dev/null   # các lệnh con (curl/ssh/sleep)
        kill -TERM "$pid" 2>/dev/null
    done
    wait 2>/dev/null
    for ip in "${ADDED[@]}"; do
        sudo ip addr del "$ip/$PREFIX" dev "$IFACE" && echo "  đã gỡ $ip"
    done
}


# ===========================================================================
# CHẠY
# ===========================================================================

if [ -n "$SRC_IP" ]; then
    run_one_user "$MODE"      # tiến trình con: đóng vai một người
else
    run_many_users            # lệnh người dùng gõ: chạy cả nhóm
fi
