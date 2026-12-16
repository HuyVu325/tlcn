#!/usr/bin/env bash
# Dọn TOÀN BỘ dữ liệu cũ trên máy IDS trước một lần demo / thí nghiệm mới:
#   - Snort:         dừng Snort live, xoá alert_json.txt / alert_fast.txt, xoá vị trí đọc của shipper
#   - ML:            dừng pipeline (idsctl stop), xoá pcap / flow CSV / spool / state / log runtime
#   - Elasticsearch: xoá index ids-alerts-*, ids-ml-alerts-*, ids-ml-flows-*, ids-correlated-*
#   rồi bật lại ids-shipper và ids-correlation.
#
# GIỮ NGUYÊN: model ML, config, rules, index template, dashboard Kibana, thư mục ~/eval.
#
# Lưu ý: evaluate.py đọc alert trong Elasticsearch, nên chấm lần chạy trước rồi mới reset.
#
# Dùng: sudo bash scripts/reset_demo.sh            # hỏi xác nhận
#       sudo bash scripts/reset_demo.sh -y         # không hỏi
# Biến môi trường:
#   ES_URL=http://localhost:9200
#   ML_DIR=<repo>/ML_Branch        # thư mục nhánh ML trên máy IDS
#   EVAL_DIR=~/eval                # chỉ dùng để in hướng dẫn cuối (nơi lưu các lần chạy)
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$SCRIPT_DIR/../.." && pwd)"
RUN_USER="${SUDO_USER:-$USER}"
RUN_HOME="$(getent passwd "$RUN_USER" | cut -d: -f6)"

ES="${ES_URL:-http://localhost:9200}"
ML_DIR="${ML_DIR:-$REPO/ML_Branch}"
EVAL_DIR="${EVAL_DIR:-$RUN_HOME/eval}"
LOGDIR="/var/log/snort"
SHIPPER_STATE="/var/lib/ids-shipper.state"
INDICES="ids-alerts-*,ids-ml-alerts-*,ids-ml-flows-*,ids-correlated-*"

ASSUME_YES=0
for arg in "$@"; do
    case "$arg" in
        -y|--yes) ASSUME_YES=1 ;;
        -h|--help) sed -n '2,18p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) echo "Tuỳ chọn lạ: $arg"; exit 1 ;;
    esac
done

[ "$(id -u)" -eq 0 ] || { echo "Cần chạy bằng sudo: sudo bash $0"; exit 1; }

echo "Sẽ dọn trên máy này:"
echo "  - Snort: $LOGDIR/alert_json.txt, alert_fast.txt, $SHIPPER_STATE"
echo "  - ML:    $ML_DIR/data/runtime/{pcaps,flows,spool,state} và $ML_DIR/logs/*.log"
echo "  - ES:    $INDICES  ($ES)"
if [ "$ASSUME_YES" -ne 1 ]; then
    read -r -p "Tiếp tục? [y/N] " ans
    case "$ans" in y|Y|yes) ;; *) echo "Huỷ."; exit 1 ;; esac
fi

# ---------------------------------------------------------------------------
echo
echo "[1/5] Dừng các tiến trình đang ghi dữ liệu"
pkill -INT -x snort 2>/dev/null && echo "     đã dừng Snort live" || echo "     Snort không chạy"
for svc in ids-shipper ids-correlation; do
    if systemctl cat "$svc" >/dev/null 2>&1; then
        systemctl stop "$svc" && echo "     đã dừng $svc"
    fi
done
if [ -x "$ML_DIR/idsctl" ]; then
    # idsctl chạy bằng user thường (pid/log thuộc user đó)
    sudo -u "$RUN_USER" bash -c "cd '$ML_DIR' && ./idsctl stop" >/dev/null 2>&1 \
        && echo "     đã dừng pipeline ML (idsctl stop)"
    # phòng tcpdump của ML còn sót (chỉ tcpdump ghi vào thư mục pcap của ML, không đụng tcpdump khác)
    pkill -f "[t]cpdump .*$ML_DIR/data/runtime/pcaps/" 2>/dev/null || true
else
    echo "     (!) không thấy $ML_DIR/idsctl — bỏ qua nhánh ML (đặt ML_DIR=... nếu ở chỗ khác)"
fi
sleep 2

# ---------------------------------------------------------------------------
echo "[2/5] Xoá dữ liệu Elasticsearch"
if curl -s "$ES" >/dev/null 2>&1; then
    names=$(curl -s "$ES/_cat/indices/$INDICES?h=index&expand_wildcards=all" \
            | sort | tr '\n' ',' | sed 's/,$//')
    if [ -n "$names" ]; then
        # Xoá theo tên cụ thể (ES 8 mặc định chặn DELETE bằng wildcard)
        if curl -sf -X DELETE "$ES/$names" >/dev/null; then
            echo "     đã xoá index: ${names//,/ }"
        else
            echo "     (!) xoá index thất bại: $names"
        fi
    else
        echo "     không có index nào để xoá"
    fi
else
    echo "     (!) Elasticsearch không phản hồi ở $ES — chưa xoá được index"
fi

# ---------------------------------------------------------------------------
echo "[3/5] Xoá log Snort và vị trí đọc của shipper"
mkdir -p "$LOGDIR"
rm -f "$LOGDIR/alert_json.txt" "$LOGDIR/alert_fast.txt" "$SHIPPER_STATE"
echo "     đã xoá alert_json.txt, alert_fast.txt, $(basename "$SHIPPER_STATE")"

# ---------------------------------------------------------------------------
echo "[4/5] Xoá dữ liệu runtime của ML"
if [ -d "$ML_DIR" ]; then
    for d in data/runtime/pcaps data/runtime/flows data/runtime/spool data/runtime/state; do
        if [ -d "$ML_DIR/$d" ]; then
            find "$ML_DIR/$d" -mindepth 1 -delete
            echo "     đã dọn $d/"
        fi
    done
    if [ -d "$ML_DIR/logs" ]; then
        find "$ML_DIR/logs" -maxdepth 1 -type f -name '*.log' -delete
        echo "     đã xoá logs/*.log"
    fi
else
    echo "     (!) không thấy $ML_DIR"
fi

# ---------------------------------------------------------------------------
# ---------------------------------------------------------------------------
echo "[5/5] Bật lại shipper và correlation worker"
for svc in ids-shipper ids-correlation; do
    if systemctl cat "$svc" >/dev/null 2>&1; then
        systemctl start "$svc" 2>/dev/null
        echo "     $svc: $(systemctl is-active "$svc" 2>/dev/null)"
    else
        echo "     (!) chưa cài $svc"
    fi
done

echo
echo "Đã dọn xong. Giờ bật lại hai nhánh phát hiện trên IDS:"
echo "  sudo snort -c /usr/local/etc/snort/snort.lua -i ens4 -l /var/log/snort -k none -D"
echo "  cd $ML_DIR && IFACE=ens4 ./idsctl start"
echo "Sau lần chạy: chép attack_logs/*.csv (Hacker) và benign_logs/*.csv (Client) vào"
echo "  $EVAL_DIR/run_<ngày>_<giờ>/attack/ và .../benign/ trên máy này, rồi chạy evaluate.py."
