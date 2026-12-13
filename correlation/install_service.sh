#!/usr/bin/env bash
# Cài hoặc cập nhật service ids-correlation trên máy IDS.
#   sudo bash install_service.sh            # cài / cập nhật code rồi khởi động lại
#   sudo bash install_service.sh --remove   # gỡ service
set -euo pipefail

SRC="$(cd "$(dirname "$0")" && pwd)"
DEST=/opt/hybrid-ids/correlation
UNIT=/etc/systemd/system/ids-correlation.service

if [ "$(id -u)" -ne 0 ]; then
    echo "Cần chạy bằng sudo" >&2
    exit 1
fi

if [ "${1:-}" = "--remove" ]; then
    systemctl disable --now ids-correlation 2>/dev/null || true
    rm -f "$UNIT"
    rm -rf "$DEST"
    systemctl daemon-reload
    echo "Đã gỡ ids-correlation (dữ liệu trong ES vẫn giữ nguyên)"
    exit 0
fi

mkdir -p "$DEST"
# config.json ở /opt chỉ chép lần đầu, để không ghi đè chỉnh sửa trên máy.
install -m 644 "$SRC"/*.py "$DEST"/
[ -f "$DEST/config.json" ] || install -m 644 "$SRC/config.json" "$DEST/config.json"
install -m 644 "$SRC/ids-correlation.service" "$UNIT"

systemctl daemon-reload
systemctl enable ids-correlation >/dev/null
systemctl restart ids-correlation
sleep 3
echo "ids-correlation: $(systemctl is-active ids-correlation)"
echo "Xem log: journalctl -u ids-correlation -f"
