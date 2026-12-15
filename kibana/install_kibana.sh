#!/usr/bin/env bash
# Cài Kibana 8.x trên máy IDS (Ubuntu 22.04) và import dashboard Correlation.
#
#   sudo bash install_kibana.sh                 # cài Kibana + cấu hình + import dashboard
#   sudo SKIP_DASHBOARD=1 bash install_kibana.sh  # chỉ cài Kibana, không import
#
# Biến môi trường tùy chọn:
#   KIBANA_HOST=0.0.0.0         địa chỉ lắng nghe (mặc định mở LAN cho lab)
#   KIBANA_PORT=5601
#   ES_URL=http://localhost:9200
#   KIBANA_VERSION=8.19.26      mặc định lấy theo phiên bản Elasticsearch đã cài
#   KIBANA_URL=http://localhost:5601
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
KIBANA_HOST="${KIBANA_HOST:-0.0.0.0}"
KIBANA_PORT="${KIBANA_PORT:-5601}"
ES_URL="${ES_URL:-http://localhost:9200}"
KIBANA_URL="${KIBANA_URL:-http://localhost:${KIBANA_PORT}}"
SKIP_DASHBOARD="${SKIP_DASHBOARD:-0}"
KIBANA_CONFIG="/etc/kibana/kibana.yml"

if [ "$(id -u)" -ne 0 ]; then
  echo "Hãy chạy bằng sudo: sudo bash $0" >&2
  exit 1
fi

export DEBIAN_FRONTEND=noninteractive

if ! command -v curl >/dev/null 2>&1 || ! command -v gpg >/dev/null 2>&1; then
  apt-get update -o Acquire::Retries=3 || true
  apt-get install -y --no-install-recommends curl gnupg ca-certificates
fi

# --- 1. Elastic 8.x apt repo (dùng chung với Elasticsearch setup.sh) --------
if [ ! -f /etc/apt/sources.list.d/elastic-8.x.list ]; then
  echo "==> Thêm kho Elastic 8.x"
  curl -fsSL https://artifacts.elastic.co/GPG-KEY-elasticsearch \
    | gpg --dearmor --yes -o /usr/share/keyrings/elastic.gpg
  echo "deb [signed-by=/usr/share/keyrings/elastic.gpg] https://artifacts.elastic.co/packages/8.x/apt stable main" \
    > /etc/apt/sources.list.d/elastic-8.x.list
fi
apt-get update -o Acquire::Retries=3 -o Acquire::http::Timeout=20 || true

# --- 2. Cài Kibana, ưu tiên cùng version với Elasticsearch ------------------
PKG_VERSION="${KIBANA_VERSION:-}"
if [ -z "$PKG_VERSION" ] && dpkg -s elasticsearch >/dev/null 2>&1; then
  ES_VERSION="$(dpkg-query -W -f='${Version}' elasticsearch 2>/dev/null || true)"
  ES_VERSION="${ES_VERSION%%-*}"
  if [ -n "$ES_VERSION" ] && apt-cache madison kibana 2>/dev/null \
      | grep -qE "[[:space:]]${ES_VERSION//./\\.}([[:space:]]|$)"; then
    PKG_VERSION="$ES_VERSION"
  fi
fi

if dpkg -s kibana >/dev/null 2>&1; then
  echo "==> Kibana đã cài: $(dpkg-query -W -f='${Version}' kibana)"
elif [ -n "$PKG_VERSION" ]; then
  echo "==> Cài Kibana $PKG_VERSION"
  apt-get install -y "kibana=$PKG_VERSION"
else
  echo "==> Cài Kibana (bản mới nhất trong kho 8.x)"
  apt-get install -y kibana
fi

# --- 3. Cấu hình Kibana -> Elasticsearch ------------------------------------
echo "==> Ghi $KIBANA_CONFIG"
mkdir -p /etc/kibana
# Tạo key mã hoá một lần để session/alerting ổn định giữa các lần restart.
if [ -f "$KIBANA_CONFIG" ] && grep -q '^xpack.encryptedSavedObjects.encryptionKey:' "$KIBANA_CONFIG"; then
  ENC_KEY="$(grep '^xpack.encryptedSavedObjects.encryptionKey:' "$KIBANA_CONFIG" | awk '{print $2}')"
  REPORT_KEY="$(grep '^xpack.reporting.encryptionKey:' "$KIBANA_CONFIG" | awk '{print $2}')"
  SEC_KEY="$(grep '^xpack.security.encryptionKey:' "$KIBANA_CONFIG" | awk '{print $2}')"
else
  ENC_KEY="$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')"
  REPORT_KEY="$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')"
  SEC_KEY="$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')"
fi

cat > "$KIBANA_CONFIG" <<EOF
# Hybrid IDS lab — Kibana đọc dữ liệu từ Elasticsearch local.
# LƯU Ý: cấu hình này mở cổng ${KIBANA_PORT} không có xác thực (giống ES lab).
server.port: ${KIBANA_PORT}
server.host: "${KIBANA_HOST}"
elasticsearch.hosts: ["${ES_URL}"]
xpack.encryptedSavedObjects.encryptionKey: "${ENC_KEY}"
xpack.reporting.encryptionKey: "${REPORT_KEY}"
xpack.security.encryptionKey: "${SEC_KEY}"
EOF
chown root:kibana "$KIBANA_CONFIG" 2>/dev/null || true
chmod 660 "$KIBANA_CONFIG" 2>/dev/null || true

# --- 4. Bật service + chờ Kibana sẵn sàng -----------------------------------
echo "==> Khởi động Kibana"
systemctl daemon-reload
systemctl enable kibana >/dev/null 2>&1 || true
systemctl restart kibana

READY=0
for _ in $(seq 1 90); do
  if curl -sf "${KIBANA_URL}/api/status" >/dev/null 2>&1; then
    READY=1
    break
  fi
  sleep 2
done

if [ "$READY" -ne 1 ]; then
  echo "(!) Kibana chưa phản hồi tại ${KIBANA_URL}; xem: journalctl -u kibana -n 100 --no-pager" >&2
  exit 1
fi
echo "Kibana đang chạy tại ${KIBANA_URL}"

# --- 5. Import dashboard Correlation ----------------------------------------
if [ "$SKIP_DASHBOARD" != "1" ]; then
  echo "==> Import dashboard Alert Correlation"
  if command -v python3 >/dev/null 2>&1; then
    python3 "$SCRIPT_DIR/setup_kibana.py" --kibana-url "$KIBANA_URL"
  else
    echo "(!) Không thấy python3; hãy import thủ công file:" >&2
    echo "    $SCRIPT_DIR/ids-correlation-dashboard.ndjson" >&2
  fi
fi

echo
echo "Xong. Mở dashboard:"
echo "  ${KIBANA_URL}/app/dashboards#/view/ids-correlated-dashboard"
echo
echo "Kiểm tra dữ liệu correlation trong Elasticsearch:"
echo "  curl -s '${ES_URL}/_cat/indices/ids-correlated-*?v'"
