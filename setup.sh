#!/usr/bin/env bash
# Dựng lab SOC: Wazuh (single-node) + Suricata + máy nạn nhân + máy tấn công + lớp AI.
# Chạy một lần để dựng. Sau đó dùng ./lab.sh để bật, tắt, tấn công, xem log.
set -euo pipefail

WAZUH_VERSION="v4.14.7"
HERE="$(cd "$(dirname "$0")" && pwd)"
SN="$HERE/wazuh-docker/single-node"

need() { command -v "$1" >/dev/null 2>&1 || { echo "Thiếu lệnh: $1" >&2; exit 1; }; }
need git
need docker
docker compose version >/dev/null 2>&1 || { echo "Thiếu Docker Compose (lệnh 'docker compose')." >&2; exit 1; }
docker info >/dev/null 2>&1 || { echo "Docker chưa chạy. Mở Docker Desktop (hoặc khởi động dịch vụ docker) rồi chạy lại." >&2; exit 1; }

# Bộ nhớ cấp cho Docker: Wazuh indexer cần khá nhiều, dưới 6 GB dễ bị treo khi khởi động.
mem_bytes="$(docker info --format '{{.MemTotal}}' 2>/dev/null || echo 0)"
mem_gb=$(( mem_bytes / 1024 / 1024 / 1024 ))
if [ "$mem_gb" -lt 6 ]; then
  echo "CẢNH BÁO: Docker chỉ được cấp khoảng ${mem_gb} GB RAM. Nên cấp ít nhất 6 GB, tốt nhất 8 GB trở lên" >&2
  echo "          (Docker Desktop: Settings > Resources > Memory)." >&2
fi

# Cổng mà Wazuh mở ra máy host. Nếu đã có dịch vụ khác chiếm thì compose sẽ lỗi khi khởi động.
# Trả về 0 nếu cổng đang bị một dịch vụ KHÔNG thuộc lab này giữ.
# Các cổng do chính lab này đang mở (khi chạy lại setup.sh lúc lab đã bật). Docker in dải cổng dạng "1514-1515->1514-1515".
lab_ports() {
  docker ps --filter "label=com.docker.compose.project=single-node" --format '{{.Ports}}' 2>/dev/null \
    | tr ',' '\n' \
    | sed -nE 's/.*:([0-9]+)(-([0-9]+))?->.*/\1 \3/p' \
    | while read -r first last; do seq "$first" "${last:-$first}"; done \
    | sort -u
}
OWN_PORTS=" $(lab_ports | tr '\n' ' ')"

port_busy() {
  command -v lsof >/dev/null 2>&1 || return 1
  case "$OWN_PORTS" in *" $1 "*) return 1 ;; esac
  lsof -nP -iTCP:"$1" -sTCP:LISTEN >/dev/null 2>&1 || return 1
  return 0
}

# Cổng dashboard: lấy từ biến môi trường, rồi từ .env của lab, mặc định 443.
# Nếu không ai chỉ định mà 443 đang bận (ví dụ một container khác đã dùng), tự chọn cổng trống kế tiếp.
dash_explicit=1
if [ -z "${DASHBOARD_PORT:-}" ]; then
  DASHBOARD_PORT="$(grep -E '^DASHBOARD_PORT=' "$SN/.env" 2>/dev/null | tail -1 | cut -d= -f2 || true)"
fi
if [ -z "${DASHBOARD_PORT:-}" ]; then DASHBOARD_PORT=443; dash_explicit=0; fi
if port_busy "$DASHBOARD_PORT"; then
  if [ "$dash_explicit" = "1" ]; then
    echo "Cổng dashboard $DASHBOARD_PORT đang bị dịch vụ khác dùng. Chọn cổng khác: DASHBOARD_PORT=<cổng> ./setup.sh" >&2
    exit 1
  fi
  for cand in 8443 9443 10443; do
    if ! port_busy "$cand"; then
      echo "==> Cổng 443 đang bị dịch vụ khác dùng, dashboard của lab sẽ chạy ở cổng $cand"
      DASHBOARD_PORT="$cand"; break
    fi
  done
  if [ "$DASHBOARD_PORT" = "443" ]; then
    echo "Không tìm được cổng trống cho dashboard (đã thử 443, 8443, 9443, 10443)." >&2; exit 1
  fi
fi

busy=""
for p in 1514 1515 9200 55000; do
  if port_busy "$p"; then busy="$busy $p"; fi
done
if [ -n "$busy" ]; then
  echo "Các cổng đang bị dịch vụ khác dùng:$busy" >&2
  echo "Tắt dịch vụ đó (kiểm tra: lsof -nP -iTCP:<cổng> -sTCP:LISTEN) rồi chạy lại setup.sh." >&2
  exit 1
fi

if [ "$(uname -s)" = "Linux" ]; then
  current="$(sysctl -n vm.max_map_count 2>/dev/null || echo 0)"
  if [ "$current" -lt 262144 ]; then
    echo "vm.max_map_count hiện là $current, Wazuh indexer cần ít nhất 262144." >&2
    echo "Chạy lệnh sau rồi chạy lại setup.sh:  sudo sysctl -w vm.max_map_count=262144" >&2
    exit 1
  fi
fi

if [ ! -d "$HERE/wazuh-docker" ]; then
  echo "==> Tải wazuh-docker $WAZUH_VERSION"
  git clone --depth 1 -b "$WAZUH_VERSION" https://github.com/wazuh/wazuh-docker.git "$HERE/wazuh-docker"
fi

echo "==> Chép cấu hình lab vào $SN"
cp "$HERE/docker-compose.override.yml" "$SN/docker-compose.override.yml"
rm -rf "$SN/lab"
cp -R "$HERE/lab" "$SN/lab"
# Suricata chạy bằng tài khoản không phải root trong container, nên tệp luật phải cho mọi tài khoản đọc được.
chmod -R a+rX "$SN/lab"
[ -f "$SN/.env" ] || cp "$HERE/.env.example" "$SN/.env"

# Ghi cổng dashboard vào .env và cho tệp compose gốc của Wazuh đọc biến này.
if grep -qE '^DASHBOARD_PORT=' "$SN/.env"; then
  sed -i.bak -E "s/^DASHBOARD_PORT=.*/DASHBOARD_PORT=$DASHBOARD_PORT/" "$SN/.env"
else
  printf '\n# Cổng của Wazuh dashboard trên máy host (setup.sh ghi dòng này).\nDASHBOARD_PORT=%s\n' "$DASHBOARD_PORT" >> "$SN/.env"
fi
sed -i.bak -E 's/"?443:5601"?/"${DASHBOARD_PORT:-443}:5601"/' "$SN/docker-compose.yml"
rm -f "$SN/.env.bak" "$SN/docker-compose.yml.bak"
grep -q 'DASHBOARD_PORT' "$SN/docker-compose.yml" || { echo "Không chỉnh được cổng dashboard trong docker-compose.yml của Wazuh." >&2; exit 1; }

CONF="$SN/config/wazuh_cluster/wazuh_manager.conf"
if ! grep -q "LAB-SOC" "$CONF"; then
  echo "==> Thêm cấu hình đọc log Suricata và kết quả AI vào Wazuh manager"
  cat "$HERE/lab/wazuh/ossec_lab.conf" >> "$CONF"
fi

cd "$SN"
if [ ! -f config/wazuh_indexer_ssl_certs/root-ca.pem ]; then
  echo "==> Tạo chứng chỉ"
  docker compose -f generate-indexer-certs.yml run --rm generator
fi

echo "==> Tải image (lần đầu khoảng 2 GB, mất vài phút)"
# Docker Hub đôi khi rớt kết nối giữa chừng (TLS handshake timeout). Phần đã tải được giữ lại, nên chỉ cần thử lại.
pulled=0
for attempt in 1 2 3 4 5; do
  if docker compose pull --ignore-buildable; then pulled=1; break; fi
  echo "    Tải image lỗi (lần $attempt/5), thử lại sau 10 giây..." >&2
  sleep 10
done
if [ "$pulled" != "1" ]; then
  echo "Không tải được image sau 5 lần. Kiểm tra mạng (hoặc VPN, proxy) rồi chạy lại ./setup.sh - phần đã tải không mất." >&2
  exit 1
fi

echo "==> Khởi động các container"
docker compose up -d --build

echo "==> Dựng sẵn image máy tấn công"
docker compose --profile attack build attacker

echo "==> Chờ Wazuh manager sẵn sàng"
for _ in $(seq 1 60); do
  if docker compose exec -T wazuh.manager test -d /var/ossec/etc/rules 2>/dev/null; then break; fi
  sleep 5
done

echo "==> Nạp luật riêng của lab"
docker compose cp lab/wazuh/local_rules.xml wazuh.manager:/var/ossec/etc/rules/local_rules.xml
docker compose exec -T wazuh.manager chown wazuh:wazuh /var/ossec/etc/rules/local_rules.xml
docker compose exec -T wazuh.manager chmod 660 /var/ossec/etc/rules/local_rules.xml
docker compose restart wazuh.manager

DASH_URL="https://localhost"; [ "$DASHBOARD_PORT" = "443" ] || DASH_URL="https://localhost:$DASHBOARD_PORT"

cat <<EOF

Xong. Chờ thêm 1 đến 2 phút để dashboard khởi động.

  Dashboard : $DASH_URL   (trình duyệt sẽ cảnh báo chứng chỉ tự ký)
  Tài khoản : admin / SecretPassword   (mặc định của wazuh-docker, chỉ dùng cho lab)

Điều khiển lab từ thư mục này:

  ./lab.sh status          # trạng thái các container
  ./lab.sh check           # kiểm tra đường ống Suricata -> Wazuh -> AI
  ./lab.sh attack all      # chạy cả kịch bản tấn công (recon | brute | sqli | inject | all)
  ./lab.sh ai-logs         # xem AI tóm tắt sự cố
  ./lab.sh stop            # tắt lab, giữ dữ liệu
  ./lab.sh start           # bật lại

Cấu hình LLM nằm trong: $SN/.env   (sửa xong chạy ./lab.sh ai-reload)
EOF
