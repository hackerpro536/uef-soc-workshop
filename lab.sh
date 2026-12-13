#!/usr/bin/env bash
# Điều khiển lab SOC sau khi đã dựng bằng ./setup.sh.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
SN="$HERE/wazuh-docker/single-node"

usage() {
  cat <<EOF
Cách dùng: ./lab.sh <lệnh>

  start              bật các container của lab
  stop               tắt lab, giữ nguyên dữ liệu
  status             trạng thái các container
  check              kiểm tra đường ống: Suricata -> Wazuh -> AI
  attack [giai đoạn] chạy tấn công: recon | brute | sqli | inject | all (mặc định: all)
  logs <dịch vụ>     60 dòng log cuối của một dịch vụ (suricata, victim, wazuh.manager, ai-enricher...)
  ai-logs            theo dõi log của lớp AI
  ai-reload          nạp lại lớp AI sau khi sửa .env
  env                in đường dẫn tệp .env
  url                in địa chỉ dashboard
  down               gỡ container, giữ dữ liệu
  reset              gỡ container và XÓA toàn bộ dữ liệu của lab
EOF
}

cmd="${1:-help}"
case "$cmd" in help|-h|--help) usage; exit 0 ;; esac

[ -d "$SN" ] || { echo "Chưa dựng lab. Chạy ./setup.sh trước." >&2; exit 1; }
docker info >/dev/null 2>&1 || { echo "Docker chưa chạy." >&2; exit 1; }
cd "$SN"

section() { printf '\n--- %s ---\n' "$*"; }

case "$cmd" in
  start)     docker compose up -d ;;
  stop)      docker compose stop ;;
  status)    docker compose ps ;;
  attack)    docker compose run --rm attacker "${2:-all}" ;;
  logs)      docker compose logs --no-color --tail 60 "${2:?Thiếu tên dịch vụ, ví dụ: ./lab.sh logs suricata}" ;;
  ai-logs)   docker compose logs -f --tail 50 ai-enricher ;;
  ai-reload) docker compose up -d --force-recreate ai-enricher ;;
  env)       echo "$SN/.env" ;;
  url)
    port="$(grep -E '^DASHBOARD_PORT=' .env 2>/dev/null | tail -1 | cut -d= -f2 || true)"
    if [ -z "$port" ] || [ "$port" = "443" ]; then echo "https://localhost"; else echo "https://localhost:$port"; fi
    ;;
  down)      docker compose down ;;
  reset)
    printf 'Xóa toàn bộ dữ liệu của lab (cảnh báo, chỉ mục, cấu hình trong volume)? Gõ "yes" để tiếp tục: '
    read -r answer
    [ "$answer" = "yes" ] || { echo "Đã hủy."; exit 0; }
    docker compose --profile attack down -v
    ;;
  check)
    section "Container"
    docker compose ps --format 'table {{.Service}}\t{{.State}}\t{{.Status}}'
    section "1. Suricata có ghi cảnh báo không (fast.log, 3 dòng cuối)"
    if [ "$(docker compose ps --format '{{.State}}' suricata 2>/dev/null)" = "running" ]; then
      docker compose exec -T suricata sh -c 'tail -n 3 /var/log/suricata/fast.log 2>/dev/null || echo "(chưa có fast.log)"' || true
    else
      echo "Suricata KHÔNG chạy. 15 dòng log cuối của nó:"
      docker compose logs --no-color --tail 15 suricata || true
    fi
    section "2. Wazuh manager có đọc được eve.json không"
    docker compose exec -T wazuh.manager sh -c 'ls -l /var/log/suricata/eve.json 2>/dev/null || echo "(manager không thấy eve.json)"' || true
    section "3. Wazuh có sinh cảnh báo của lab không (đếm trong alerts.json)"
    docker compose exec -T wazuh.manager sh -c 'grep -c "\"lab\"" /var/ossec/logs/alerts/alerts.json 2>/dev/null || true' || true
    section "4. Lớp AI có ghi tóm tắt không (triage.json, dòng cuối)"
    docker compose exec -T wazuh.manager sh -c 'tail -n 1 /var/log/ai-triage/triage.json 2>/dev/null || echo "(chưa có bản tóm tắt nào)"' || true
    section "5. Log gần nhất của lớp AI"
    docker compose logs --tail 5 ai-enricher || true
    ;;
  *) usage; exit 2 ;;
esac
