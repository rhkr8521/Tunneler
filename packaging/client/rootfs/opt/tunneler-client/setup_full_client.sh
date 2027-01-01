#!/usr/bin/env bash
# Tunneler 클라이언트 설정. 질문은 하지 않고 환경 변수 TUNNEL_TOKEN으로 토큰을 받는다. 없으면 저장된 토큰을 쓴다.
set -uo pipefail
umask 022

APP=/opt/tunneler-client

[[ $EUID -eq 0 ]] || { echo "Run as root." >&2; exit 1; }
SETUP_LOG=/var/log/tunneler-client-setup.log
: >"$SETUP_LOG"; chmod 600 "$SETUP_LOG"
# shellcheck source=/dev/null
. "$APP/ui.sh"
# shellcheck source=/dev/null
. "$APP/service.sh"

TOKEN="${TUNNEL_TOKEN:-}"
die() { ui_err "$1"; ui_log_tail 12; exit 1; }

ui_title "Tunneler Client" "$(cat "$APP/VERSION" 2>/dev/null || echo dev)"
ui_step "$(t 'Python 환경 준비' 'Python environment')" prepare_venv "$APP" ||
  die "$(t '필요한 Python 패키지를 설치하지 못했습니다. 인터넷 연결을 확인한 뒤 "sudo dpkg --configure -a"로 다시 시도하세요.' \
          'Could not install the Python packages. Check the internet connection and retry with "sudo dpkg --configure -a".')"
chown -R root:root "$APP"
if grep -qs 'APP=/opt/tunneler-client' /usr/local/bin/tunneler-client; then rm -f /usr/local/bin/tunneler-client; fi

if [[ -n "$TOKEN" ]] && ! valid_token "$TOKEN"; then
  ui_warn "$(t '토큰이 올바르지 않아 저장하지 않았습니다.' 'That token is not valid, so it was not saved.')"
  TOKEN=''
fi
if [[ -z "$TOKEN" && -z "$(env_get "$ENV_FILE" TUNNEL_TOKEN)" ]]; then
  [[ ! -f "$UNIT" ]] || systemctl disable --now tunneler-client >>"$SETUP_LOG" 2>&1 || true
  ui_rule
  printf '  %s%s%s\n' "$C_BOLD" "$(t '설치했습니다. 아직 터널에 연결하지 않았습니다.' 'Installed, but not connected to a tunnel yet.')" "$C_OFF"
  ui_note "$(t '대시보드에서 터널을 만들고 토큰을 복사해 실행하세요.' 'Create a tunnel in the dashboard, copy its token and run:')"
  printf '\n    sudo tunneler-client service install <token>\n\n'
  exit 0
fi
[[ -z "$TOKEN" ]] || ui_step "$(t '토큰 저장' 'Token')" save_token "$TOKEN" ||
  die "$(t '토큰을 저장하지 못했습니다.' 'Could not save the token.')"

ui_step "$(t '서비스 시작' 'Service')" start_service || ui_log_tail 12
REASON=''
if ui_step "$(t '서버 연결 확인' 'Connection to the server')" wait_registered; then
  ui_rule
  printf '  %s%s%s\n' "$C_BOLD" "$(t '연결되었습니다. 이제 대시보드에서 경로를 추가하세요.' 'Connected. Add routes in the dashboard.')" "$C_OFF"
else
  ui_rule
  printf '  %s%s%s\n' "$C_BOLD" "$(t '설치했지만 아직 서버에 연결되지 않았습니다.' 'Installed, but not connected to the server yet.')" "$C_OFF"
  [[ -z "$REASON" ]] || ui_note "$REASON"
  ui_note "$(t '연결될 때까지 계속 다시 시도합니다.' 'The client keeps retrying.')"
fi
printf '\n'
ui_field "$(t '상태 보기' 'Status')" "tunneler-client status"
ui_field "$(t '로그 보기' 'Logs')" "sudo tunneler-client logs"
ui_field "$(t '토큰 바꾸기' 'Change token')" "sudo tunneler-client service install <token>"
printf '\n'
exit 0
