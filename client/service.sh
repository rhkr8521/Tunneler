# shellcheck shell=bash
# 클라이언트 서비스 등록. 패키지 설정 스크립트와 tunneler-client 명령이 함께 쓴다. ui.sh가 먼저 필요하다.

APP=/opt/tunneler-client
OS="$(uname -s)"
if [[ $OS == Darwin ]]; then
  ENV_FILE=$APP/client.env
  ORIGIN_FILE=$APP/origin  # 업데이트를 받을 서버. 토큰 파일은 서비스 사용자도 고칠 수 있어 따로 둔다
  PLIST=/Library/LaunchDaemons/com.tunneler.client.plist
  CLIENT_LOG=$APP/client.log
else
  ENV_FILE=/etc/default/tunneler-client
  UNIT=/etc/systemd/system/tunneler-client.service
fi

# 서비스에는 로캘이 없으므로 로그의 언어를 적어 둔다. 자동 업데이트처럼 로캘 없이 실행되면 쓰던 언어를 그대로 둔다
service_lang() {
  local old=''
  case "${LC_ALL:-${LC_MESSAGES:-${LANG:-}}}" in ''|C|C.*|POSIX) old="$(grep -shoE 'TUNNELER_LANG(=|</key><string>)(ko|en)' "${UNIT:-}" "${PLIST:-}" | grep -oE '(ko|en)$' | head -n 1)" ;; esac
  printf '%s' "${old:-$UI_LANG}"
}

write_service() {
  local lang
  lang="$(service_lang)"
  if [[ $OS == Darwin ]]; then
    local user="${SUDO_USER:-root}"
    : >>"$CLIENT_LOG"
    chown "$user" "$ENV_FILE" "$CLIENT_LOG" || return 1
    cat >"$PLIST" <<PLIST_EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>com.tunneler.client</string>
  <key>UserName</key><string>$user</string>
  <key>ProgramArguments</key><array>
    <string>$APP/.venv/bin/python</string><string>-u</string><string>-B</string>
    <string>$APP/client.py</string><string>service</string><string>--env-file</string><string>$ENV_FILE</string>
  </array>
  <key>EnvironmentVariables</key><dict><key>TUNNELER_LANG</key><string>$lang</string></dict>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>StandardOutPath</key><string>$CLIENT_LOG</string>
  <key>StandardErrorPath</key><string>$CLIENT_LOG</string>
</dict></plist>
PLIST_EOF
    chmod 644 "$PLIST"
    return
  fi
  cat >"$UNIT" <<UNIT_EOF
# Tunneler가 관리합니다. 바꾸려면 'systemctl edit tunneler-client'를 사용하세요.
[Unit]
Description=Tunneler Client
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=0

[Service]
DynamicUser=yes
# 토큰은 프로세스 목록에 보이지 않도록 이 파일의 환경 변수로만 넘긴다
EnvironmentFile=$ENV_FILE
Environment=PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 TUNNELER_LANG=$lang
ExecStart=$APP/.venv/bin/python $APP/client.py service
Restart=always
RestartSec=5
TimeoutStopSec=15
LimitNOFILE=65536
NoNewPrivileges=yes
ProtectHome=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
PrivateDevices=yes
CapabilityBoundingSet=
RestrictRealtime=yes
RestrictNamespaces=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK
LockPersonality=yes
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallErrorNumber=EPERM

[Install]
WantedBy=multi-user.target
UNIT_EOF
}

stop_service() {
  if [[ $OS == Darwin ]]; then launchctl bootout system "$PLIST" 2>/dev/null || true; else systemctl stop tunneler-client; fi
}

start_service() {
  write_service || return 1
  if [[ $OS == Darwin ]]; then
    stop_service
    : >"$CLIENT_LOG"
    launchctl bootstrap system "$PLIST"
  else
    systemctl daemon-reload && systemctl enable tunneler-client && systemctl restart tunneler-client
  fi
}

remove_service() {
  if [[ $OS == Darwin ]]; then
    stop_service
    rm -f "$PLIST"
  else
    systemctl disable --now tunneler-client || true
    rm -f "$UNIT"
    systemctl daemon-reload
  fi
}

service_output() {
  if [[ $OS == Darwin ]]; then cat "$CLIENT_LOG"; else
    # 방금 시작한 실행의 기록만 본다. 시각으로 거르면 이전 실행의 기록이 섞일 수 있다
    journalctl "_SYSTEMD_INVOCATION_ID=$(systemctl show tunneler-client -p InvocationID --value)" -o cat --no-pager 2>/dev/null; fi
}

wait_registered() {  # 등록 결과를 로그에서 확인하고, 실패하면 사유를 REASON에 담는다
  local out='' at='^([0-9: -]+ )?'  # 파일에 남는 로그에는 시각이 붙는다
  for _ in $(seq 1 24); do
    out="$(service_output)"
    if grep -qE "$at\[OK\]" <<<"$out"; then return 0; fi
    if grep -qE "$at\[ERR\]" <<<"$out"; then break; fi
    sleep 0.5
  done
  # shellcheck disable=SC2034
  REASON="$(grep -E "$at\[ERR\]" <<<"$out" | tail -n 1)"
  [[ -n "$REASON" ]] || REASON="$(grep -E "$at\[WARN\]" <<<"$out" | tail -n 1)"
  return 1
}

token_origin() {  # 토큰에 들어 있는 서버 주소
  python3 - "$1" <<'PY'
import base64, json, sys
token = sys.argv[1]
url = json.loads(base64.urlsafe_b64decode(token + "=" * (-len(token) % 4)))["u"]
print(url.replace("ws", "http", 1).rsplit("/_ws", 1)[0])
PY
}

valid_token() { [[ "$1" =~ ^eyJ[A-Za-z0-9_-]{60,}$ ]]; }

# 토큰만 저장한다. 3.0 이전 설정이 있으면 공개하던 포트를 확인할 수 있게 따로 보관한다
save_token() {
  local tmp
  if [[ -n "$(env_get "$ENV_FILE" WS_URL)" ]]; then
    cp -p "$ENV_FILE" "$ENV_FILE.local-config" && chmod 600 "$ENV_FILE.local-config" || return 1
  fi
  tmp="$(mktemp "$ENV_FILE.XXXXXX")" || return 1
  env_write "$tmp" TUNNEL_TOKEN "$1" && chmod 600 "$tmp" && mv -f "$tmp" "$ENV_FILE" || return 1
  [[ $OS != Darwin ]] || { rm -f "$ORIGIN_FILE"; token_origin "$1" >"$ORIGIN_FILE"; }
}
