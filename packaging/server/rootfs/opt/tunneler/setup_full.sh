#!/usr/bin/env bash
# Tunneler 서버 설정. 질문은 하지 않고 환경 변수로 값을 받는다.
#
#   TUN_MODE=fresh        새로 설치. TUN_* 값으로 설정을 만든다
#   TUN_MODE=reconfigure  TUN_* 값으로 설정을 바꾼다. 터널과 정책은 건드리지 않는다
#   TUN_MODE=join         TUNNELER_JOIN의 코드로 다른 서버에서 설정을 받는다
#   TUN_MODE=upgrade      기존 설정을 그대로 두고 프로그램만 바꾼다. 방화벽도 건드리지 않는다
set -uo pipefail
umask 022

APP=/opt/tunneler
DATA=/var/lib/tunneler
LOGS=/var/log/tunneler
ETC=/etc/tunneler               # root만 쓰는 설치 기록과 백업
ACME=/var/lib/tunneler-acme
ENV_FILE=/etc/default/tunneler-server
SETUP_CONF=$ETC/setup.conf
UNIT=/etc/systemd/system/tunneler-server.service
NGINX_CONF=/etc/nginx/conf.d/tunneler.conf
FW_RECORD=$ETC/firewall.rules
TLS_DIR=/var/lib/tunneler-tls    # 서비스 계정이 읽을 수 있는 인증서 사본 (TURN용). 폴더는 root가 관리한다
HOSTS_FILE=$DATA/hostnames       # 서버가 쓰는 공개 호스트명 목록. 서비스 계정이 쓰므로 내용을 믿지 않는다
HOSTS_STATUS=$ACME/status.json   # 호스트명별 HTTPS 상태. 대시보드가 읽는다
DOMAINS_CONF=/etc/nginx/conf.d/tunneler-domains.conf
DOMAINS_DIR=$ETC/domains         # 발급 기록: 호스트명마다 파일 하나(실패 횟수와 다음 시도 시각)
DOMAINS_UNIT=/etc/systemd/system/tunneler-domains
CERT_HOOK=/etc/letsencrypt/renewal-hooks/deploy/tunneler
SERVICE_USER=tunneler

[[ $EUID -eq 0 ]] || { echo "Run as root." >&2; exit 1; }
install -d -m 0700 "$ETC"
SETUP_LOG=$ETC/setup.log
case "${1:-}" in --sync-domains) SETUP_LOG=$ETC/domains.log ;; --renew-cert) SETUP_LOG=$ETC/renew.log ;; esac
: >"$SETUP_LOG"; chmod 600 "$SETUP_LOG"
# shellcheck source=/dev/null
. "$APP/ui.sh"

MODE="${TUN_MODE:-upgrade}"
VERSION="$(cat "$APP/VERSION" 2>/dev/null || echo dev)"
WARNINGS=()

die() { ui_err "$1"; ui_log_tail 12; exit 1; }

backup() {
  [[ -f "$1" ]] || return 0
  install -d -m 0700 "$ETC/backup"
  cp -p "$1" "$ETC/backup/$(basename "$1").$(date +%Y%m%d-%H%M%S)"
}

# ===== 계정과 폴더 =====
prepare_system() {
  getent passwd "$SERVICE_USER" >/dev/null ||
    useradd --system --user-group --no-create-home --home-dir "$DATA" --shell /usr/sbin/nologin "$SERVICE_USER" || return 1
  install -d -o "$SERVICE_USER" -g "$SERVICE_USER" -m 0750 "$DATA" "$LOGS" || return 1
  install -d -m 0755 "$ACME"
}

# ===== 설정 저장 =====
save_fresh() {
  backup "$ENV_FILE"
  local tmp
  tmp="$(mktemp "$ETC/env.XXXXXX")" || return 1
  env_write "$tmp" BIND 127.0.0.1 && env_write "$tmp" PORT "$TUN_APP_PORT" &&
    env_write "$tmp" BASE_DOMAIN "$TUN_DOMAIN" && env_write "$tmp" DATA_DIR "$DATA" &&
    env_write "$tmp" TCP_PORT_RANGE "$TUN_TCP_RANGE" && env_write "$tmp" UDP_PORT_RANGE "$TUN_UDP_RANGE" &&
    env_write "$tmp" ADMIN_USERNAME "$TUN_ADMIN_ID" && env_write "$tmp" ADMIN_PASSWORD "$TUN_ADMIN_PW" &&
    env_write "$tmp" LOG_LEVEL INFO || return 1
  mv -f "$tmp" "$ENV_FILE"  # DATA_DIR이 있으면 설정이 끝난 서버로 본다
}

cluster_role() {  # main, member, 서버가 한 대면 빈 값
  python3 -I - "$DATA/cluster.json" 2>/dev/null <<'PY_EOF'
import json, sys
data = json.load(open(sys.argv[1]))
if data.get("me") and len(data.get("servers") or {}) > 1:
    print("main" if data["me"] == data.get("main") else "member")
PY_EOF
}

save_reconfigure() {
  backup "$ENV_FILE"
  env_write "$ENV_FILE" PORT "$TUN_APP_PORT" && env_write "$ENV_FILE" DATA_DIR "$DATA" &&
    env_write "$ENV_FILE" ADMIN_USERNAME "$TUN_ADMIN_ID" || return 1
  if [[ -z "$ROLE" ]]; then  # 서버가 여러 대면 모두 같아야 하므로 바꾸지 않는다
    env_write "$ENV_FILE" BASE_DOMAIN "$TUN_DOMAIN" && env_write "$ENV_FILE" TCP_PORT_RANGE "$TUN_TCP_RANGE" &&
      env_write "$ENV_FILE" UDP_PORT_RANGE "$TUN_UDP_RANGE" || return 1
  fi
  [[ -z "${TUN_ADMIN_PW:-}" ]] || env_write "$ENV_FILE" ADMIN_PASSWORD "$TUN_ADMIN_PW"
}

save_join() {  # 메인 서버에서 받은 값으로 설정한다. 관리자 비밀번호는 복사하지 않는다
  local out tmp key
  systemctl stop tunneler-server 2>/dev/null || true
  out="$("$APP/.venv/bin/python" -B "$APP/cluster.py" join "$DATA")" || return 1
  backup "$ENV_FILE"
  tmp="$(mktemp "$ETC/env.XXXXXX")" || return 1
  env_write "$tmp" BIND 127.0.0.1 && env_write "$tmp" PORT 8080 && env_write "$tmp" DATA_DIR "$DATA" &&
    env_write "$tmp" LOG_LEVEL INFO || return 1
  for key in BASE_DOMAIN TCP_PORT_RANGE UDP_PORT_RANGE; do
    env_write "$tmp" "$key" "$(sed -n "s/^$key=//p" <<<"$out")" || return 1
  done
  mv -f "$tmp" "$ENV_FILE"
}

join_error() {
  case "$(grep -oE '^(bad_code|code_expired|same_address|unreachable|too_many_attempts|dns_record_exists|token_refused|cf_[a-z_]+)\b' "$SETUP_LOG" | tail -n 1)" in
    bad_code|code_expired) t '코드가 맞지 않거나 시간이 지났습니다. 대시보드의 서버에서 명령을 다시 복사하세요.' 'The code is wrong or has expired. Copy the command again under Servers in the dashboard.' ;;
    same_address) t '지금 쓰는 서버와 공인 IP가 같습니다. 다른 공인 IP를 쓰는 서버에서 실행하세요.' 'This server has the same public IP as an existing one. Run it on a server with its own public IP.' ;;
    unreachable) t '메인 서버에 연결하지 못했습니다. 인터넷 연결과 메인 서버 상태를 확인하세요.' 'Could not reach the main server. Check the internet connection and the main server.' ;;
    too_many_attempts) t '여러 번 틀려 잠시 막혔습니다. 몇 분 뒤 다시 실행하세요.' 'Too many wrong attempts. Try again in a few minutes.' ;;
    dns_record_exists) t '이 서버의 이름으로 된 DNS 레코드가 이미 있습니다. Cloudflare에서 지우거나 다른 이름으로 추가하세요.' 'A DNS record with this server name already exists. Remove it in Cloudflare or add the server under another name.' ;;
    token_refused) t 'Cloudflare가 이 서버에서는 토큰을 거절합니다. 토큰에 IP 제한이 걸려 있습니다.' 'Cloudflare refuses the token from this server. The token is limited to certain IP addresses.' ;;
    cf_*) t '이 서버에서 Cloudflare에 연결하지 못했습니다. 인터넷 연결을 확인하고 같은 명령을 다시 실행하세요.' 'Could not reach Cloudflare from this server. Check the internet connection and run the same command again.' ;;
    *) t '메인 서버에서 설정을 받지 못했습니다.' 'Could not get the settings from the main server.' ;;
  esac
}

join_cert() {  # 공용 주소의 인증서를 DNS로 받는다
  if ! has_account; then
    certbot register --non-interactive --agree-tos --register-unsafely-without-email || return 1
  fi
  for _ in $(seq 1 30); do
    grep -q "^$DOMAIN " "$HOSTS_FILE" 2>/dev/null && break
    sleep 0.5
  done
  ( sync_until_settled ) && find_cert
}

# ===== 서비스 =====
write_unit() {
  local tmp
  tmp="$(mktemp "$ETC/unit.XXXXXX")" || return 1
  cat >"$tmp" <<UNIT_EOF
# Tunneler가 관리합니다. 바꾸려면 'systemctl edit tunneler-server'를 사용하세요.
[Unit]
Description=Tunneler Server
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=60
StartLimitBurst=10

[Service]
User=$SERVICE_USER
Group=$SERVICE_USER
EnvironmentFile=$ENV_FILE
WorkingDirectory=$DATA
ExecStart=$APP/.venv/bin/python $APP/server.py
Restart=always
RestartSec=3
TimeoutStopSec=20
LimitNOFILE=65535
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
PrivateDevices=yes
RestrictSUIDSGID=yes
RestrictRealtime=yes
RestrictNamespaces=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK
LockPersonality=yes
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallErrorNumber=EPERM
UMask=0077
ReadWritePaths=$DATA $LOGS

[Install]
WantedBy=multi-user.target
UNIT_EOF
  chmod 644 "$tmp"
  cmp -s "$tmp" "$UNIT" || backup "$UNIT"
  mv -f "$tmp" "$UNIT"
  # 대시보드에서 호스트명을 등록하면 인증서를 받아 nginx에 연결한다
  cat >"$DOMAINS_UNIT.service" <<UNIT_EOF
# Tunneler가 관리합니다
[Unit]
Description=Tunneler HTTPS for registered hostnames
After=network-online.target nginx.service

[Service]
Type=oneshot
ExecStart=$APP/setup_full.sh --sync-domains
TimeoutStartSec=1800
UNIT_EOF
  cat >"$DOMAINS_UNIT.path" <<UNIT_EOF
# Tunneler가 관리합니다
[Unit]
Description=Tunneler registered hostnames

[Path]
PathChanged=$HOSTS_FILE

[Install]
WantedBy=multi-user.target
UNIT_EOF
  cat >"$DOMAINS_UNIT.timer" <<UNIT_EOF
# Tunneler가 관리합니다
[Unit]
Description=Retry HTTPS for registered hostnames

[Timer]
OnCalendar=hourly
RandomizedDelaySec=600

[Install]
WantedBy=timers.target
UNIT_EOF
}

start_service() {
  write_unit || return 1
  chown -R "$SERVICE_USER:$SERVICE_USER" "$DATA" "$LOGS" || return 1
  systemctl daemon-reload || return 1
  systemctl enable tunneler-server || return 1
  systemctl restart tunneler-server || return 1
  systemctl enable --now tunneler-domains.path tunneler-domains.timer || return 1
  local port code
  port="$(env_get "$ENV_FILE" PORT)"
  for _ in $(seq 1 40); do
    code="$(curl -s -o /dev/null -m 2 -w '%{http_code}' "http://127.0.0.1:${port:-8080}/login")"
    [[ "$code" != 000 ]] && return 0
    sleep 0.3
  done
  journalctl -u tunneler-server -n 15 --no-pager 2>/dev/null
  return 1
}

# ===== nginx =====
# 사용자가 직접 고친 설정은 덮어쓰지 않는다
nginx_conf_is_ours() {
  [[ -f "$NGINX_CONF" && $MODE != fresh ]] || return 0
  if [[ "$(head -n 1 "$NGINX_CONF")" == '# tunneler-managed '* ]]; then
    [[ "$(head -n 1 "$NGINX_CONF" | awk '{print $3}')" == "$(tail -n +2 "$NGINX_CONF" | sha256sum | cut -d' ' -f1)" ]]
    return
  fi
  return 1
}

cert_covers() { [[ "$(openssl x509 -in "$CERT" -noout -checkhost "$1" 2>/dev/null)" == *'does match'* ]]; }

find_cert() {  # 쓸 수 있는 인증서를 CERT, KEY에 담는다
  CERT='' KEY=''
  if [[ -f "$NGINX_CONF" ]]; then
    CERT="$(sed -nE 's/^[[:space:]]*ssl_certificate[[:space:]]+([^;]+);.*/\1/p' "$NGINX_CONF" | head -n 1)"
    KEY="$(sed -nE 's/^[[:space:]]*ssl_certificate_key[[:space:]]+([^;]+);.*/\1/p' "$NGINX_CONF" | head -n 1)"
  fi
  local live="/etc/letsencrypt/live/$DOMAIN" shared="/etc/letsencrypt/live/_${OWN_GROUP:-}"
  # 서버가 여러 대면 HTTP 인증이 다른 서버로 갈 수 있다. DNS로 받은 인증서를 먼저 쓴다
  if [[ -n "${OWN_GROUP:-}" ]] && has_cert "_$OWN_GROUP"; then
    CERT="$shared/fullchain.pem" KEY="$shared/privkey.pem"
    if cert_covers "$DOMAIN"; then return 0; fi
  fi
  if [[ ! -s "$CERT" || ! -s "$KEY" ]] || ! cert_covers "$DOMAIN"; then
    CERT="$live/fullchain.pem" KEY="$live/privkey.pem"
  fi
  [[ -s "$CERT" && -s "$KEY" ]] || { CERT='' KEY=''; return 1; }
}


nginx_style() {  # 이 서버의 nginx 버전과 IPv6 여부에 맞춘다
  local ver
  V6=0 H2_LISTEN='' H2_LINE=''
  [[ -s /proc/net/if_inet6 ]] && V6=1
  ver="$(nginx -v 2>&1 | sed -nE 's#.*nginx/([0-9.]+).*#\1#p')"
  if [[ "$(printf '1.25.1\n%s\n' "$ver" | sort -V | head -n 1)" == 1.25.1 ]]; then H2_LINE='  http2 on;'; else H2_LISTEN=' http2'; fi
}
listen() { printf '  listen %s;\n' "$1"; [[ $V6 == 0 ]] || printf '  listen [::]:%s;\n' "$1"; }
redirect() { printf '  location / { return 301 https://$host$request_uri; }\n'; }
proxy() {  # 파일을 디스크에 모으지 않고 바로 전달한다
  cat <<'NGINX_EOF'
  client_max_body_size 0;
  location / {
    proxy_pass http://tunneler_app;
    proxy_http_version 1.1;
    proxy_buffering off;
    proxy_request_buffering off;
    proxy_read_timeout 3600s;
    proxy_send_timeout 3600s;
    proxy_set_header Host $host;
    proxy_set_header Upgrade $http_upgrade;
    proxy_set_header Connection $tunneler_connection;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
  }
NGINX_EOF
}
https_server() {  # 이름들, 인증서, 키
  printf '\nserver {\n'; listen "443 ssl$H2_LISTEN"
  [[ -z "$H2_LINE" ]] || printf '%s\n' "$H2_LINE"
  printf '  server_name %s;\n  ssl_certificate %s;\n  ssl_certificate_key %s;\n' "$1" "$2" "$3"
  printf '  ssl_protocols TLSv1.2 TLSv1.3;\n  ssl_session_cache shared:tunneler:10m;\n  ssl_session_timeout 1d;\n'
  proxy
  printf '}\n'
}
http_server() {  # 이름, 동작(redirect 또는 proxy)
  printf '\nserver {\n'; listen 80
  printf '  server_name %s;\n  location ^~ /.well-known/acme-challenge/ { root %s; try_files $uri @tunneler_servers; }\n' "$1" "$ACME"
  # 서버가 여러 대면 다른 서버가 받고 있는 인증서의 확인 요청일 수 있다
  printf '  location @tunneler_servers { proxy_pass http://tunneler_app; proxy_set_header Host %s; }\n' "$DOMAIN"
  "$2"
  printf '}\n'
}

render_nginx() {
  local port https_sub=0
  port="$(env_get "$ENV_FILE" PORT)"
  nginx_style
  cat <<NGINX_EOF
# 직접 고쳐도 됩니다. 고친 파일은 업데이트할 때 덮어쓰지 않습니다.
map \$http_upgrade \$tunneler_connection { default upgrade; '' ''; }
upstream tunneler_app { server 127.0.0.1:${port:-8080}; keepalive 32; }
NGINX_EOF
  [[ -n "$CERT" ]] && cert_covers "any.$DOMAIN" && https_sub=1
  if [[ -n "$CERT" ]]; then http_server "$DOMAIN" redirect; else http_server "$DOMAIN" proxy; fi
  if [[ $https_sub == 1 ]]; then http_server "*.$DOMAIN" redirect; else http_server "*.$DOMAIN" proxy; fi
  [[ -z "$CERT" ]] || https_server "$DOMAIN *.$DOMAIN" "$CERT" "$KEY"
}

apply_nginx() {
  local body old='' tmp
  find_cert || true
  body="$(render_nginx)" || return 1
  tmp="$(mktemp "$ETC/nginx.XXXXXX")" || return 1
  { printf '# tunneler-managed %s\n' "$(printf '%s\n' "$body" | sha256sum | cut -d' ' -f1)"; printf '%s\n' "$body"; } >"$tmp"
  chmod 644 "$tmp"
  if [[ -f "$NGINX_CONF" ]] && ! cmp -s "$tmp" "$NGINX_CONF"; then
    backup "$NGINX_CONF"
    old="$(mktemp "$ETC/nginx-old.XXXXXX")"; cp -p "$NGINX_CONF" "$old"
  fi
  mv -f "$tmp" "$NGINX_CONF"
  if ! nginx -t; then  # 다른 사이트까지 멈추지 않도록 되돌린다
    if [[ -n "$old" ]]; then mv -f "$old" "$NGINX_CONF"; else mv -f "$NGINX_CONF" "$ETC/nginx.failed.conf"; fi
    return 1
  fi
  [[ -z "$old" ]] || rm -f "$old"
  systemctl enable nginx
  systemctl reload-or-restart nginx
}

setup_nginx() {
  if [[ -z "$DOMAIN" ]]; then
    WARNINGS+=("$(t '도메인을 알 수 없어 nginx 설정을 건너뛰었습니다.' 'Skipped nginx because the domain is unknown.')|sudo dpkg-reconfigure tunneler-server")
    return
  fi
  if ! nginx_conf_is_ours; then
    ui_ok "$(t 'nginx - 직접 고친 설정을 그대로 사용' 'nginx - kept your customized config')"
    return
  fi
  ui_step "$(t 'nginx 연결' 'nginx')" apply_nginx ||
    WARNINGS+=("$(t 'nginx 설정을 적용하지 못해 이전 상태로 되돌렸습니다.' 'Could not apply the nginx config, so it was rolled back.')|sudo nginx -t")
}

request_cert() {
  certbot certonly --webroot -w "$ACME" -d "$DOMAIN" -m "$TUN_LE_EMAIL" --agree-tos --non-interactive \
    --keep-until-expiring --deploy-hook 'systemctl reload nginx' && apply_nginx
}

setup_https() {
  [[ "${TUN_HTTPS:-N}" == Y ]] || return 0
  nginx_conf_is_ours || return 0
  if find_cert; then return 0; fi
  if ! command -v certbot >/dev/null; then
    WARNINGS+=("$(t 'certbot이 없어 HTTPS를 설정하지 못했습니다.' 'HTTPS was skipped because certbot is missing.')|sudo apt install certbot && sudo dpkg-reconfigure tunneler-server")
  elif ! ui_step "$(t 'HTTPS 인증서 발급' 'HTTPS certificate')" request_cert; then
    ui_note "$(t "$DOMAIN 이 이 서버를 가리키는지, 80 포트가 열려 있는지 확인하세요." "Check that $DOMAIN points to this server and port 80 is reachable.")"
    WARNINGS+=("$(t 'HTTPS 없이 설치했습니다. DNS를 확인한 뒤 다시 설정하세요.' 'Installed without HTTPS. Check your DNS and configure again.')|sudo dpkg-reconfigure tunneler-server")
  fi
}

# ===== 등록한 호스트명의 HTTPS =====
registered_hosts() {  # '호스트명 기준이름' 또는 '호스트명 -'. 서비스 계정이 쓴 목록이므로 모양이 맞는 줄만 쓴다
  [[ -f "$HOSTS_FILE" && ! -L "$HOSTS_FILE" ]] || return 0
  local name='([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]([a-z0-9-]{0,61}[a-z0-9])?'
  head -c 131072 "$HOSTS_FILE" | grep -xE "(\*\.)?$name( $name)?" | awk '
    { parent = $1; sub(/^[^.]*\./, "", parent)
      group = ($2 != "" && ($2 == parent || $2 == $1)) ? $2 : "-"
      if (length($1) <= 253 && 1) print $1, group }' | sort -u | head -n 200
}

addresses() { getent ahosts "$1" 2>/dev/null | awk '{print $1}' | sort -u; }

host_points_here() {  # 실패한 발급 시도는 횟수가 제한되므로 먼저 확인한다
  local name body="$RANDOM$RANDOM$RANDOM" ok=1
  name="check-$body"
  install -d -m 0755 "$ACME/.well-known/acme-challenge"
  printf '%s' "$body" >"$ACME/.well-known/acme-challenge/$name"
  [[ "$(curl -s -m 8 --max-filesize 100 "http://$1/.well-known/acme-challenge/$name")" == "$body" ]] && ok=0
  rm -f "$ACME/.well-known/acme-challenge/$name"
  # 공유기 안쪽 서버는 자기 공인 주소로 접속하지 못할 수 있다. 대시보드와 같은 주소를 가리키면 맞는 것으로 본다
  [[ $ok == 0 ]] || [[ -n "$(comm -12 <(addresses "$1") <(addresses "$DOMAIN"))" ]]
}

render_domains() {  # 호스트명마다 HTTPS_OF에 담긴 상태로 만든다
  local host live
  nginx_style
  printf '# Tunneler가 관리합니다. 대시보드에서 경로를 바꾸면 다시 만들어집니다.\n'
  for host in "${HOSTS[@]}"; do
    live="/etc/letsencrypt/live/${LIVE_OF[$host]:-}"
    case "${HTTPS_OF[$host]}" in
      main) http_server "$host" redirect; https_server "$host" "$CERT" "$KEY" ;;
      ok) http_server "$host" redirect; https_server "$host" "$live/fullchain.pem" "$live/privkey.pem" ;;
      *) http_server "$host" proxy ;;
    esac
  done
}

apply_domains() {
  local tmp old=''
  tmp="$(mktemp "$ETC/domains.XXXXXX")" || return 1
  render_domains >"$tmp"; chmod 644 "$tmp"
  if cmp -s "$tmp" "$DOMAINS_CONF"; then rm -f "$tmp"; return 0; fi
  if [[ -f "$DOMAINS_CONF" ]]; then old="$ETC/nginx-domains.old"; cp -p "$DOMAINS_CONF" "$old"; fi
  mv -f "$tmp" "$DOMAINS_CONF"
  if ! nginx -t; then
    if [[ -n "$old" ]]; then mv -f "$old" "$DOMAINS_CONF"; else rm -f "$DOMAINS_CONF"; fi
    return 1
  fi
  rm -f "$ETC/nginx-domains.old"
  systemctl reload-or-restart nginx
}

write_hosts_status() {
  local host tmp sep=''
  install -d -m 0755 "$ACME"
  tmp="$(mktemp "$ACME/status.XXXXXX")" || return 1
  { printf '{'; for host in "${HOSTS[@]}"; do printf '%s"%s":"%s"' "$sep" "$host" "${HTTPS_OF[$host]/main/ok}"; sep=,; done; printf '}\n'; } >"$tmp"
  chmod 644 "$tmp"; mv -f "$tmp" "$HOSTS_STATUS"
}

sync_until_settled() {  # systemd는 작업이 도는 동안 바뀐 목록을 알려 주지 않는다
  local before code=0
  for _ in {1..20}; do
    before="$(cksum "$HOSTS_FILE" 2>/dev/null)"
    sync_domains || code=$?
    [[ "$(cksum "$HOSTS_FILE" 2>/dev/null)" != "$before" ]] || break
  done
  return "$code"
}

has_account() { compgen -G '/etc/letsencrypt/accounts/*/*/*/regr.json' >/dev/null; }

has_cert() {  # 곧 만료될 인증서는 없는 것으로 보고 새로 받는다 (이 작업은 매시간 돈다)
  local live="/etc/letsencrypt/live/$1"
  [[ -s "$live/privkey.pem" ]] && openssl x509 -in "$live/fullchain.pem" -noout -checkend 7200 >/dev/null 2>&1
}

issue_by_http() {  # 호스트명 하나
  certbot certonly --webroot -w "$ACME" -d "$1" --cert-name "$1" --non-interactive --agree-tos \
    --keep-until-expiring --deploy-hook 'systemctl reload nginx'
}

issue_by_dns() {  # 기준 이름과 그 아래 이름 전부. 연결된 Cloudflare로 도메인 소유를 증명한다
  local hook="$APP/.venv/bin/python $APP/cloudflare.py" old=()
  [[ "$(certbot --help manual 2>/dev/null)" != *--manual-public-ip-logging-ok* ]] || old=(--manual-public-ip-logging-ok)
  certbot certonly --manual --preferred-challenges dns -d "$1" -d "*.$1" --cert-name "_$1" --non-interactive --agree-tos \
    --manual-auth-hook "$hook dns-auth $DATA/cloudflare.json" --manual-cleanup-hook "$hook dns-cleanup $DATA/cloudflare.json" \
    "${old[@]}" --keep-until-expiring --deploy-hook 'systemctl reload nginx'
}

sync_domains() {
  local host other group name record tries next last now retry own=''
  declare -gA HTTPS_OF=() LIVE_OF=() GROUP_OF=()
  local -A used=()
  exec 9>"$ETC/domains.lock"; flock 9 || return 1
  DOMAIN="$(env_get "$ENV_FILE" BASE_DOMAIN)"
  [[ -n "$DOMAIN" ]] && command -v nginx >/dev/null || return 0
  grep -q '^upstream tunneler_app ' "$NGINX_CONF" 2>/dev/null || { echo "nginx is not managed by Tunneler"; return 0; }
  install -d -m 0700 "$DOMAINS_DIR"
  HOSTS=() OWN_GROUP=''
  while read -r host group; do
    if [[ "$host" == "$DOMAIN" ]]; then  # 대시보드 주소는 nginx 기본 설정이 맡는다. 서버가 여러 대일 때만 인증서를 여기서 받는다
      [[ "$group" == - ]] || OWN_GROUP="$group"
      continue
    fi
    # Cloudflare에 연결하지 않은 와일드카드는 받아 둔 인증서가 있을 때만 맡는다
    [[ "$group" != - || "$host" != \** ]] || has_cert "_${host#*.}" || continue
    HOSTS+=("$host"); [[ "$group" == - ]] || GROUP_OF[$host]="$group"
  done < <(registered_hosts)
  find_cert || true
  # 대시보드에서 다시 시도를 누르면 번호가 바뀐다. 기다리던 시간을 없앤다
  retry="$(sed -nE 's/^#retry ([0-9]{1,12})$/\1/p' "$HOSTS_FILE" 2>/dev/null | tail -n 1)"
  if [[ -n "$retry" && "$retry" != "$(cat "$ETC/domains.retry" 2>/dev/null)" ]]; then
    printf '%s\n' "$retry" >"$ETC/domains.retry"
    while IFS= read -r record; do : >"$record"; done < <(find "$DOMAINS_DIR" -type f -size +0)
  fi
  now="$(date +%s)"
  if [[ -n "$OWN_GROUP" ]]; then
    own="_$OWN_GROUP" record="$DOMAINS_DIR/_$OWN_GROUP"
    if ! has_cert "$own" && command -v certbot >/dev/null && has_account; then
      read -r tries next last < <(cat "$record" 2>/dev/null; echo) || true
      tries="${tries:-0}"
      if ((now >= ${next:-0})); then
        if issue_by_dns "$OWN_GROUP"; then : >"$record"; find_cert || true
        else printf '%s %s failed\n' "$((tries + 1))" "$((now + (tries < 4 ? 3600 << tries : 86400)))" >"$record"; fi
      fi
    fi
  fi
  # 지금 대시보드 주소에 쓰는 인증서가 여기서 받은 것이면 지우지 않는다
  if [[ "$CERT" == /etc/letsencrypt/live/_*/fullchain.pem ]]; then
    name="$(basename "$(dirname "$CERT")")"; used[$name]=1; touch "$DOMAINS_DIR/$name"
  fi
  if [[ -n "$CERT" ]] && nginx_conf_is_ours && ! grep -qF "ssl_certificate $CERT;" "$NGINX_CONF"; then
    apply_nginx || echo "nginx rejected the new certificate"
  fi
  for host in "${HOSTS[@]}"; do
    group="${GROUP_OF[$host]:-}"
    if [[ -n "$CERT" ]] && cert_covers "${host/#\*/any}"; then HTTPS_OF[$host]=main; continue; fi
    for name in "_$host" "_${host#*.}" "$host"; do  # 연결을 해제해도 받아 둔 인증서는 만료될 때까지 쓴다
      has_cert "$name" || continue
      HTTPS_OF[$host]=ok LIVE_OF[$host]="$name" used[$name]=1
      touch "$DOMAINS_DIR/$name"
      break
    done
    [[ -z "${HTTPS_OF[$host]:-}" ]] || continue
    # 설치할 때 HTTPS를 고르지 않았다면(약관에 동의한 계정이 없으면) 대신 발급받지 않는다
    if ! command -v certbot >/dev/null || ! has_account; then HTTPS_OF[$host]=off
    else HTTPS_OF[$host]=pending; fi
  done
  apply_domains || { echo "nginx rejected the hostname config"; return 1; }
  write_hosts_status
  for host in "${HOSTS[@]}"; do
    [[ "${HTTPS_OF[$host]}" == pending ]] || continue
    group="${GROUP_OF[$host]:-}"
    name="${group:+_}${group:-$host}"
    record="$DOMAINS_DIR/$name"
    used[$name]=1
    read -r tries next last < <(cat "$record" 2>/dev/null; echo) || true
    tries="${tries:-0}"
    if ((now < ${next:-0})); then HTTPS_OF[$host]="${last:-failed}"; continue; fi
    if [[ -z "$group" ]] && ! host_points_here "$host"; then
      HTTPS_OF[$host]=dns  # 인증기관에 묻기 전이라 횟수 제한과 상관없다. 매시간 다시 확인한다
    elif if [[ -n "$group" ]]; then issue_by_dns "$group"; else issue_by_http "$host"; fi; then
      : >"$record"
      for other in "${HOSTS[@]}"; do  # 같은 인증서를 쓰는 이름을 한꺼번에 켠다
        [[ "${HTTPS_OF[$other]}" == pending ]] || continue
        [[ "$other" == "$host" || ( -n "$group" && "${GROUP_OF[$other]:-}" == "$group" ) ]] || continue
        HTTPS_OF[$other]=ok LIVE_OF[$other]="$name"
      done
      apply_domains || true
    else
      HTTPS_OF[$host]=failed
      printf '%s %s failed\n' "$((tries + 1))" "$((now + (tries < 4 ? 3600 << tries : 86400)))" >"$record"
    fi
    write_hosts_status
  done
  write_hosts_status
  # 한 달 넘게 쓰지 않은 인증서는 갱신하지 않도록 지운다
  while IFS= read -r record; do
    name="${record##*/}"
    [[ -z "${used[$name]:-}" ]] || continue
    [[ ! -d "/etc/letsencrypt/live/$name" ]] || certbot delete --non-interactive --cert-name "$name" || continue
    rm -f "$record"
  done < <(find "$DOMAINS_DIR" -type f -mtime +30)
  return 0
}

# ===== 방화벽: 기존 규칙은 지우지 않고 필요한 포트만 추가한다 =====
fw_wanted() {
  printf '80/tcp\n443/tcp\n%s/tcp\n%s/udp\n' "$(env_get "$ENV_FILE" TCP_PORT_RANGE | tr - :)" \
    "$(env_get "$ENV_FILE" UDP_PORT_RANGE | tr - :)"
  if [[ "$(env_get "$ENV_FILE" TURN_ENABLED)" == 1 ]]; then
    local port tls
    port="$(env_get "$ENV_FILE" TURN_PORT)" tls="$(env_get "$ENV_FILE" TURN_TLS_PORT)"
    printf '%s/tcp\n%s/udp\n%s/tcp\n%s/udp\n' "$port" "$port" "$tls" "$(env_get "$ENV_FILE" TURN_RELAY_RANGE | tr - :)"
  fi
}

fw_persist() { ! command -v netfilter-persistent >/dev/null || netfilter-persistent save; }

fw_remove() {  # 이 스크립트가 추가한 규칙만 회수한다
  [[ -f "$FW_RECORD" ]] || return 0
  local tool rule ipt=0
  while read -r tool rule; do
    [[ "$rule" =~ ^[0-9]+(:[0-9]+)?/(tcp|udp)$ ]] || continue
    case "$tool" in
      ufw) ufw delete allow "$rule" ;;
      iptables|ip6tables)
        "$tool" -D INPUT -p "${rule#*/}" --dport "${rule%/*}" -m comment --comment tunneler -j ACCEPT; ipt=1 ;;
    esac
  done <"$FW_RECORD"
  rm -f "$FW_RECORD"
  [[ $ipt == 0 ]] || fw_persist
}

fw_open() {
  local rule tool added
  fw_remove
  if command -v ufw >/dev/null && [[ "$(LC_ALL=C ufw status)" == 'Status: active'* ]]; then
    added="$(ufw show added)"
    while read -r rule; do
      grep -qE "^ufw allow $rule( |\$)" <<<"$added" && continue
      ufw allow "$rule" comment tunneler && echo "ufw $rule" >>"$FW_RECORD"
    done < <(fw_wanted)
    return 0
  fi
  for tool in iptables ip6tables; do
    command -v "$tool" >/dev/null || continue
    # 기본 정책이나 규칙으로 막고 있을 때만 추가한다 (Oracle Cloud 이미지 등)
    grep -qE '^-P INPUT DROP|-j (REJECT|DROP)' <<<"$("$tool" -S INPUT 2>/dev/null)" || continue
    while read -r rule; do
      "$tool" -C INPUT -p "${rule#*/}" --dport "${rule%/*}" -m comment --comment tunneler -j ACCEPT 2>/dev/null && continue
      "$tool" -I INPUT 1 -p "${rule#*/}" --dport "${rule%/*}" -m comment --comment tunneler -j ACCEPT &&
        echo "$tool $rule" >>"$FW_RECORD"
    done < <(fw_wanted)
  done
  [[ ! -f "$FW_RECORD" ]] || fw_persist
  return 0
}

# ===== TURN =====
copy_cert() {  # certbot의 개인 키는 root만 읽을 수 있어 서비스 계정용 사본을 둔다
  DOMAIN="$(env_get "$ENV_FILE" TURN_HOST)"
  [[ -n "$DOMAIN" ]] || DOMAIN="$(env_get "$ENV_FILE" BASE_DOMAIN)"
  find_cert || return 1
  install -d -o root -g "$SERVICE_USER" -m 0750 "$TLS_DIR" || return 1
  install -o root -g "$SERVICE_USER" -m 0640 "$KEY" "$TLS_DIR/privkey.pem" &&
    install -o root -g "$SERVICE_USER" -m 0640 "$CERT" "$TLS_DIR/fullchain.pem"
}

write_cert_hook() {  # 인증서가 갱신되면 사본도 바꾼다. 서버가 알아채고 coturn에 다시 읽힌다
  install -d -m 0755 "$(dirname "$CERT_HOOK")" || return 1
  printf '#!/bin/sh\n# Tunneler가 관리합니다\n[ ! -x %s/setup_full.sh ] || %s/setup_full.sh --renew-cert\n' "$APP" "$APP" >"$CERT_HOOK"
  chmod 755 "$CERT_HOOK"
}

connect_turn_cert() { ( copy_cert ) && write_cert_hook; }  # copy_cert가 DOMAIN을 바꾸므로 따로 실행한다

coturn_untouched() {  # 배포판 coturn이 설치된 그대로인지 (사용자가 쓰는 coturn은 건드리지 않는다)
  local want
  want="$(dpkg-query -W -f '${Conffiles}\n' coturn 2>/dev/null | awk '$1 == "/etc/turnserver.conf" {print $2}')"
  [[ -n "$want" && "$(md5sum /etc/turnserver.conf 2>/dev/null | cut -d' ' -f1)" == "$want" ]]
}

install_coturn() {
  command -v turnserver >/dev/null && return 0
  apt-get update -q; DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends coturn
}

stop_default_coturn() { ! coturn_untouched || systemctl disable --now coturn || true; }

turn_state() { curl -s -m 2 --unix-socket "$DATA/control.sock" http://localhost/turn; }

port_user() {  # 이 포트를 쓰는 다른 프로그램. Tunneler가 연 포트와 이 서버 안에서만 쓰는 포트는 뺀다
  local line address name
  [[ ! "$(turn_state)" =~ \"ports\":\ \[($1,|[0-9]+,\ $1\]) ]] || return 1
  while read -r line; do
    address="$(awk '{print $5}' <<<"$line")"
    [[ "$address" != 127.* && "$address" != '[::1]'* ]] || continue
    name="$(sed -nE 's/.*users:\(\("([^"]+)".*/\1/p' <<<"$line")"
    echo "${name:-$(t '다른 프로그램' 'another program')}"
    return 0
  done < <(ss -H -lntup "sport = :$1" 2>/dev/null)
  return 1
}

pick_port() {  # 이름 기본값 [직접 정한 값]: 비어 있는 포트를 골라 PICKED에 담는다
  local wanted="${3:-}" start user port
  start="${wanted:-$(env_get "$ENV_FILE" "$1")}"; start="${start:-$2}"
  if ! user="$(port_user "$start")"; then PICKED="$start"; return 0; fi
  [[ -z "$wanted" ]] || die "$(t "$wanted 포트는 이미 쓰고 있습니다: $user" "Port $wanted is in use by $user.")"
  for ((port = $2; port < $2 + 60; port += 2)); do
    port_user "$port" >/dev/null && continue
    PICKED="$port"
    ui_warn "$(t "$start 포트는 이미 쓰고 있어 $port 포트로 바꿉니다: $user" "Port $start is taken, so $port is used instead: $user")"
    return 0
  done
  die "$(t '비어 있는 포트가 없습니다. --port로 정하세요.' 'No free port was found. Choose one with --port.')"
}

turn_ready() {  # 중계 프로그램이 실제로 포트를 열었는지 확인한다
  local state=''
  for _ in $(seq 1 50); do
    state="$(turn_state)"
    [[ "$state" != *'"running": true'* ]] || return 0
    sleep 0.3
  done
  echo "$state"; return 1
}

save_turn() {
  env_write "$ENV_FILE" TURN_ENABLED 1 && env_write "$ENV_FILE" TURN_PORT "$PORT_MAIN" && env_write "$ENV_FILE" TURN_TLS_PORT "$PORT_TLS" || return 1
  [[ -n "$(env_get "$ENV_FILE" TURN_RELAY_RANGE)" ]] || env_write "$ENV_FILE" TURN_RELAY_RANGE 49160-50159 || return 1
  [[ -z "$TURN_HOST" ]] || env_write "$ENV_FILE" TURN_HOST "$TURN_HOST" || return 1
  [[ -z "$TURN_EXTERNAL_IP" ]] || env_write "$ENV_FILE" TURN_EXTERNAL_IP "$TURN_EXTERNAL_IP" || return 1
  env_write "$ENV_FILE" TURN_TLS_CERT "$TLS_DIR/fullchain.pem" && env_write "$ENV_FILE" TURN_TLS_KEY "$TLS_DIR/privkey.pem"
}

turn_enable() {
  TURN_HOST='' TURN_EXTERNAL_IP='' PORT_MAIN='' PORT_TLS=''
  while (($#)); do
    case "$1" in
      --host) TURN_HOST="${2:-}"; shift 2 || die "--host <name>"; [[ "$TURN_HOST" =~ ^[A-Za-z0-9.-]+$ ]] || die "--host <name>" ;;
      --external-ip) TURN_EXTERNAL_IP="${2:-}"; shift 2 || die "--external-ip <IP>"; python3 -c 'import ipaddress,sys; ipaddress.IPv4Address(sys.argv[1])' "$TURN_EXTERNAL_IP" 2>/dev/null || die "--external-ip <IPv4>" ;;
      --port) PORT_MAIN="${2:-}"; shift 2 || die "--port <1024-65535>"; [[ "$PORT_MAIN" =~ ^[0-9]{4,5}$ && "$PORT_MAIN" -ge 1024 && "$PORT_MAIN" -le 65535 ]] || die "--port <1024-65535>" ;;
      *) die "$(t "알 수 없는 옵션입니다: $1" "Unknown option: $1")" ;;
    esac
  done
  [[ -f "$ENV_FILE" ]] || die "$(t '먼저 서버를 설정하세요: sudo dpkg-reconfigure tunneler-server' 'Configure the server first: sudo dpkg-reconfigure tunneler-server')"
  ui_title "Tunneler TURN" "$VERSION"
  ui_step "$(t '중계 프로그램(coturn) 설치' 'Relay program (coturn)')" install_coturn || die "$(t 'coturn을 설치하지 못했습니다.' 'Could not install coturn.')"
  stop_default_coturn >>"$SETUP_LOG" 2>&1
  pick_port TURN_PORT 3478 "$PORT_MAIN"; PORT_MAIN="$PICKED"
  pick_port TURN_TLS_PORT 5349; PORT_TLS="$PICKED"
  ui_step "$(t '설정 저장' 'Configuration')" save_turn || die "$(t '설정을 저장하지 못했습니다.' 'Could not save the configuration.')"
  if connect_turn_cert >>"$SETUP_LOG" 2>&1; then
    ui_ok "$(t 'TLS 인증서 연결' 'TLS certificate')"
  else
    ui_warn "$(t '인증서가 없어 TLS 없이 켭니다' 'No certificate, so TLS stays off')"
  fi
  if [[ "$(env_get "$SETUP_CONF" FIREWALL)" != N ]]; then ui_step "$(t '방화벽 포트 허용' 'Firewall ports')" fw_open; fi
  ui_step "$(t '서비스 다시 시작' 'Restart the service')" start_service || die "$(t '서비스가 시작되지 않았습니다.' 'The service did not start.')"
  ui_step "$(t '중계 프로그램 확인' 'Check the relay')" turn_ready ||
    die "$(t '중계 프로그램이 포트를 열지 못했습니다. 이유 보기: sudo journalctl -u tunneler-server -n 50' 'The relay could not open its ports. See why: sudo journalctl -u tunneler-server -n 50')"
  ui_rule
  printf '  %s%s%s\n\n' "$C_BOLD" "$(t 'TURN 서버를 켰습니다. 대시보드의 TURN에서 키를 만드세요.' 'The TURN server is on. Create a key under TURN in the dashboard.')" "$C_OFF"
  ui_field "$(t '열어 둘 포트' 'Ports to allow')" "TCP $PORT_MAIN, $PORT_TLS / UDP $PORT_MAIN, $(env_get "$ENV_FILE" TURN_RELAY_RANGE)"
  ui_note "$(t '서버 업체의 방화벽이 따로 있으면 거기에서도 허용하세요.' 'If your provider has its own firewall, allow them there too.')"
  ui_note "$(t '도메인에 CDN이나 프록시를 쓴다면 프록시를 거치지 않는 이름을 --host로 지정하세요.' 'If the domain is behind a CDN or proxy, give a name that is not proxied with --host.')"
  printf '\n'
}

turn_disable() {
  ui_title "Tunneler TURN" "$VERSION"
  env_write "$ENV_FILE" TURN_ENABLED 0 || exit 1
  rm -f "$CERT_HOOK"; rm -rf "$TLS_DIR"
  if [[ "$(env_get "$SETUP_CONF" FIREWALL)" != N ]]; then ui_step "$(t '방화벽 포트 회수' 'Firewall ports')" fw_open; fi
  ui_step "$(t '서비스 다시 시작' 'Restart the service')" start_service
  ui_ok "$(t 'TURN 서버를 껐습니다. 키는 그대로 남아 있습니다.' 'The TURN server is off. Your keys are kept.')"
}

# ===== 실행 =====
case "${1:-}" in
  --remove-firewall) fw_remove >>"$SETUP_LOG" 2>&1; exit 0 ;;
  --renew-cert) copy_cert; exit 0 ;;
  --sync-domains) sync_until_settled 2>&1 | tee -a "$SETUP_LOG"; exit "${PIPESTATUS[0]}" ;;
  --turn-enable) shift; turn_enable "$@"; exit 0 ;;
  --turn-disable) turn_disable; exit 0 ;;
  --cluster-role) cluster_role; exit 0 ;;
esac

ui_title "Tunneler Server" "$VERSION"
ui_step "$(t '계정과 폴더 준비' 'Account and folders')" prepare_system || die "$(t '시스템 준비에 실패했습니다.' 'Could not prepare the system.')"
ui_step "$(t 'Python 환경 준비' 'Python environment')" prepare_venv "$APP" ||
  die "$(t '필요한 Python 패키지를 설치하지 못했습니다. 인터넷 연결을 확인한 뒤 "sudo dpkg --configure -a"로 다시 시도하세요.' \
          'Could not install the Python packages. Check the internet connection and retry with "sudo dpkg --configure -a".')"
"$APP/.venv/bin/python" -c 'import sys; sys.exit(sys.version_info < (3, 10))' ||
  WARNINGS+=("$(t '이 배포판은 Python이 오래되어 일부 보안 수정을 받을 수 없습니다. Ubuntu 22.04, Debian 12 이상으로 올리세요.' 'The Python in this release is too old for some security fixes. Move to Ubuntu 22.04, Debian 12 or later.')|")
ROLE="$(cluster_role)"
if [[ $MODE == join ]]; then
  ui_step "$(t '메인 서버에서 설정 받기' 'Settings from the main server')" save_join || {
    ui_err "$(join_error)"
    if refused="$(grep -E '^token_refused\b' "$SETUP_LOG" | tail -n 1)" && [[ -n "$refused" ]]; then
      ui_note "$(t '1. Cloudflare > 프로필 > API 토큰에서 Tunneler 토큰을 편집합니다.' '1. At Cloudflare, open My Profile > API Tokens and edit the Tunneler token.')"
      ui_note "$(t '2. 클라이언트 IP 주소 필터링에 추가합니다:' '2. Under Client IP Address Filtering, add:') ${refused#token_refused}"
      ui_note "$(t '3. 같은 명령을 다시 실행합니다.' '3. Run the same command again.')"
    fi
    [[ ! -f "$UNIT" ]] || systemctl start tunneler-server >>"$SETUP_LOG" 2>&1  # 쓰던 서버였다면 다시 켠다
    exit 1
  }
elif [[ $MODE != upgrade ]]; then
  [[ -z "$ROLE" || ( "$TUN_DOMAIN" == "$(env_get "$ENV_FILE" BASE_DOMAIN)" && "$TUN_TCP_RANGE" == "$(env_get "$ENV_FILE" TCP_PORT_RANGE)" &&
    "$TUN_UDP_RANGE" == "$(env_get "$ENV_FILE" UDP_PORT_RANGE)" ) ]] ||
    WARNINGS+=("$(t '서버를 여러 대 쓰는 동안에는 도메인과 포트 범위를 바꿀 수 없어 그대로 두었습니다.' 'The domain and port ranges were kept, because they cannot change while several servers are in use.')|")
  ui_step "$(t '설정 저장' 'Configuration')" "save_$MODE" || die "$(t '설정을 저장하지 못했습니다.' 'Could not save the configuration.')"
fi
chmod 600 "$ENV_FILE"

DOMAIN="$(env_get "$ENV_FILE" BASE_DOMAIN)"
[[ $MODE == upgrade ]] || env_write "$SETUP_CONF" FIREWALL "${TUN_FIREWALL:-Y}"
# 업데이트 때는 방화벽을 건드리지 않는다. 패키지를 지웠다가 다시 설치했을 때만 회수한 규칙을 되돌린다
OPEN_FIREWALL=N
if [[ $MODE != upgrade || ! -f "$UNIT" ]]; then OPEN_FIREWALL="$(env_get "$SETUP_CONF" FIREWALL)"; fi

ui_step "$(t '서비스 시작' 'Service')" start_service ||
  { ui_log_tail 12; WARNINGS+=("$(t '서비스가 응답하지 않습니다.' 'The service is not responding.')|sudo journalctl -u tunneler-server -n 50"); }
if [[ $OPEN_FIREWALL == Y ]]; then
  ui_step "$(t '방화벽 포트 허용' 'Firewall ports')" fw_open || true
fi
setup_nginx
setup_https
if [[ $MODE == join ]] && nginx_conf_is_ours && ! ui_step "$(t 'HTTPS 인증서 발급 (1분쯤 걸립니다)' 'HTTPS certificate (about a minute)')" join_cert; then
  WARNINGS+=("$(t '인증서를 받지 못했습니다. 한 시간마다 다시 시도합니다. 이유 보기:' 'No certificate yet. It is retried every hour. See why:')|sudo cat $ETC/setup.log")
fi
# TURN을 켠 뒤에 HTTPS 인증서가 생겼으면 여기서 연결한다. 서버가 알아채고 TLS 포트를 연다
if [[ "$(env_get "$ENV_FILE" TURN_ENABLED)" == 1 ]]; then connect_turn_cert >>"$SETUP_LOG" 2>&1 || true; fi
systemctl start --no-block tunneler-domains.service >>"$SETUP_LOG" 2>&1 || true
ui_rule

if [[ $MODE == join ]] && ! find_cert; then
  printf '  %s%s%s\n\n' "$C_BOLD" "$(t '설치했지만 인증서가 없어 아직 연결되지 않았습니다.' 'Installed, but not connected yet: there is no certificate.')" "$C_OFF"
elif [[ $MODE == join ]]; then
  printf '  %s%s%s\n\n' "$C_BOLD" "$(t '서버를 추가했습니다. 대시보드의 서버에서 확인하고 트래픽 받기 시작을 누르세요.' 'The server was added. Check it under Servers in the dashboard, then press Start taking traffic.')" "$C_OFF"
fi
SCHEME=http
if [[ $MODE == join ]] || { [[ -n "$DOMAIN" ]] && find_cert; }; then SCHEME=https; fi
case "$MODE" in
  join) ;;
  upgrade) printf '  %s%s%s\n\n' "$C_BOLD" "$(t '업데이트가 끝났습니다. 설정과 터널은 그대로입니다.' 'Updated. Your settings and tunnels are unchanged.')" "$C_OFF" ;;
  *) printf '  %s%s%s\n\n' "$C_BOLD" "$(t '서버가 준비되었습니다.' 'Your server is ready.')" "$C_OFF" ;;
esac
[[ -z "$DOMAIN" ]] || ui_field "$(t '대시보드' 'Dashboard')" "$SCHEME://$DOMAIN/dashboard"
if [[ $MODE != join && "$ROLE" != member ]]; then
  ui_field "$(t '관리자' 'Admin')" "$(env_get "$ENV_FILE" ADMIN_USERNAME)"
  ui_field "$(t '설정 변경' 'Reconfigure')" "sudo dpkg-reconfigure tunneler-server"
fi
if [[ $MODE == fresh || $MODE == join ]]; then
  ui_field "$(t '열어 둘 포트' 'Ports to allow')" "TCP 80, 443, $(env_get "$ENV_FILE" TCP_PORT_RANGE) / UDP $(env_get "$ENV_FILE" UDP_PORT_RANGE)"
  ui_note "$(t '서버 업체의 방화벽이 따로 있으면 거기에서도 허용하세요.' 'If your provider has its own firewall, allow them there too.')"
fi
if [[ $MODE == fresh ]]; then
  printf '\n'
  ui_note "$(t '이제 대시보드에서 터널을 만드세요. 다른 컴퓨터를 연결하는 명령이 나옵니다.' 'Now create a tunnel in the dashboard. It gives you the command that connects another computer.')"
fi
if ((${#WARNINGS[@]})); then
  printf '\n'
  for item in "${WARNINGS[@]}"; do
    ui_warn "${item%%|*}"
    [[ -z "${item#*|}" ]] || ui_note "${item#*|}"
  done
fi
printf '\n'
exit 0
