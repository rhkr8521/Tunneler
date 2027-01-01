#!/usr/bin/env bash
# 서버 제거. 토큰과 사용 기록을 남길지 물어본다.
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "root로 실행하세요. 예) sudo bash $0" >&2; exit 1; }

read -rp "토큰, 설정, 사용 기록도 모두 지울까요? 되돌릴 수 없습니다. [y/N]: " WIPE
case "$WIPE" in [Yy]*) WIPE=1 ;; *) WIPE=0 ;; esac

if dpkg-query -W tunneler-server >/dev/null 2>&1; then
  if [[ $WIPE == 1 ]]; then apt-get purge -y tunneler-server; else apt-get remove -y tunneler-server; fi
  exit 0
fi

# 예전 설치 스크립트로 설치한 서버
systemctl disable --now tunneler-server 2>/dev/null || true
rm -f /etc/systemd/system/tunneler-server.service
if grep -qs '/opt/tunneler/server.py' /usr/local/bin/tunneler-server; then rm -f /usr/local/bin/tunneler-server; fi
systemctl daemon-reload
if [[ -f /etc/nginx/conf.d/tunneler.conf ]]; then
  mv -f /etc/nginx/conf.d/tunneler.conf /etc/nginx/conf.d/tunneler.conf.removed
  nginx -t && systemctl reload nginx
fi
if [[ $WIPE == 1 ]]; then
  rm -rf /opt/tunneler /var/log/tunneler /etc/default/tunneler-server
else
  echo "데이터는 /opt/tunneler 와 /etc/default/tunneler-server 에 남아 있습니다."
fi
echo "제거했습니다. 방화벽에서 열어 둔 포트는 다른 서비스가 쓸 수 있어 그대로 두었습니다."
