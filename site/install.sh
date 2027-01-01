#!/usr/bin/env bash
# Tunneler APT 저장소를 등록하고 패키지를 설치한다 (Debian, Ubuntu)
#   curl -fsSL https://rhkr8521.github.io/Tunneler/install.sh | sudo bash -s -- server
#   curl -fsSL https://rhkr8521.github.io/Tunneler/install.sh | sudo bash -s -- client
main() {
  set -euo pipefail
  local site="${TUNNELER_SITE:-https://rhkr8521.github.io/Tunneler}" keyring=/usr/share/keyrings/tunneler-archive-keyring.gpg tmp
  die() { echo "[ERR] $*" >&2; exit 1; }
  case "${1:-}" in server|client) ;; *) die "설치할 것을 정하세요 (choose one): server | client" ;; esac
  [[ "$(id -u)" == 0 ]] || die "sudo로 실행하세요. (run with sudo)"
  command -v apt-get >/dev/null || die "Debian이나 Ubuntu에서만 쓸 수 있습니다. 다른 시스템의 클라이언트는 대시보드의 설치 명령을 쓰세요. (Debian or Ubuntu only)"

  tmp="$(mktemp)"
  # shellcheck disable=SC2064
  trap "rm -f '$tmp'" EXIT
  curl -fsSL --retry 3 -o "$tmp" "$site/tunneler-archive-keyring.gpg"
  install -d -m 0755 /usr/share/keyrings
  install -m 0644 "$tmp" "$keyring"
  echo "deb [signed-by=$keyring] $site/repo stable main" >/etc/apt/sources.list.d/tunneler.list
  apt-get update
  # 설정 화면은 키보드 입력이 필요하다. 이 스크립트의 입력은 curl이 차지하고 있으므로 터미널을 직접 연다
  if { : </dev/tty; } 2>/dev/null; then apt-get install -y "tunneler-$1" </dev/tty; else apt-get install -y "tunneler-$1" </dev/null; fi
}
main "$@"
