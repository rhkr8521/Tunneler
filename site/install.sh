#!/usr/bin/env bash
# Tunneler APT 저장소를 등록하고 패키지를 설치한다 (Debian, Ubuntu)
#   sudo bash -c "$(curl -fsSL https://rhkr8521.github.io/Tunneler/install.sh)" -- server
#   sudo bash -c "$(curl -fsSL https://rhkr8521.github.io/Tunneler/install.sh)" -- client
# 이미 있는 서버에 한 대를 더할 때 (명령은 대시보드의 서버에 나온다)
#   sudo bash -c "$(curl -fsSL https://rhkr8521.github.io/Tunneler/install.sh)" -- server --join <코드>
main() {
  set -euo pipefail
  local site="${TUNNELER_SITE:-https://rhkr8521.github.io/Tunneler}" keyring=/usr/share/keyrings/tunneler-archive-keyring.gpg tmp
  die() { echo "[ERR] $*" >&2; exit 1; }
  case "${1:-}" in server|client) ;; *) die "설치할 것을 정하세요 (choose one): server | client" ;; esac
  if (($# > 1)); then
    [[ "$1" == server && "$2" == --join && $# == 3 && "$3" =~ ^[A-Za-z0-9_=-]+$ ]] || die "사용법 (usage): server --join <code>"
    export TUNNELER_JOIN="$3"
  fi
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
  # curl ... | sudo bash로 실행하면 sudo가 키보드 입력을 넘겨주지 않아 설정 화면이 멈춘다. 그때는 설치만 한다
  if [[ -n "${TUNNELER_JOIN:-}" ]]; then
    DEBIAN_FRONTEND=noninteractive apt-get install -y tunneler-server
    exec tunneler-server join "$TUNNELER_JOIN"
  elif [[ -t 0 ]]; then
    apt-get install -y "tunneler-$1"
  else
    DEBIAN_FRONTEND=noninteractive apt-get install -y "tunneler-$1"  # 설정하는 방법은 패키지가 안내한다
  fi
}
main "$@"
