#!/usr/bin/env bash
# Tunneler 클라이언트 설치 (Linux, macOS). 대시보드가 만들어 주는 명령으로 실행한다.
#   curl -fsSL https://서버/install.sh | sudo bash -s -- 토큰
# 비공개 네트워크에 접속만 할 컴퓨터는 토큰 대신 --no-service 를 쓴다. 프로그램만 설치한다.
set -euo pipefail

main() {
  local origin='{{ORIGIN}}' token="${1:-${TUNNEL_TOKEN:-}}" app=/opt/tunneler-client work ko=0
  case "${LC_ALL:-${LC_MESSAGES:-${LANG:-}}}" in ko*[Uu][Tt][Ff]*) ko=1 ;; esac
  say() { if [[ $ko == 1 ]]; then printf '  %s\n' "$1"; else printf '  %s\n' "$2"; fi; }
  stop() { say "$1" "$2" >&2; exit 1; }

  [[ $EUID -eq 0 ]] || stop "root 권한이 필요합니다. 명령에 sudo를 붙여 실행하세요." "Root is required. Run the command with sudo."
  [[ "$token" == --no-service ]] || [[ "$token" =~ ^eyJ[A-Za-z0-9_-]{60,}$ ]] || stop "토큰이 올바르지 않습니다. 대시보드에서 명령 전체를 다시 복사하세요." "That token is not valid. Copy the whole command from the dashboard again."
  if [[ "$token" != --no-service && "$(uname -s)" == Linux && ! -d /run/systemd/system ]]; then
    stop "이 시스템은 systemd를 쓰지 않습니다. 대시보드의 Docker 명령을 사용하세요." "This system does not run systemd. Use the Docker command from the dashboard."
  fi

  # 설치 파일이나 APT 패키지로 설치한 클라이언트는 토큰만 바꾼다
  local mac="/Library/Application Support/Tunneler/client/tunneler-client"
  if [[ -x "$mac" ]]; then
    [[ "$token" != --no-service ]] || { say "이미 설치되어 있습니다." "Already installed."; exit 0; }
    TUNNEL_TOKEN="$token" exec "$mac" service install
  fi
  if command -v dpkg-query >/dev/null && [[ "$(dpkg-query -W -f '${Status}' tunneler-client 2>/dev/null || true)" == *' installed' ]]; then
    [[ -f $app/service.sh ]] || stop "설치된 클라이언트가 오래되었습니다. 먼저 실행하세요: sudo apt update && sudo apt install tunneler-client" "The installed client is too old. Run first: sudo apt update && sudo apt install tunneler-client"
    [[ "$token" != --no-service ]] || { say "이미 설치되어 있습니다." "Already installed."; exit 0; }
    exec tunneler-client service install "$token"
  fi

  if ! command -v curl >/dev/null || ! python3 -c 'import sys, venv, ensurepip; sys.exit(sys.version_info < (3, 8))' 2>/dev/null; then
    say "필요한 프로그램을 설치합니다 (Python)" "Installing what is needed (Python)"
    if command -v apt-get >/dev/null; then
      export DEBIAN_FRONTEND=noninteractive
      apt-get update -qq && apt-get install -y -qq curl ca-certificates python3 python3-venv >/dev/null
    elif command -v dnf >/dev/null; then dnf install -y -q curl python3 python3-pip >/dev/null
    elif command -v yum >/dev/null; then yum install -y -q curl python3 python3-pip >/dev/null
    elif command -v pacman >/dev/null; then pacman -Sy --noconfirm --needed curl python >/dev/null
    elif command -v zypper >/dev/null; then zypper -q install -y curl python3 python3-pip >/dev/null
    else stop "Python 3.8 이상을 설치한 뒤 다시 실행하세요. macOS: xcode-select --install" "Install Python 3.8 or later and try again. macOS: xcode-select --install"
    fi
  fi

  work="$(mktemp -d)"
  # shellcheck disable=SC2064
  trap "rm -rf '$work'" EXIT
  curl -fsSL "$origin/client.tar.gz" -o "$work/client.tar.gz" || stop "$origin 에서 클라이언트를 내려받지 못했습니다." "Could not download the client from $origin."
  mkdir "$work/client"
  tar -xzf "$work/client.tar.gz" -C "$work/client"
  install -d -m 0755 "$app" /usr/local/bin
  install -m 0644 "$work/client/"{client.py,requirements.txt,ui.sh,service.sh,VERSION} "$app/"
  install -m 0755 "$work/client/tunneler-client" /usr/local/bin/tunneler-client
  # 프로그램이 바뀌었을 수 있으므로 필요한 패키지를 맞춘 뒤 서비스를 등록한다
  # shellcheck source=/dev/null
  (SETUP_LOG=$app/setup.log; : >"$SETUP_LOG"; chmod 600 "$SETUP_LOG"; . "$app/ui.sh"; prepare_venv "$app" >>"$SETUP_LOG" 2>&1) ||
    { tail -n 12 "$app/setup.log"; stop "필요한 Python 패키지를 설치하지 못했습니다." "Could not install the Python packages."; }
  [[ "$token" != --no-service ]] || { say "설치했습니다. 이제 실행하세요: tunneler-client access login $origin" "Installed. Now run: tunneler-client access login $origin"; exit 0; }
  TUNNEL_TOKEN="$token" /usr/local/bin/tunneler-client service install
}

main "$@"
