#!/usr/bin/env bash
# 내려받은 소스로 서버를 설치한다. 패키지를 직접 만들어 apt 설치와 같은 방식으로 동작한다.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
[[ $EUID -eq 0 ]] || { echo "root로 실행하세요. 예) sudo bash $0" >&2; exit 1; }
command -v dpkg-deb >/dev/null && command -v apt-get >/dev/null || { echo "Ubuntu 또는 Debian에서만 설치할 수 있습니다." >&2; exit 1; }

TAG="$(git -c safe.directory="$ROOT" -C "$ROOT" describe --tags --abbrev=0 2>/dev/null | sed 's/^v//' || true)"
[[ "$TAG" =~ ^[0-9] ]] || TAG=0
VERSION="$TAG+local$(date +%Y%m%d%H%M)"
OUT="$(mktemp -d)"
trap 'rm -rf "$OUT"' EXIT
chmod 755 "$OUT"  # apt가 _apt 사용자로 파일을 읽는다

"$ROOT/packaging/build_deb.sh" server "$VERSION" "$OUT"
apt-get update -q
apt-get install -y --allow-downgrades "$OUT/tunneler-server_${VERSION}_all.deb"
