#!/usr/bin/env bash
# 사용법: packaging/build_deb.sh <server|client> <version> [출력 폴더]
#
# 소스는 server/와 client/에만 있다. 여기서 패키지 틀(packaging/*/rootfs)에 합쳐 .deb를 만든다.
set -euo pipefail
umask 022

KIND="${1:-}" VERSION="${2:-}"
[[ "$KIND" == server || "$KIND" == client ]] && [[ "$VERSION" =~ ^[0-9][0-9A-Za-z.+~-]*$ ]] ||
  { echo "usage: $0 <server|client> <version> [outdir]" >&2; exit 1; }

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="${3:-$ROOT/dist}"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
PKG="$WORK/pkg"
mkdir -p "$OUT" "$PKG"

cp -R "$ROOT/packaging/$KIND/rootfs/." "$PKG/"
if [[ "$KIND" == server ]]; then
  APP="$PKG/opt/tunneler"
  cp "$ROOT"/server/*.py "$ROOT/server/requirements.txt" "$APP/"
  # 대시보드의 설치 명령이 내려줄 클라이언트
  mkdir -p "$APP/client"
  cp "$ROOT"/client/{client.py,requirements.txt,service.sh,install.sh,install.ps1,run.py,tunneler-client} "$APP/client/"
  cp -R "$ROOT/server/web" "$APP/web"
else
  APP="$PKG/opt/tunneler-client"
  cp "$ROOT"/client/{client.py,requirements.txt,service.sh} "$APP/"
  mkdir -p "$PKG/usr/bin"
  cp "$ROOT/client/tunneler-client" "$PKG/usr/bin/tunneler-client"
fi
cp "$ROOT/packaging/common/ui.sh" "$APP/"
printf '%s\n' "$VERSION" >"$APP/VERSION"
sed -i "s/^Version: .*/Version: $VERSION/" "$PKG/DEBIAN/control"

find "$PKG" \( -name __pycache__ -o -name .DS_Store \) -prune -exec rm -rf {} +
find "$PKG" -type d -exec chmod 0755 {} +
find "$PKG" -type f -exec chmod 0644 {} +
chmod 0755 "$PKG"/usr/bin/* "$APP"/*.sh
for script in config preinst postinst prerm postrm; do
  [[ ! -f "$PKG/DEBIAN/$script" ]] || chmod 0755 "$PKG/DEBIAN/$script"
done

# 같은 커밋으로 다시 만들면 똑같은 파일이 나오게 한다 (배포를 다시 실행해도 내용이 바뀌지 않는다)
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(git -C "$ROOT" log -1 --format=%ct 2>/dev/null || date +%s)}"
# 파일 소유자를 root로 고정하고, Debian 11에서도 풀 수 있는 압축을 쓴다
dpkg-deb --root-owner-group -Zxz --build "$PKG" "$OUT/tunneler-${KIND}_${VERSION}_all.deb"
