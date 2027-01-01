#!/usr/bin/env bash
# 사용법: packaging/test_apt_repo.sh <버전> <이미지> [이미지...]
#
# 지금 배포 중인 저장소에 새 버전을 더한 결과를 시험 키로 만들고, 실제 배포판 컨테이너에서 apt로 설치해 본다.
set -euo pipefail

VERSION="${1:?usage: $0 <version> <image>...}"; shift
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
WORK="$(mktemp -d)"
server=""
cleanup() { [[ -z "$server" ]] || kill "$server" 2>/dev/null || true; gpgconf --kill all 2>/dev/null || true; rm -rf "$WORK"; }
trap cleanup EXIT
export GNUPGHOME="$WORK/gnupg"
install -d -m 0700 "$GNUPGHOME"
gpg --batch --quiet --passphrase '' --quick-generate-key 'Tunneler APT test' rsa3072 sign never

mkdir -p "$WORK/www/old" "$WORK/www/new" "$WORK/dist"
git -C "$ROOT" archive origin/gh-pages repo | tar -x -C "$WORK/www/old"
(cd "$WORK/www/old/repo/dists/stable" && gpg --batch --yes --digest-algo SHA512 --clearsign -o InRelease Release && rm -f Release.gpg)
cp -R "$WORK/www/old/repo" "$WORK/www/new/repo"
for kind in server client; do "$ROOT/packaging/build_deb.sh" "$kind" "$VERSION" "$WORK/dist" >/dev/null; done
"$ROOT/packaging/publish_pages.sh" "$WORK/dist" "$WORK/www/new"
"$ROOT/packaging/publish_pages.sh" "$WORK/dist" "$WORK/www/new" >/dev/null  # 다시 실행해도 된다
if grep -rlE '\{\{[A-Z]+\}\}' "$WORK"/www/new/*.*; then echo "[ERR] 채우지 않은 자리가 있습니다." >&2; exit 1; fi

python3 -u -m http.server --bind 127.0.0.1 --directory "$WORK/www" 0 >"$WORK/http.log" 2>&1 &
server=$!
for _ in {1..50}; do port="$(sed -nE 's/.* port ([0-9]+) .*/\1/p' "$WORK/http.log" | head -n 1)"; [[ -z "$port" ]] || break; sleep 0.1; done

cat >"$WORK/check.sh" <<'CHECK'
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
quiet() { "$@" >/tmp/out 2>&1 || { cat /tmp/out; exit 1; }; }
quiet apt-get update
quiet apt-get install -y --no-install-recommends ca-certificates curl
# 쓰던 사람의 저장소 내용이 새것으로 바뀌어도 apt update가 확인을 요구하며 멈추지 않아야 한다
list=/etc/apt/sources.list.d/tunneler.list keyring=/usr/share/keyrings/tunneler-archive-keyring.gpg
mkdir -p /usr/share/keyrings /srv
curl -fsSLo "$keyring" "$SITE/new/tunneler-archive-keyring.gpg"
echo "deb [signed-by=$keyring] file:/srv/repo stable main" >"$list"
cp -R /www/old/repo /srv/repo
quiet apt-get update
rm -rf /srv/repo; cp -R /www/new/repo /srv/repo
quiet apt-get update
if grep -E '^(W|E):' /tmp/out; then exit 1; fi
apt-cache policy tunneler-server | grep "Candidate: $VERSION" >/dev/null  # -q는 먼저 끝나 apt가 오류로 끝난다

# 처음 쓰는 사람의 설치
for kind in server client; do
  curl -fsSL "$SITE/new/install.sh" >/tmp/install.sh
  quiet env TUNNELER_SITE="$SITE/new" bash -s -- "$kind" </tmp/install.sh
  [[ "$(dpkg-query -W -f '${db:Status-Abbrev}${Version}' "tunneler-$kind")" == "ii $VERSION" ]] || { cat /tmp/out; exit 1; }
done
apt-cache madison tunneler-server | grep ' 2\.1\.1 ' >/dev/null  # 이전 버전도 고를 수 있다
CHECK
failed=0
for image in "$@"; do
  if docker run --rm --network host -e SITE="http://127.0.0.1:$port" -e VERSION="$VERSION" -v "$WORK/check.sh:/check.sh:ro" -v "$WORK/www:/www:ro" "$image" bash /check.sh; then
    echo "[OK] $image"
  else
    echo "[ERR] $image" >&2; failed=1
  fi
done
exit "$failed"
