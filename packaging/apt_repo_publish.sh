#!/usr/bin/env bash
# 사용법: packaging/apt_repo_publish.sh <.deb 폴더> <저장소 폴더>
#
# .deb를 APT 저장소에 더하고 색인을 다시 만들어 서명한다. 같은 파일로 다시 실행해도 된다.
set -euo pipefail
umask 022

DIST="${1:-}" REPO="${2:-}"
[[ -d "$DIST" && -n "$REPO" ]] || { echo "usage: $0 <dist_dir> <repo_dir>" >&2; exit 1; }
CODENAME=stable
COMPONENT=main
ARCHES=(amd64 arm64 armhf i386 all)  # 패키지는 모두 Architecture: all이라 어디서나 설치된다
die() { echo "[ERR] $*" >&2; exit 1; }

# ===== 1. 패키지 추가 =====
shopt -s nullglob
debs=("$DIST"/*.deb)
for deb in "${debs[@]}"; do
  pkg="$(dpkg-deb -f "$deb" Package)" ver="$(dpkg-deb -f "$deb" Version)" arch="$(dpkg-deb -f "$deb" Architecture)"
  dir="$REPO/pool/$COMPONENT/${pkg:0:1}/$pkg"
  target="$dir/${pkg}_${ver}_${arch}.deb"
  mkdir -p "$dir"
  if [[ -e "$target" ]]; then
    # 같은 버전의 내용이 바뀌면 이미 받은 사람은 업데이트되지 않고, 받는 중인 사람은 해시 오류가 난다
    cmp -s "$deb" "$target" || die "$pkg $ver은 이미 다른 내용으로 배포되었습니다. 버전을 올리세요."
    continue
  fi
  for old in "$dir"/*.deb; do
    dpkg --compare-versions "$ver" gt "$(dpkg-deb -f "$old" Version)" || die "$pkg $ver은 배포된 ${old##*/}보다 새 버전이 아닙니다."
  done
  cp "$deb" "$target"
  echo "[INFO] added ${target##*/}"
done

cd "$REPO"
DISTS="dists/$CODENAME"

# ===== 2. 색인 =====
# GitHub Pages는 파일마다 따로 캐시되어 새 서명과 옛 색인이 섞일 수 있다. 내용의 해시를 이름으로 쓰는
# by-hash 색인을 함께 두면 섞이지 않는다. 바로 전 배포의 색인까지 남긴다
keep=" $(awk '/^SHA256:/ { on = 1; next } /^[^ ]/ { on = 0 } on { print $1 }' "$DISTS/Release" 2>/dev/null | tr '\n' ' ' || true) "
for arch in "${ARCHES[@]}"; do
  dir="$DISTS/$COMPONENT/binary-$arch"
  mkdir -p "$dir/by-hash/SHA256"
  dpkg-scanpackages --multiversion -a "$arch" "pool/$COMPONENT" 2>/dev/null >"$dir/Packages"  # 이전 버전도 설치할 수 있다
  [[ -s "$dir/Packages" ]] || die "$arch 색인이 비어 있습니다."
  gzip -9nkf "$dir/Packages"
  xz -kf "$dir/Packages"
  for file in "$dir"/Packages{,.gz,.xz}; do
    hash="$(sha256sum "$file" | cut -d' ' -f1)"
    cp "$file" "$dir/by-hash/SHA256/$hash"
    keep+="$hash "
  done
  for file in "$dir"/by-hash/SHA256/*; do [[ "$keep" == *" ${file##*/} "* ]] || rm -f "$file"; done
done

# ===== 3. 서명 =====
# Origin과 Codename을 바꾸거나 Suite, Label을 새로 넣으면 기존 사용자의 apt update가 확인을 요구하며 멈춘다
rm -f "$DISTS"/{Release,Release.gpg,InRelease}
release="$(mktemp)"
trap 'rm -f "$release"' EXIT
apt-ftparchive \
  -o APT::FTPArchive::Release::Origin=Tunneler \
  -o APT::FTPArchive::Release::Codename="$CODENAME" \
  -o APT::FTPArchive::Release::Architectures="${ARCHES[*]}" \
  -o APT::FTPArchive::Release::Components="$COMPONENT" \
  -o APT::FTPArchive::Release::Acquire-By-Hash=yes \
  release "$DISTS" >"$release"
install -m 0644 "$release" "$DISTS/Release"
gpg --batch --yes --digest-algo SHA512 --armor --detach-sign -o "$DISTS/Release.gpg" "$DISTS/Release"
gpg --batch --yes --digest-algo SHA512 --clearsign -o "$DISTS/InRelease" "$DISTS/Release"
echo "[OK] APT repository updated"
