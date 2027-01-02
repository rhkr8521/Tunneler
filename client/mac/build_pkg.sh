#!/bin/bash
# 설치 패키지를 만든다: build_pkg.sh 버전 Tunneler.app arm64용-client x64용-client 결과.pkg
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)" version="$1" app="$2" arm="$3" intel="$4" output="$5"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
data="$work/root/Library/Application Support/Tunneler"
mkdir -p "$work/root/Applications" "$data"
ditto "$app" "$work/root/Applications/Tunneler.app"
ditto "$arm" "$data/new-arm64"
ditto "$intel" "$data/new-x64"
chmod -R u+rwX,go+rX,go-w "$work/root"
chmod 775 "$work/root/Applications"  # macOS의 기본값과 같아야 설치할 때 바뀌지 않는다
pkgbuild --analyze --root "$work/root" "$work/parts.plist" >/dev/null
# 사용자가 다른 곳으로 옮겨 둔 앱을 찾아가 덮어쓰지 않게 한다
python3 - "$work/parts.plist" <<'PY'
import plistlib, sys
with open(sys.argv[1], "rb") as f:
    parts = plistlib.load(f)
for part in parts:
    part["BundleIsRelocatable"] = False
    part["BundleIsVersionChecked"] = False
with open(sys.argv[1], "wb") as f:
    plistlib.dump(parts, f)
PY
pkgbuild --root "$work/root" --component-plist "$work/parts.plist" --scripts "$here/scripts" --identifier com.tunneler.client \
  --version "$version" --ownership recommended --install-location / "$work/Tunneler-part.pkg" >/dev/null
cat >"$work/distribution.xml" <<XML
<?xml version="1.0" encoding="utf-8"?>
<installer-gui-script minSpecVersion="2">
  <title>Tunneler</title>
  <options customize="never" require-scripts="false" hostArchitectures="arm64,x86_64"/>
  <domains enable_localSystem="true"/>
  <volume-check><allowed-os-versions><os-version min="13.0"/></allowed-os-versions></volume-check>
  <choices-outline><line choice="default"/></choices-outline>
  <choice id="default"><pkg-ref id="com.tunneler.client"/></choice>
  <pkg-ref id="com.tunneler.client" version="$version">Tunneler-part.pkg</pkg-ref>
</installer-gui-script>
XML
productbuild --distribution "$work/distribution.xml" --package-path "$work" "$output" >/dev/null
