#!/bin/bash
# 창 프로그램을 만든다: build_app.sh 버전 결과.app [swiftc에 더 넘길 값...]
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)" version="$1" app="$2"
shift 2
rm -rf "$app"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources"
parts=()
for arch in arm64 x86_64; do
  part="$(mktemp -d)/$arch"
  xcrun swiftc -O -swift-version 5 -parse-as-library -target "$arch-apple-macos13.0" -o "$part" "$@" "$here/Tunneler.swift"
  parts+=("$part")
done
lipo -create "${parts[@]}" -output "$app/Contents/MacOS/Tunneler"
cp "$here/Tunneler.icns" "$app/Contents/Resources/"
cat >"$app/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleIdentifier</key><string>com.tunneler.app</string>
  <key>CFBundleName</key><string>Tunneler</string>
  <key>CFBundleExecutable</key><string>Tunneler</string>
  <key>CFBundleIconFile</key><string>Tunneler</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>$version</string>
  <key>CFBundleVersion</key><string>$version</string>
  <key>CFBundleDevelopmentRegion</key><string>en</string>
  <key>CFBundleLocalizations</key><array><string>en</string><string>ko</string></array>
  <key>LSMinimumSystemVersion</key><string>13.0</string>
  <key>LSApplicationCategoryType</key><string>public.app-category.utilities</string>
  <key>LSUIElement</key><true/>
  <key>NSHighResolutionCapable</key><true/>
  <key>NSHumanReadableCopyright</key><string>© $(date +%Y) rhkr8521</string>
</dict></plist>
PLIST
codesign --force --sign - --identifier com.tunneler.app "$app"
