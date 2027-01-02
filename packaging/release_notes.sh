#!/usr/bin/env bash
# 사용법: packaging/release_notes.sh <버전>   CHANGELOG.md에서 그 버전의 내용과 설치 안내를 뽑는다
set -euo pipefail
VERSION="${1:?usage: $0 <version>}"
notes="$(awk -v title="## $VERSION" '/^## / { on = ($0 == title); next } on' "$(dirname "$0")/../CHANGELOG.md")"
[[ -n "${notes//[[:space:]]/}" ]] || { echo "[ERR] CHANGELOG.md에 '## $VERSION' 항목이 없습니다." >&2; exit 1; }
cat <<NOTES
$notes

## 설치

서버 (Ubuntu, Debian)
\`\`\`bash
sudo bash -c "\$(curl -fsSL https://rhkr8521.github.io/Tunneler/install.sh)" -- server
\`\`\`

클라이언트는 Windows라면 아래 \`TunnelerSetup.exe\`를, Mac이라면 \`Tunneler.pkg\`를, 그 밖에는 대시보드가 보여 주는 명령을 쓰세요. 자세한 안내는 [설치 페이지](https://rhkr8521.github.io/Tunneler/)에 있습니다.
NOTES
