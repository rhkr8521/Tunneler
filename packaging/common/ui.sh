# shellcheck shell=bash
# 설치 화면과 설정 파일 처리 함수. 서버와 클라이언트 설치 스크립트가 함께 쓴다.

UI_LANG=en
case "${LC_ALL:-${LC_MESSAGES:-${LANG:-}}}" in ko*|KO*) UI_LANG=ko ;; esac
UI_UTF8=0
case "${LC_ALL:-${LC_CTYPE:-${LANG:-}}}" in *[Uu][Tt][Ff]*8*) UI_UTF8=1 ;; esac
[[ $UI_UTF8 == 0 ]] && UI_LANG=en

if [[ -t 1 && -z "${NO_COLOR:-}" && "${TERM:-dumb}" != dumb ]]; then
  C_OK=$'\e[32m' C_WARN=$'\e[33m' C_ERR=$'\e[31m' C_DIM=$'\e[2m' C_BOLD=$'\e[1m' C_OFF=$'\e[0m' UI_TTY=1
else
  C_OK='' C_WARN='' C_ERR='' C_DIM='' C_BOLD='' C_OFF='' UI_TTY=0
fi
if [[ $UI_UTF8 == 1 ]]; then
  S_OK='✔' S_WARN='!' S_ERR='✖' S_RUN='·' S_LINE='────────────────────────────────────────────────────────'
else
  S_OK='+' S_WARN='!' S_ERR='x' S_RUN='.' S_LINE='--------------------------------------------------------'
fi

SETUP_LOG="${SETUP_LOG:-/dev/null}"

t() { if [[ $UI_LANG == ko ]]; then printf '%s' "$1"; else printf '%s' "$2"; fi; }

ui_title() { printf '\n  %s%s%s %s%s%s\n  %s%s%s\n' "$C_BOLD" "$1" "$C_OFF" "$C_DIM" "$2" "$C_OFF" "$C_DIM" "$S_LINE" "$C_OFF"; }
ui_rule() { printf '  %s%s%s\n' "$C_DIM" "$S_LINE" "$C_OFF"; }
ui_ok() { printf '  %s%s%s %s\n' "$C_OK" "$S_OK" "$C_OFF" "$1"; }
ui_warn() { printf '  %s%s%s %s\n' "$C_WARN" "$S_WARN" "$C_OFF" "$1"; }
ui_err() { printf '  %s%s%s %s\n' "$C_ERR" "$S_ERR" "$C_OFF" "$1" >&2; }
ui_note() { printf '    %s%s%s\n' "$C_DIM" "$1" "$C_OFF"; }

# 한글은 화면에서 두 칸을 차지하므로 이름 칸의 폭을 직접 맞춘다
ui_field() {
  local ascii="${1//[^ -~]/}" pad
  pad=$((18 - ${#1} - (${#1} - ${#ascii})))
  ((pad < 1)) && pad=1
  printf '    %s%s%s%*s%s\n' "$C_DIM" "$1" "$C_OFF" "$pad" '' "$2"
}

# ui_step "이름" 명령...: 진행 상황을 한 줄로 보여 주고 자세한 출력은 로그에만 남긴다
ui_step() {
  local name="$1" started=$SECONDS rc=0 took=''
  shift
  [[ $UI_TTY == 1 ]] && printf '  %s%s%s %s' "$C_DIM" "$S_RUN" "$C_OFF" "$name"
  printf '\n== %s ==\n' "$name" >>"$SETUP_LOG"
  "$@" >>"$SETUP_LOG" 2>&1 || rc=$?
  [[ $UI_TTY == 1 ]] && printf '\r\e[K'
  ((SECONDS - started >= 2)) && took=" ${C_DIM}$((SECONDS - started))s${C_OFF}"
  if [[ $rc == 0 ]]; then ui_ok "$name$took"; else ui_warn "$name $(t '- 실패' '- failed')$took"; fi
  return "$rc"
}

ui_log_tail() {
  [[ -f "$SETUP_LOG" ]] || return 0
  tail -n "${1:-8}" "$SETUP_LOG" | cut -c1-160 | while IFS= read -r line; do ui_note "$line"; done
  ui_note "$(t '전체 기록' 'Full log'): $SETUP_LOG"
}

# ===== 설정 파일 (systemd EnvironmentFile과 bash에서 같은 값으로 읽히는 형식) =====
env_get() {
  local line
  [[ -f "$1" ]] || return 0
  line="$(grep -E "^[[:space:]]*$2=" "$1" | tail -n 1)" || return 0
  line="${line#*=}"
  if [[ ${#line} -ge 2 && $line == \"*\" ]]; then
    line="$(printf '%s' "${line:1:${#line}-2}" | sed -E 's/\\(["\\$`])/\1/g')"
  elif [[ ${#line} -ge 2 && $line == \'*\' ]]; then
    line="${line:1:${#line}-2}"
  fi
  printf '%s' "$line"
}

env_quote() { printf '"%s"' "$(printf '%s' "$1" | sed -E 's/(["\\$`])/\\\1/g')"; }

env_write() {  # 파일 이름 [값]: 값을 생략하면 항목을 지운다
  local file="$1" key="$2" tmp new=''
  tmp="$(mktemp "${file}.XXXXXX")" || return 1
  [[ $# -ge 3 ]] && new="$key=$(env_quote "$3")"
  [[ -f "$file" ]] || : >"$file"
  KEY="$key" NEW="$new" awk '
    index($0, ENVIRON["KEY"] "=") == 1 { if (ENVIRON["NEW"] != "" && !done) print ENVIRON["NEW"]; done = 1; next }
    { print }
    END { if (!done && ENVIRON["NEW"] != "") print ENVIRON["NEW"] }' "$file" >"$tmp" || { rm -f "$tmp"; return 1; }
  chmod 600 "$tmp" && mv -f "$tmp" "$file"
}

# 가상환경을 만들거나 고친다. 오프라인이라도 기존 환경이 쓸 만하면 계속 진행한다.
prepare_venv() {
  local dir="$1" py="$1/.venv/bin/python"
  if [[ -d "$dir/.venv" ]] && ! "$py" -c 'import sys' 2>/dev/null; then
    rm -rf "$dir/.venv"  # 배포판 업그레이드로 Python이 바뀐 경우
  fi
  [[ -x "$py" ]] || python3 -m venv "$dir/.venv" || return 1
  # --upgrade가 없으면 처음 설치한 버전이 계속 남아 보안 수정을 받지 못한다
  "$py" -m pip install --disable-pip-version-check --no-input --upgrade --upgrade-strategy eager -r "$dir/requirements.txt" && return 0
  "$py" -c 'import aiohttp' && echo "pip failed, keeping the existing packages"
}
