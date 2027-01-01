"""서버에서 쓰는 관리 명령. 실행 중인 서버와 DATA_DIR/control.sock으로 통신하며, root만 쓸 수 있다.

    admin_cli.py 2fa [enable|disable|status]
    admin_cli.py blocked
    admin_cli.py unblock <IP>...
    admin_cli.py servers
    admin_cli.py promote
"""
from __future__ import annotations

import http.client
import json
import os
import socket
import sys
import unicodedata
from typing import Any, Dict, List, Sequence

KO = os.getenv("UI_LANG", "en") == "ko"


def t(ko: str, en: str) -> str:
    return ko if KO else en


def die(message: str) -> None:
    print("  " + message, file=sys.stderr)
    raise SystemExit(1)


class Local(http.client.HTTPConnection):
    def connect(self) -> None:
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.settimeout(10)
        self.sock.connect(os.path.join(os.getenv("DATA_DIR") or "/var/lib/tunneler", "control.sock"))


def call(path: str, data: Any = None) -> Dict[str, Any]:
    conn = Local("localhost")
    try:
        conn.request("GET" if data is None else "POST", path, None if data is None else json.dumps(data))
        reply = json.loads(conn.getresponse().read())
        if reply.get("reason") == "not_main":
            die(t(f"메인 서버({reply['main']})에서 실행하세요. 메인 서버가 꺼졌다면 먼저: sudo tunneler-server promote",
                  f"Run this on the main server ({reply['main']}). If that server is down, first run: sudo tunneler-server promote"))
        return reply
    except PermissionError:
        die(t("root 권한이 필요합니다. sudo를 붙여 실행하세요.", "Root is required. Run this with sudo."))
    except (OSError, ValueError, http.client.HTTPException):
        die(t("서버가 실행 중이 아닙니다. sudo tunneler-server status로 확인하세요.",
              "The server is not running. Check it with sudo tunneler-server status."))
    raise AssertionError


def ask(text: str) -> str:
    try:
        return input("  " + text).strip()
    except (EOFError, KeyboardInterrupt):
        print()
        raise SystemExit(1)


def width(text: str) -> int:
    return sum(2 if unicodedata.east_asian_width(c) in "WF" else 1 for c in text)


def show_table(head: Sequence[str], rows: List[Sequence[str]]) -> None:
    sizes = [max(width(str(row[i])) for row in (head, *rows)) for i in range(len(head))]
    for row in (head, *rows):
        print("  " + "  ".join(str(cell) + " " * (size - width(str(cell))) for cell, size in zip(row, sizes)).rstrip())


# ===== 2차 인증 =====
def show_qr(uri: str) -> None:
    try:
        import segno
    except ImportError:
        return
    if (sys.stdout.encoding or "").lower().replace("-", "") == "utf8":
        segno.make(uri, error="l", micro=False).terminal(compact=True)
    else:
        segno.make(uri, error="l", micro=False).terminal()


def two_factor(action: str) -> None:
    state = call("/2fa")
    if action == "status":
        print("  " + (t("2차 인증이 켜져 있습니다.", "Two-step sign-in is on.") if state["enabled"]
                      else t("2차 인증이 꺼져 있습니다. 켜기: sudo tunneler-server 2fa enable",
                             "Two-step sign-in is off. Turn it on with: sudo tunneler-server 2fa enable")))
    elif action == "disable":
        call("/2fa/disable", {})
        print("  " + t("2차 인증을 껐습니다. 이제 비밀번호만으로 로그인합니다.",
                       "Two-step sign-in is off. Only the password is needed now."))
    elif action == "enable":
        if state["enabled"]:
            print("  " + t("이미 켜져 있습니다. 계속하면 새 휴대폰으로 바꿉니다.",
                           "It is already on. Continuing replaces the phone you use."))
        begun = call("/2fa/begin", {})
        print("\n  " + t("1. 휴대폰의 Google Authenticator에서 + 를 누르고 QR 코드를 스캔하세요.",
                         "1. In Google Authenticator on your phone, tap + and scan this QR code.") + "\n")
        show_qr(begun["uri"])
        secret = begun["secret"]
        print("\n  " + t("스캔할 수 없으면 '설정 키 입력'에 이 키를 넣으세요: ", "If you cannot scan it, enter this setup key instead: ")
              + " ".join(secret[i:i + 4] for i in range(0, len(secret), 4)) + "\n")
        for left in range(4, -1, -1):
            code = ask(t("2. 앱에 나온 6자리 번호: ", "2. The 6-digit code from the app: "))
            if call("/2fa/confirm", {"code": code})["ok"]:
                print("\n  " + t("2차 인증을 켰습니다. 로그인되어 있던 대시보드는 모두 로그아웃됩니다.",
                                 "Two-step sign-in is on. Every open dashboard has been signed out."))
                print("  " + t("휴대폰을 잃어버리면 이 서버에서 sudo tunneler-server 2fa disable 을 실행하세요.",
                               "If you lose the phone, run sudo tunneler-server 2fa disable on this server.") + "\n")
                return
            if left:
                print("  " + t("번호가 맞지 않습니다. 새 번호가 나오면 다시 입력하세요. 계속 틀리면 서버와 휴대폰의 시계를 확인하세요.",
                               "That code is not right. Try the next one. If it keeps failing, check the clocks on the server and the phone."))
        die(t("2차 인증을 켜지 않았습니다.", "Two-step sign-in was not changed."))
    else:
        die(t("사용법: tunneler-server 2fa enable | disable | status", "Usage: tunneler-server 2fa enable | disable | status"))


# ===== 차단한 IP =====
KINDS = {"login": ("로그인 실패", "Failed sign-ins"), "global": ("모든 터널", "All tunnels"), "bot": ("봇 자동 차단", "Bot blocking")}


def kind_name(item: Dict[str, Any]) -> str:
    return t(*KINDS[item["kind"]]) if item["kind"] in KINDS else t("터널: ", "Tunnel: ") + item["tunnel"]


def blocked() -> None:
    items = call("/blocked")["items"]
    if not items:
        print("  " + t("차단한 IP가 없습니다.", "No addresses are blocked."))
        return
    show_table(("IP", t("국가", "Country"), t("차단한 곳", "Blocked by"), t("차단한 때", "Since"), t("메모", "Note")),
               [(i["ip"], i["country"] or "-", kind_name(i), (i["at"] or "-").replace("T", " ")[:16], i["note"]) for i in items])
    print("\n  " + t("해제: sudo tunneler-server unblock <IP>", "Release one with: sudo tunneler-server unblock <IP>"))


def unblock(ips: List[str]) -> None:
    if not ips:
        die(t("사용법: tunneler-server unblock <IP>", "Usage: tunneler-server unblock <IP>"))
    failed = False
    for ip in ips:
        result = call("/unblock", {"ip": ip})
        if not result["ok"]:
            print("  " + t(f"{ip}: 올바른 IP가 아닙니다.", f"{ip}: not a valid address."), file=sys.stderr)
            failed = True
            continue
        names = ", ".join(kind_name(i) for i in result["removed"])
        if names:
            print("  " + t(f"{ip}: 차단을 해제했습니다 ({names})", f"{ip}: released ({names})"))
        for rule in result["still"]:
            print("  " + t(f"{ip}: {rule['ip']} 규칙으로 아직 막혀 있습니다 ({kind_name(rule)})",
                           f"{ip}: still blocked by {rule['ip']} ({kind_name(rule)})"))
        if not names and not result["still"]:
            print("  " + t(f"{ip}: 차단되어 있지 않습니다.", f"{ip}: not blocked."))
            failed = True
    raise SystemExit(1 if failed else 0)


# ===== 서버 여러 대 =====
def servers() -> None:
    data = call("/servers")
    if not data["items"]:
        print("  " + t("이 서버 한 대만 쓰고 있습니다. 추가: 대시보드의 서버 > 서버 추가",
                       "This is the only server. Add one in the dashboard under Servers > Add a server."))
        return
    states = {"ok": ("정상", "Up"), "down": ("응답 없음", "No answer"), "waiting": ("설치 기다리는 중", "Waiting for setup")}
    show_table((t("이름", "Name"), t("주소", "Address"), t("상태", "State"), t("방문자", "Visitors"), t("버전", "Version")), [
        (i["name"] + (t(" (메인)", " (main)") if i["id"] == data["main"] else ""), i["host"], t(*states.get(i["state"], (i["state"],) * 2)),
         t("받는 중", "Taking") if i["taking"] else "-", i["version"] or "-") for i in data["items"]])
    for i in data["items"]:
        problem = i.get("problem") or {}
        if problem.get("code") == "token_refused":
            print("\n  ! " + t(f"{i['name']}에서 Cloudflare 토큰이 거절됩니다. Cloudflare의 API 토큰 편집에서 클라이언트 IP 주소 필터링에 이 IP를 추가하세요:",
                               f"Cloudflare refuses the token from {i['name']}. Edit the API token at Cloudflare and add this IP under Client IP Address Filtering:"))
            print("    " + (" ".join(problem["ips"]) or i["ip"]))
        elif problem.get("code") == "not_reachable":
            print("\n  ! " + t(f"{i['name']}의 TCP 443에 연결할 수 없습니다. 방화벽을 열고, 그 서버의 /etc/tunneler/domains.log에서 인증서 오류를 확인하세요.",
                               f"TCP 443 on {i['name']} cannot be reached. Open the firewall, and look for certificate errors in /etc/tunneler/domains.log on it."))


def promote() -> None:
    result = call("/servers/promote", {})
    if result["ok"]:
        print("  " + t("이 서버를 메인으로 바꿨습니다.", "This is the main server now."))
    elif result["reason"] == "main_is_alive":
        die(t("메인 서버가 켜져 있습니다. 대시보드의 서버에서 바꾸세요.", "The main server is up. Change it under Servers in the dashboard."))
    else:
        die(t("바꾸지 못했습니다: ", "Could not change it: ") + result["reason"])


if __name__ == "__main__":
    command, rest = (sys.argv[1] if len(sys.argv) > 1 else ""), sys.argv[2:]
    if command == "2fa":
        two_factor(rest[0] if rest else "status")
    elif command == "blocked":
        blocked()
    elif command == "unblock":
        unblock(rest)
    elif command == "servers":
        servers()
    elif command == "promote":
        promote()
    else:
        die("2fa | blocked | unblock")
