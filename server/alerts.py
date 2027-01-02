# -*- coding: utf-8 -*-
"""이상 감지와 알림. 무엇이 문제인지는 server.py가 알려 주고, 여기서는 얼마나 이어졌는지 보고 한 번만 알린다.

서버가 여러 대면 모두 지켜보되 대표 서버(CLUSTER.leader) 하나만 보낸다. 생긴 문제는 모든 서버에 기록해 두어,
대표가 바뀌어도 같은 문제를 다시 알리지 않는다.
"""
from __future__ import annotations

import asyncio
import datetime
import email.policy
import html
import ipaddress
import json
import os
import re
import secrets
import smtplib
import socket
import ssl
import time
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from email.message import EmailMessage
from email.utils import formataddr, formatdate, make_msgid
from typing import Any, Callable, Deque, Dict, Iterable, List, NamedTuple, Optional, Set, Tuple
from urllib.parse import urlsplit

import aiohttp

from countries import country_name

LEVELS = {"info": 0, "warn": 1, "bad": 2}  # 받을 곳은 이 정도 이상만 받는다


class Rule(NamedTuple):
    level: str
    on: bool = True
    value: int = 0  # 기준. 0이면 기준이 없는 항목
    low: int = 0
    high: int = 0
    minutes: bool = False  # 기준이 "몇 분 넘게"인 항목
    event: bool = False    # 한 번 일어나고 끝나는 일. 해결됐다는 알림이 없다


RULES: Dict[str, Rule] = {
    "tunnel_down": Rule("bad", value=2, low=1, high=1440, minutes=True),
    "service_down": Rule("bad", value=2, low=1, high=1440),
    "server_down": Rule("bad", value=1, low=1, high=1440, minutes=True),
    "cert": Rule("bad"),
    "login_new": Rule("warn", event=True),
    "login_blocked": Rule("warn", event=True),
    "bad_token": Rule("warn", value=10, low=1, high=10000, event=True),
    "visits_up": Rule("warn", value=5, low=2, high=1000),
    "traffic_up": Rule("warn", value=5, low=2, high=1000),
    "errors": Rule("warn", value=20, low=1, high=100),
    "limit": Rule("warn", value=80, low=1, high=100, event=True),
    "disk": Rule("warn", value=90, low=50, high=99),
    "restarted": Rule("info", event=True),
    "update": Rule("info", on=False, event=True),
}
WINDOWED = ("visits_up", "traffic_up", "errors")  # 최근 10분을 모두 지켜본 뒤에야 끝났는지 알 수 있다
MIN_VISITS, MIN_BYTES, MIN_REQUESTS = 200, 10 ** 9, 50  # 10분 동안 이보다 적으면 비율이 높아도 알리지 않는다
MAX_CHANNELS, MAX_RECIPIENTS = 20, 10
HOURLY = 30       # 한 곳에 한 시간 동안 보내는 수
BUNDLE = 10       # 메시지 하나에 묶는 수. 슬랙과 디스코드의 한도다
RETRIES = (10.0, 60.0, 300.0, 900.0, 1800.0)
COLORS = {"bad": "#b3352c", "warn": "#d99a2b", "info": "#6a766f", "ok": "#1f8a5b"}


class AlertError(Exception):
    def __init__(self, code: str, detail: str = "", final: bool = False, wait: float = 0.0):
        super().__init__(code)
        self.code, self.detail, self.final, self.wait = code, clean(detail, 200), final, wait


def clean(text: Any, limit: int = 300) -> str:
    """방문자나 연결한 컴퓨터가 정한 글자가 들어올 수 있다. 줄바꿈과 제어 문자를 없앤다."""
    return re.sub(r"[\x00-\x1f\x7f-\x9f\u2028\u2029\u202a-\u202e\u2066-\u2069]+", " ", str(text)).strip()[:limit]


# ===== 글 =====
class Text(NamedTuple):
    title: str
    body: str = ""
    facts: Tuple[Tuple[str, str], ...] = ()
    page: str = "#/notice"
    link: str = ""


def span(seconds: float, lang: str) -> str:
    minutes = max(1, int(seconds // 60))
    hours, minutes = divmod(minutes, 60)
    days, hours = divmod(hours, 24)
    units = ("일", "시간", "분") if lang == "ko" else ("d", "h", "m")
    parts = [f"{n}{u}" for n, u in zip((days, hours, minutes), units) if n]
    return " ".join(parts[:2]) or f"1{units[2]}"


def moment(at: float, lang: str) -> str:
    t = datetime.datetime.fromtimestamp(at)
    return f"{t.month}월 {t.day}일 {t:%H:%M}" if lang == "ko" else f"{t:%b} {t.day}, {t:%H:%M}"


def size(amount: float) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if amount < 1000:
            break
        amount /= 1000
    else:
        unit = "TB"
    return f"{amount:.1f}{unit}" if amount < 100 and unit != "B" else f"{amount:.0f}{unit}"


def device(agent: str) -> str:
    """브라우저와 운영체제 이름. 보낸 글자를 그대로 쓰지 않는다."""
    def find(pairs: Iterable[Tuple[str, str]]) -> str:
        return next((name for name, pattern in pairs if re.search(pattern, agent)), "")
    browser = find((("Edge", r"Edg(e|A|iOS)?/"), ("Samsung Internet", "SamsungBrowser"), ("Opera", "OPR/"), ("Whale", "Whale/"),
                    ("Firefox", "Firefox|FxiOS"), ("Chrome", "Chrome|CriOS"), ("Safari", "Safari")))
    system = find((("iPhone", "iPhone"), ("iPad", "iPad"), ("Android", "Android"), ("Windows", "Windows"), ("macOS", "Macintosh"),
                   ("ChromeOS", "CrOS"), ("Linux", "Linux")))
    return " · ".join(x for x in (browser, system) if x) or "-"


REASONS = {  # 클라이언트가 알려 주는 이유
    "certificate_invalid": ("HTTPS 인증서를 확인하지 못했습니다", "its HTTPS certificate could not be verified"),
    "connection_refused": ("연결을 거부했습니다", "it refused the connection"),
    "refused": ("연결을 거부했습니다", "it refused the connection"),
    "dns_failed": ("주소를 찾지 못했습니다", "its address was not found"),
    "connect_timeout": ("제시간에 연결되지 않았습니다", "connecting took too long"),
    "app_closed_connection": ("응답하기 전에 연결을 끊었습니다", "it closed the connection before responding"),
    "timeout": ("제시간에 응답하지 않았습니다", "it took too long to respond"),
}


def why_down(reason: str, ko: bool) -> str:
    return REASONS[reason][not ko] if reason in REASONS else clean(reason, 120) or REASONS["refused"][not ko]


PERIODS = {"daily": ("하루", "daily"), "weekly": ("주간", "weekly"), "monthly": ("월간", "monthly")}


def describe(kind: str, d: Dict[str, Any], lang: str) -> Text:
    """문제 하나를 보낼 글로 바꾼다. d는 기록해 둔 값이다."""
    ko = lang == "ko"
    name = str(d.get("name") or "")
    tunnel = "#/t/" + str(d.get("tunnel") or "")
    view = "대시보드에서 보기" if ko else "Open the dashboard"
    stats = ("#/stats", "통계 보기" if ko else "Open statistics")
    if kind == "tunnel_down":
        n = int(d.get("routes") or 0)
        facts = [("끊긴 시각" if ko else "Since", moment(d["since"], lang))]
        if d.get("computer"):
            facts.append(("마지막 컴퓨터" if ko else "Last computer", d["computer"]))
        body = ("연결된 컴퓨터가 없습니다." + (f" 경로 {n}개가 열리지 않습니다." if n else "")) if ko else \
            "No computer is connected." + (f" {n} route{'s' if n > 1 else ''} cannot be reached." if n else "")
        return Text(f"{name} 터널이 끊겼습니다" if ko else f"The {name} tunnel is down", body, tuple(facts), tunnel, view)
    if kind == "service_down":
        return Text(f"{name}의 서비스가 응답하지 않습니다" if ko else f"The service behind {name} is not responding",
                    f"{d.get('service', '')} · {why_down(str(d.get('reason') or ''), ko)}",
                    (("터널" if ko else "Tunnel", str(d.get("label") or "-")),), tunnel + "/routes", view)
    if kind == "server_down":
        return Text(f"{name} 서버가 응답하지 않습니다" if ko else f"The {name} server is not responding", str(d.get("host") or ""),
                    (("끊긴 시각" if ko else "Since", moment(d["since"], lang)),), "#/servers", view)
    if kind == "cert":
        left = d.get("days")
        if left is None:
            return Text(f"{name}의 HTTPS 인증서를 발급하지 못했습니다" if ko else f"No HTTPS certificate for {name}",
                        "자동으로 다시 시도합니다." if ko else "It is retried automatically.", (), "#/domains", view)
        body = ("인증서가 만료됐습니다." if left < 0 else f"{left}일 뒤 만료됩니다.") if ko else \
            ("The certificate has expired." if left < 0 else f"It expires in {left} day{'' if left == 1 else 's'}.")
        return Text(f"{name}의 인증서가 갱신되지 않았습니다" if ko else f"The certificate for {name} was not renewed", body, (), "#/domains", view)
    if kind in ("login_new", "login_blocked"):
        facts = [("IP", str(d.get("ip") or "-"))]
        if d.get("country"):
            facts.append(("국가" if ko else "Country", country_name(d["country"], lang)))
        if kind == "login_new":
            facts.append(("기기" if ko else "Device", str(d.get("device") or "-")))
            return Text("처음 보는 곳에서 대시보드에 로그인했습니다" if ko else "Dashboard sign-in from a new place", "", tuple(facts),
                        "#/access/logins", "로그인 기록 보기" if ko else "Open sign-in history")
        return Text("대시보드 로그인에 5번 실패한 IP를 차단했습니다" if ko else "Blocked an IP after 5 failed dashboard sign-ins", "",
                    tuple(facts), "#/access/logins", "로그인 기록 보기" if ko else "Open sign-in history")
    if kind == "bad_token":
        return Text("잘못된 토큰으로 연결을 계속 시도하고 있습니다" if ko else "Repeated connections with a wrong token",
                    f"10분 동안 {d['count']:,}번 거부했습니다." if ko else f"{d['count']:,} refused in 10 minutes.",
                    (("마지막 IP" if ko else "Last IP", str(d.get("ip") or "-")),), "#/notice/refused",
                    "거부된 연결 보기" if ko else "Open refused connections")
    if kind == "visits_up":
        return Text(f"{name} 터널 접속이 평소보다 많습니다" if ko else f"More visits than usual to the {name} tunnel",
                    f"10분 동안 {d['count']:,}번 접속했습니다. 이 시간에는 보통 {d['usual']:,}번입니다." if ko else
                    f"{d['count']:,} visits in 10 minutes. About {d['usual']:,} is usual at this hour.", (), *stats)
    if kind == "traffic_up":
        return Text(f"{name} 터널 전송량이 평소보다 많습니다" if ko else f"More traffic than usual on the {name} tunnel",
                    f"10분 동안 {size(d['count'])}를 보내고 받았습니다. 이 시간에는 보통 {size(d['usual'])}입니다." if ko else
                    f"{size(d['count'])} in 10 minutes. About {size(d['usual'])} is usual at this hour.", (), *stats)
    if kind == "errors":
        return Text(f"{name} 터널에 오류 응답이 많습니다" if ko else f"Many error responses on the {name} tunnel",
                    f"10분 동안 요청 {d['total']:,}번 중 {d['count']:,}번이 5xx 오류였습니다." if ko else
                    f"{d['count']:,} of {d['total']:,} requests in 10 minutes were 5xx errors.", (), tunnel + "/logs", view)
    if kind == "limit":
        period, full = PERIODS[d["period"]][not ko], d["used"] >= d["limit"]
        title = (f"{name} 터널이 {period} 사용량 한도를 {'모두' if full else str(d['percent']) + '%'} 썼습니다" if ko else
                 f"The {name} tunnel has used {'all' if full else str(d['percent']) + '%'} of its {period} limit")
        return Text(title, f"{size(d['used'])} / {size(d['limit'])}" +
                    ((" · 지금 접속할 수 없습니다" if ko else " · Visitors are refused now") if full else ""), (), tunnel + "/access", view)
    if kind == "disk":
        return Text(f"{name or ('서버' if ko else 'The server')}의 디스크가 {d['percent']}% 찼습니다" if ko else
                    f"The disk on {name or 'the server'} is {d['percent']}% full",
                    f"남은 공간 {size(d['free'])}" if ko else f"{size(d['free'])} left", (), "#/servers", view)
    if kind == "restarted":
        label = f"{name} 서버" if name and ko else "터널 서버" if ko else f"The {name} server" if name else "The tunnel server"
        return Text(f"{label}가 {span(d['seconds'], lang)} 동안 꺼져 있었습니다" if ko else f"{label} was off for {span(d['seconds'], lang)}",
                    f"{moment(d['since'], lang)}부터 {moment(d['since'] + d['seconds'], lang)}까지" if ko else
                    f"From {moment(d['since'], lang)} to {moment(d['since'] + d['seconds'], lang)}", (), "#/", view)
    if kind == "update":
        return Text(f"새 버전 {name}이 나왔습니다" if ko else f"Version {name} is available",
                    f"지금 버전 {d.get('current', '')}" if ko else f"You have {d.get('current', '')}", (), "#/", view)
    return Text("시험 알림입니다" if ko else "This is a test alert",
                "이곳으로 알림을 보낼 수 있습니다." if ko else "Alerts can be sent here.", (), "#/notice/channels", view)


def describe_end(kind: str, d: Dict[str, Any], seconds: float, lang: str) -> Text:
    ko, name, for_ = lang == "ko", str(d.get("name") or ""), span(seconds, lang)
    titles = {
        "tunnel_down": (f"{name} 터널이 다시 연결됐습니다", f"The {name} tunnel is back"),
        "service_down": (f"{name}의 서비스가 다시 응답합니다", f"The service behind {name} is back"),
        "server_down": (f"{name} 서버가 다시 응답합니다", f"The {name} server is back"),
        "cert": (f"{name}의 HTTPS 인증서가 정상입니다", f"The certificate for {name} is fine again"),
        "visits_up": (f"{name} 터널 접속이 평소 수준으로 돌아왔습니다", f"Visits to the {name} tunnel are back to normal"),
        "traffic_up": (f"{name} 터널 전송량이 평소 수준으로 돌아왔습니다", f"Traffic on the {name} tunnel is back to normal"),
        "errors": (f"{name} 터널의 오류 응답이 줄었습니다", f"Errors on the {name} tunnel have gone down"),
        "disk": (f"{name or '서버'}의 디스크 공간이 충분해졌습니다", f"{name or 'The server'} has enough disk space again"),
    }
    return Text(titles[kind][not ko], f"{for_} 만에 해결됐습니다." if ko else f"Resolved after {for_}.")


class Note(NamedTuple):
    """보낼 알림 하나. level이 ok면 해결됐다는 알림이다."""
    level: str
    text: Callable[[str], Text]


TAGS = {"bad": ("심각", "Critical"), "warn": ("주의", "Warning"), "info": ("정보", "Info"), "ok": ("해결", "Resolved")}


def headline(note: Note, lang: str) -> str:
    return clean(f"[{TAGS[note.level][lang != 'ko']}] {note.text(lang).title}", 240)


# ===== 보내는 모양 =====
def slack_text(text: str) -> str:
    """<!channel> 같은 부르기와 링크를 만들지 못하게 한다."""
    return clean(text, 600).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def slack_body(notes: List[Note], lang: str, url: str) -> Dict[str, Any]:
    items = []
    for note in notes:
        t = note.text(lang)
        lines = [slack_text(t.body)] if t.body else []
        if url and t.link:
            lines.append(f"<{url}{t.page}|{slack_text(t.link)}>")
        items.append({"color": COLORS[note.level], "fallback": slack_text(headline(note, lang)), "title": slack_text(headline(note, lang)),
                      "text": "\n".join(lines), "mrkdwn_in": [],
                      "fields": [{"title": slack_text(a), "value": slack_text(b), "short": True} for a, b in t.facts]})
    return {"attachments": items, "unfurl_links": False}


def discord_text(text: str, limit: int = 1000) -> str:
    return re.sub(r"([\\*_~`|>\[\]()#<@:-])", r"\\\1", clean(text, limit))[:limit * 2]


def discord_body(notes: List[Note], lang: str, url: str) -> Dict[str, Any]:
    embeds = []
    for note in notes:
        t = note.text(lang)
        lines = [discord_text(t.body, 500)] if t.body else []
        if url and t.link:
            lines.append(f"[{discord_text(t.link)}]({url}{t.page})")
        embeds.append({"title": discord_text(headline(note, lang), 120), "description": "\n".join(lines), "color": int(COLORS[note.level][1:], 16),
                       "fields": [{"name": discord_text(a, 100), "value": discord_text(b, 300) or "-", "inline": True} for a, b in t.facts]})
    return {"username": "Tunneler", "allowed_mentions": {"parse": []}, "embeds": embeds}


def fitting(channel: Dict[str, Any], notes: List[Note]) -> List[Note]:
    """디스코드는 한 메시지가 6,000자를 넘으면 받지 않는다. 넘치는 것은 다음 메시지로 보낸다."""
    def length(note: Note) -> int:
        embed = discord_body([note], channel["lang"], "")["embeds"][0]
        return 400 + len(embed["title"]) + len(embed["description"]) + sum(len(f["name"]) + len(f["value"]) for f in embed["fields"])
    while channel["kind"] == "discord" and len(notes) > 1 and sum(map(length, notes)) > 6000:
        notes = notes[:-1]
    return notes


def mail(notes: List[Note], lang: str, url: str, channel: Dict[str, Any], domain: str) -> EmailMessage:
    ko, plain, parts = lang == "ko", [], []
    for note in notes:
        t, e = note.text(lang), lambda s: html.escape(clean(s, 600))
        plain.append("\n".join([headline(note, lang), *([clean(t.body, 600)] if t.body else []),
                                *(f"{clean(a)}: {clean(b)}" for a, b in t.facts), *([url + t.page] if url and t.link else [])]))
        facts = "".join(f'<tr><td style="color:#5a675f;padding:2px 18px 2px 0">{e(a)}</td><td>{e(b)}</td></tr>' for a, b in t.facts)
        parts.append(
            f'<div style="border:1px solid #d5dbd6;border-top:4px solid {COLORS[note.level]};border-radius:8px;padding:16px 20px;'
            f'margin:0 0 16px;max-width:560px"><b style="font-size:16px">{e(headline(note, lang))}</b>'
            + (f'<p style="margin:6px 0 0">{e(t.body)}</p>' if t.body else "")
            + (f'<table style="margin:12px 0 0;border-collapse:collapse;font-size:14px">{facts}</table>' if facts else "")
            + (f'<p style="margin:16px 0 0"><a href="{html.escape(url + t.page)}" style="display:inline-block;background:#1f6b47;color:#ffffff;'
               f'padding:8px 14px;border-radius:6px;font-weight:600;text-decoration:none">{e(t.link)}</a></p>' if url and t.link else "") + "</div>")
    subject = headline(notes[0], lang)
    if len(notes) > 1:
        subject += f" 외 {len(notes) - 1}건" if ko else f" and {len(notes) - 1} more"
    message = EmailMessage(policy=email.policy.SMTP)
    message["Subject"] = subject
    message["From"] = formataddr(("Tunneler", channel["sender"]))
    message["To"] = ", ".join(channel["to"])
    message["Date"] = formatdate(localtime=True)
    message["Message-ID"] = make_msgid(domain=domain or "tunneler.local")
    message["Auto-Submitted"] = "auto-generated"  # 자동 응답이 되돌아오지 않게 한다
    message.set_content("\n\n".join(plain) + "\n")
    message.add_alternative(
        f'<!doctype html><html lang="{lang}"><body style="margin:0;padding:20px;background:#f3f5f2;color:#18231d;'
        f'font:15px/1.6 -apple-system,\'Segoe UI\',\'Malgun Gothic\',sans-serif"><div style="background:#f3f5f2">'
        + "".join(p.replace('<div style="', '<div style="background:#ffffff;', 1) for p in parts) + "</div></body></html>", subtype="html")
    return message


# ===== 받을 곳 =====
ADDRESS = re.compile(r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}@[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)*")
HOSTNAME = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?")
# 대시보드에 로그인한 사람이 서버를 시켜 아무 주소에나 요청하지 못하게, 슬랙과 디스코드의 웹훅만 받는다
WEBHOOKS = {
    "slack": re.compile(r"https://hooks\.slack(?:-gov)?\.com/(?:services|workflows|triggers)/[A-Za-z0-9/_-]{8,300}"),
    "discord": re.compile(r"https://(?:(?:ptb|canary)\.)?discord(?:app)?\.com/api/(?:v\d{1,2}/)?webhooks/\d{5,25}/[A-Za-z0-9_-]{20,200}"),
}


def read_channel(body: Dict[str, Any], old: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """대시보드에서 보낸 값을 확인한다. 저장해 둔 비밀 값은 비워 두면 그대로 쓴다."""
    def text(key: str, limit: int = 300) -> str:
        return str(body.get(key) or "").strip()[:limit]

    kind = text("kind")
    if kind not in ("slack", "discord", "email"):
        raise AlertError("bad_channel")
    if old and old["kind"] != kind:
        old = None
    name = clean(text("name", 60), 60)
    if not name:
        raise AlertError("bad_channel_name")
    channel: Dict[str, Any] = {"name": name, "kind": kind, "level": body.get("level") if body.get("level") in LEVELS else "info",
                               "lang": "ko" if body.get("lang") == "ko" else "en"}
    if kind != "email":
        url = text("url", 600) or (old or {}).get("url", "")
        if not WEBHOOKS[kind].fullmatch(url):
            raise AlertError("bad_webhook_" + kind)
        return {**channel, "url": url}
    to = [a for a in re.split(r"[\s,;]+", str(body.get("to") or "")[:3000]) if a]
    if not to or len(to) > MAX_RECIPIENTS or not all(ADDRESS.fullmatch(a) for a in to):
        raise AlertError("bad_recipients")
    host, user = text("host").strip("[]"), text("user")
    try:
        host = str(ipaddress.ip_address(host))
    except ValueError:
        if not HOSTNAME.fullmatch(host) or ".." in host:
            raise AlertError("bad_smtp_host") from None
    try:
        port = int(body.get("port") or 587)
    except (TypeError, ValueError):
        port = 0
    if not 1 <= port <= 65535:
        raise AlertError("bad_smtp_host")
    sender = text("sender") or user
    if not ADDRESS.fullmatch(sender):
        raise AlertError("bad_sender")
    password = str(body.get("password") or "")[:500]
    if user and not password and old:
        # 저장된 비밀번호를 다른 서버로 보내 빼내지 못하게, 접속할 곳이 바뀌면 다시 입력받는다
        if (old["host"], old["port"], old["user"]) != (host, port, user):
            raise AlertError("password_again")
        password = old["password"]
    if bool(user) != bool(password):
        raise AlertError("bad_smtp_login")
    return {**channel, "to": to, "host": host, "port": port, "user": user, "password": password, "sender": sender}


def public_channel(key: str, c: Dict[str, Any], status: Dict[str, Any]) -> Dict[str, Any]:
    """대시보드에 보여 줄 값. 웹훅 주소와 비밀번호는 내보내지 않는다."""
    shown = {k: c[k] for k in ("name", "kind", "level", "lang")}
    if c["kind"] == "email":
        shown.update({k: c[k] for k in ("to", "host", "port", "user", "sender")}, has_password=bool(c["password"]))
    else:
        shown["hint"] = f"{urlsplit(c['url']).hostname}/…{c['url'][-4:]}"
    return {"id": key, **shown, "sent_at": status.get("at") or 0, "error": status.get("error") or "", "detail": status.get("detail") or ""}


class Sender:
    """받을 곳마다 모아서 보낸다. 실패하면 시간을 두고 다시 보낸다."""

    def __init__(self, channels: Callable[[], Dict[str, Any]], status: Dict[str, Dict[str, Any]], url: Callable[[], str], domain: str,
                 changed: Callable[[], None], log: Callable[[str], None], pause: float = 3.0):
        self.channels, self.url, self.domain, self.changed, self.log, self.pause = channels, url, domain, changed, log, pause
        self.status = status  # 받을 곳마다 마지막으로 보낸 때와 오류. 파일에 저장된다
        self.waiting: Dict[str, List[Note]] = {}
        self.sent: Dict[str, Deque[float]] = {}
        self.tasks: Dict[str, asyncio.Task] = {}
        self.threads = ThreadPoolExecutor(2, "mail")
        self.base = os.getenv("ALERT_WEBHOOK_BASE", "").rstrip("/")  # 시험할 때만 쓴다

    def put(self, note: Note) -> None:
        for key, channel in self.channels().items():
            if LEVELS[channel["level"]] <= LEVELS[note.level]:
                self.add(key, note)

    def add(self, key: str, note: Note) -> None:
        queue = self.waiting.setdefault(key, [])
        queue.append(note)
        del queue[:-200]
        if key not in self.tasks:
            self.tasks[key] = asyncio.get_running_loop().create_task(self._run(key))

    async def _run(self, key: str) -> None:
        try:
            await asyncio.sleep(self.pause)  # 한꺼번에 생긴 문제를 묶는다
            tries = 0
            while self.waiting.get(key) and key in self.channels():
                sent, now = self.sent.setdefault(key, deque()), time.monotonic()
                while sent and now - sent[0] > 3600:
                    sent.popleft()
                if len(sent) >= HOURLY:
                    await asyncio.sleep(3600 - (now - sent[0]) + 1)
                    continue
                batch = fitting(self.channels()[key], self.waiting[key][:BUNDLE])
                try:
                    await self.send(self.channels()[key], batch)
                except AlertError as exc:
                    self.status[key] = {**self.status.get(key, {}), "error": exc.code, "detail": exc.detail}
                    self.log(f"ALERT to {self.channels().get(key, {}).get('name')} failed: {exc.code} {exc.detail}")
                    self.changed()
                    if exc.final or tries >= len(RETRIES):
                        self.waiting.pop(key, None)
                        return
                    await asyncio.sleep(max(exc.wait, RETRIES[tries]))
                    tries += 1
                    continue
                tries = 0
                sent.append(time.monotonic())
                del self.waiting[key][:len(batch)]
                self.status[key] = {"at": time.time()}
                self.changed()
                await asyncio.sleep(1.0)
        finally:
            self.tasks.pop(key, None)
            if not self.waiting.get(key):
                self.waiting.pop(key, None)

    def drop(self, key: str) -> None:
        self.waiting.pop(key, None)
        self.status.pop(key, None)
        task = self.tasks.get(key)
        if task:
            task.cancel()

    async def stop(self) -> None:
        tasks = list(self.tasks.values())
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        self.threads.shutdown(wait=False)

    async def send(self, channel: Dict[str, Any], notes: List[Note]) -> None:
        lang, url = channel["lang"], self.url()
        if channel["kind"] == "email":
            message = mail(notes, lang, url, channel, self.domain)
            await asyncio.get_running_loop().run_in_executor(self.threads, self._mail, channel, message)
        else:
            make = slack_body if channel["kind"] == "slack" else discord_body
            await self._post(channel["url"], make(notes, lang, url))

    async def _post(self, url: str, body: Dict[str, Any]) -> None:
        target = self.base + urlsplit(url).path if self.base else url
        try:
            async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=20)) as http:
                async with http.post(target, json=body, allow_redirects=False) as r:
                    if r.status < 300:
                        return
                    if r.status == 429:
                        try:
                            wait = float(r.headers.get("Retry-After") or 30)
                        except ValueError:
                            wait = 30.0
                        raise AlertError("too_busy", wait=min(max(wait, 1.0), 900.0))
                    raise AlertError("webhook_refused" if r.status < 500 else "service_error", f"HTTP {r.status}", final=r.status < 500)
        except (aiohttp.ClientError, asyncio.TimeoutError, OSError) as exc:
            raise AlertError("cannot_reach", type(exc).__name__) from None

    def _mail(self, channel: Dict[str, Any], message: EmailMessage) -> None:
        context, name = ssl.create_default_context(), self.domain or "localhost"
        try:
            if channel["port"] == 465:
                server: smtplib.SMTP = smtplib.SMTP_SSL(channel["host"], 465, name, timeout=20, context=context)
            else:
                server = smtplib.SMTP(channel["host"], channel["port"], name, timeout=20)
            with server:
                server.ehlo()
                if channel["port"] != 465:
                    if server.has_extn("starttls"):
                        server.starttls(context=context)
                        server.ehlo()
                    elif channel["user"]:
                        raise AlertError("smtp_no_tls", final=True)  # 비밀번호를 암호화하지 않고 보내지 않는다
                if channel["user"]:
                    server.login(channel["user"], channel["password"])
                server.send_message(message, channel["sender"], channel["to"])
        except ssl.SSLCertVerificationError as exc:
            raise AlertError("smtp_cert", exc.verify_message, final=True) from None
        except smtplib.SMTPAuthenticationError as exc:
            raise AlertError("smtp_login", f"{exc.smtp_code}", final=True) from None
        except smtplib.SMTPNotSupportedError:
            raise AlertError("smtp_login", final=True) from None
        except smtplib.SMTPRecipientsRefused:
            raise AlertError("smtp_recipient", final=True) from None
        except smtplib.SMTPResponseException as exc:
            reply = exc.smtp_error.decode("utf-8", "replace") if isinstance(exc.smtp_error, bytes) else str(exc.smtp_error)
            raise AlertError("smtp_refused", f"{exc.smtp_code} {reply}", final=exc.smtp_code >= 500) from None
        except (smtplib.SMTPException, OSError, UnicodeError) as exc:
            raise AlertError("cannot_reach", type(exc).__name__) from None


# ===== 지켜보기 =====
Found = Dict[Tuple[str, str], Dict[str, Any]]  # (종류, 대상) -> 알림에 쓸 값


class Alerts:
    """문제가 기준만큼 이어지면 한 번 알리고, 사라지면 해결됐다고 알린다."""

    def __init__(self, state: Dict[str, Any], sender: Sender, save: Callable[[Dict[str, Any]], None],
                 leads: Callable[[], bool], tell: Callable[[Dict[str, Any]], None], changed: Callable[[], None],
                 minute: float = 60.0):
        self.state, self.sender, self.save, self.leads, self.tell, self.changed = state, sender, save, leads, tell, changed
        self.minute = minute
        self.open: Dict[Tuple[str, str], Dict[str, Any]] = {}
        self.told: Dict[Tuple[str, str], float] = {}  # 한 번만 알리는 일을 마지막으로 알린 때
        self.since: Dict[Tuple[str, str], float] = {}
        self.clear: Dict[Tuple[str, str], float] = {}
        self.rev = 0
        self.started = time.time()
        # 최근 10분의 접속 수, 전송량, 요청 수, 오류 수. 1분씩 나눠 모은다
        self.buckets: Deque[Tuple[int, Dict[str, List[int]]]] = deque(maxlen=11)
        self.totals: Dict[Tuple[str, str], Tuple[int, ...]] = {}

    def load(self, rows: List[Dict[str, Any]]) -> None:
        for p in rows:
            self._note(p)

    # ----- 규칙 -----
    def rule(self, kind: str) -> Tuple[bool, int]:
        mine, base = (self.state.get("rules") or {}).get(kind) or {}, RULES[kind]
        value = mine.get("value")
        return bool(mine.get("on", base.on)), min(base.high, max(base.low, int(value))) if base.value and isinstance(value, int) else base.value

    def rules(self) -> Dict[str, Dict[str, Any]]:
        return {k: {"on": on, "value": value, "low": RULES[k].low, "high": RULES[k].high, "level": RULES[k].level}
                for k in RULES for on, value in [self.rule(k)]}

    def set_rules(self, body: Any) -> None:
        rules = {}
        for kind, base in RULES.items():
            item = (body or {}).get(kind) or {}
            on, value = self.rule(kind)
            if "on" in item:
                on = bool(item["on"])
            if base.value and "value" in item:
                try:
                    value = int(item["value"])
                except (TypeError, ValueError):
                    raise AlertError("bad_rule_value") from None
                if not base.low <= value <= base.high:
                    raise AlertError("bad_rule_value")
            rules[kind] = {"on": on, **({"value": value} if base.value else {})}
        self.state["rules"] = rules

    # ----- 최근 10분 -----
    def measure(self, totals: Dict[Tuple[str, str], Tuple[int, ...]], now: Optional[float] = None) -> None:
        """(서버, 터널)마다 켜진 뒤의 누적 값을 받아 늘어난 만큼을 지금 1분에 더한다."""
        index = int((now or time.time()) // self.minute)
        if not self.buckets or self.buckets[-1][0] != index:
            self.buckets.append((index, {}))
        bucket = self.buckets[-1][1]
        for key, values in totals.items():
            before = self.totals.get(key)
            if before is None:
                continue
            grown = [v - b if v >= b else v for v, b in zip(values, before)]  # 작아졌으면 그 서버가 다시 시작한 것이다
            if any(grown):
                have = bucket.setdefault(key[1], [0] * len(values))
                for i, n in enumerate(grown):
                    have[i] += n
        self.totals = dict(totals)

    def recent(self, now: Optional[float] = None) -> Dict[str, List[int]]:
        index, result = int((now or time.time()) // self.minute), {}  # type: int, Dict[str, List[int]]
        for at, bucket in self.buckets:
            if index - at >= 10:
                continue
            for sub, values in bucket.items():
                result[sub] = [a + b for a, b in zip(result.get(sub, [0] * len(values)), values)]
        return result

    # ----- 판단 -----
    def look(self, found: Found, gone: Callable[[str, str], bool], unknown: Callable[[str, str], bool],
             now: Optional[float] = None) -> None:
        """found는 지금 보이는 문제. gone이면 대상이 없어졌고, unknown이면 끝났는지 아직 알 수 없다."""
        now = now or time.time()
        leads = self.leads()
        for key in [k for k in self.since if k not in found]:
            del self.since[key]
        for key, data in found.items():
            on, value = self.rule(key[0])
            since = self.since.setdefault(key, now)
            self.clear.pop(key, None)
            if on and leads and key not in self.open and now - since >= (value * self.minute if RULES[key[0]].minutes else 0):
                self.begin(key[0], key[1], {**data, "since": since} if RULES[key[0]].minutes else data, now)
        if not leads:
            self.clear.clear()
            return
        for key in [k for k in self.open if k not in found]:
            if not self.rule(key[0])[0] or gone(*key):
                self.end(key, now, quiet=True)
            elif unknown(*key) or key[0] in WINDOWED and now - self.started < 10 * self.minute:
                continue
            elif now - self.clear.setdefault(key, now) >= self.minute / 2:  # 잠깐 붙었다 다시 끊기는 것을 해결로 보지 않는다
                self.end(key, now)

    def begin(self, kind: str, subject: str, data: Dict[str, Any], now: Optional[float] = None) -> None:
        now = now or time.time()
        event = RULES[kind].event
        problem = {"id": secrets.token_hex(8), "at": now, "ended": now if event else 0, "kind": kind, "subject": subject,
                   "level": RULES[kind].level, "data": data, "quiet": event}
        self._keep(problem)
        self.sender.put(Note(problem["level"], lambda lang: describe(kind, data, lang)))

    def event(self, kind: str, subject: str, data: Dict[str, Any], again: float = 0.0) -> None:
        """한 번 일어나고 끝나는 일. again초 안에는 같은 것을 다시 알리지 않는다."""
        if not self.rule(kind)[0] or not self.leads():
            return
        if again and time.time() - self.told.get((kind, subject), 0) < again:
            return
        self.begin(kind, subject, data)

    def end(self, key: Tuple[str, str], now: float, quiet: bool = False) -> None:
        problem = {**self.open[key], "ended": now, "quiet": quiet}
        self._keep(problem)
        self.clear.pop(key, None)
        if not quiet:
            kind, data, seconds = key[0], problem["data"], now - float(problem["data"].get("since") or problem["at"])
            note = Note("ok", lambda lang: describe_end(kind, data, seconds, lang))
            for cid, channel in self.sender.channels().items():  # 문제를 알린 곳에만 보낸다
                if LEVELS[channel["level"]] <= LEVELS[problem["level"]]:
                    self.sender.add(cid, note)

    def _note(self, p: Dict[str, Any]) -> None:
        key = (p["kind"], p["subject"])
        if p["ended"]:
            self.told[key] = max(self.told.get(key, 0), p["at"])
            if (self.open.get(key) or {}).get("id") == p["id"]:
                del self.open[key]
        else:
            self.open[key] = p
        if len(self.told) > 20000:
            for old in sorted(self.told, key=self.told.get)[:5000]:
                del self.told[old]

    def _keep(self, problem: Dict[str, Any], tell: bool = True) -> None:
        self._note(problem)
        self.save(problem)
        self.rev += 1
        if tell:
            self.tell(problem)
        self.changed()

    def hear(self, problem: Any) -> None:
        """대표 서버가 알려 온 문제"""
        if isinstance(problem, dict) and problem.get("kind") in RULES and isinstance(problem.get("data"), dict):
            self._keep({"id": str(problem["id"])[:32], "at": float(problem["at"]), "ended": float(problem["ended"]), "kind": problem["kind"],
                        "subject": str(problem["subject"])[:300], "level": RULES[problem["kind"]].level, "data": problem["data"],
                        "quiet": bool(problem.get("quiet"))}, tell=False)

    # ----- 대시보드 -----
    def shown(self, p: Dict[str, Any]) -> Dict[str, Any]:
        item = {"id": p["id"], "at": p["at"], "level": p["level"], "kind": p["kind"]}
        for lang in ("ko", "en"):
            try:
                t = describe(p["kind"], p["data"], lang)
            except (KeyError, TypeError, ValueError):
                t = Text(p["kind"])
            facts = " · ".join(b for _, b in t.facts) if not t.body else ""
            item[lang] = {"title": t.title, "body": t.body or facts}
            item["page"] = t.page
        if p["ended"] and not p["quiet"]:
            item["took"] = {lang: span(p["ended"] - float(p["data"].get("since") or p["at"]), lang) for lang in ("ko", "en")}
        return item

    def channels(self) -> Dict[str, Any]:
        return self.state.setdefault("channels", {})

    def snapshot(self) -> Dict[str, Any]:
        return {"rev": self.rev, "rules": self.rules(),
                "open": [self.shown(p) for p in sorted(self.open.values(), key=lambda p: p["at"], reverse=True)[:200]],
                "channels": [public_channel(k, c, self.sender.status.get(k, {})) for k, c in self.channels().items()]}


# ===== 평소와 비교 =====
def unusual(recent: int, usual: Optional[float], times: int, least: int) -> bool:
    return usual is not None and recent >= least and recent > usual * times


def usual_of(days: List[int]) -> Optional[float]:
    """지난 날들의 같은 시간대 값으로 본 평소의 10분. 많았던 날 절반의 평균을 써서, 가끔 몰리는 날 때문에 울리지 않게 한다."""
    if len(days) < 3:
        return None
    top = sorted(days, reverse=True)[:(len(days) + 1) // 2]
    return sum(top) / len(top) / 6


class AliveFile:
    """꺼져 있던 시간과, 꺼지기 전에 연결되어 있던 터널을 알기 위한 파일"""

    def __init__(self, path: str):
        self.path, self.saved = path, None  # type: str, Optional[Set[str]]
        self.last, self.up = 0.0, set()  # type: float, Set[str]
        try:
            self.last = os.stat(path).st_mtime
            with open(path, encoding="utf-8") as f:
                self.up = {str(s) for s in json.load(f)}
        except (OSError, ValueError, TypeError):
            pass

    def touch(self, up: Set[str]) -> None:
        try:
            if up == self.saved and os.path.exists(self.path):
                os.utime(self.path)
                return
            tmp = self.path + ".tmp"
            with open(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w", encoding="utf-8") as f:
                json.dump(sorted(up), f)
            os.replace(tmp, self.path)
            self.saved = set(up)
        except OSError:
            pass


def certificate_days(host: str, address: Tuple[str, int]) -> Optional[int]:
    """이 서버가 host에 내주는 인증서가 며칠 남았는지. 만료됐으면 음수, 알 수 없으면 None."""
    context = ssl.create_default_context()
    try:
        with socket.create_connection(address, 5) as raw, context.wrap_socket(raw, server_hostname=host) as tls:
            until = ssl.cert_time_to_seconds(tls.getpeercert()["notAfter"])
        return int((until - time.time()) // 86400)
    except ssl.SSLCertVerificationError as exc:
        return -1 if exc.verify_code == 10 else None  # 10: 만료됨
    except (OSError, ValueError, KeyError):
        return None
