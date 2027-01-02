# -*- coding: utf-8 -*-
"""Tunneler.exe: 토큰을 붙여 넣고 연결 상태를 보는 창. 연결은 서비스가 맡으므로 창을 닫아도 된다."""
from __future__ import annotations

import contextlib
import ctypes
import os
import sys
import threading
import tkinter as tk
import webbrowser
from tkinter import messagebox, ttk

import win32service

import manage
import selfupdate as update

KO = manage.korean()
CHECK_SECONDS = 24 * 3600
GREEN, AMBER, RED, GRAY, MUTED = "#1f6b47", "#b87c23", "#b3352c", "#98a69e", "#5a675f"


def L(ko: str, en: str) -> str:
    return ko if KO else en


REFUSED = L("서버가 이 토큰을 거부했습니다. 대시보드에서 토큰을 다시 복사하세요.", "The server refused this token. Copy it again from the dashboard.")
FULL = L("이 터널에 연결할 수 있는 컴퓨터 수를 넘었습니다.", "This tunnel already has as many computers as it allows.")


class App:
    def __init__(self, root: tk.Tk):
        self.root, self.editing, self.busy, self.shape = root, False, False, None
        root.title("Tunneler")
        root.resizable(False, False)
        with contextlib.suppress(tk.TclError):
            root.iconbitmap(os.path.join(getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__))), "tunneler.ico"))
        family = "Malgun Gothic" if KO else "Segoe UI"
        style = ttk.Style()
        style.configure(".", font=(family, 10))
        style.configure("Title.TLabel", font=(family, 15, "bold"))
        style.configure("Muted.TLabel", foreground=MUTED)
        style.configure("Error.TLabel", foreground=RED)
        self.unit = root.winfo_fpixels("1i") / 96
        self.box = ttk.Frame(root, padding=self.px(24))
        self.box.grid(sticky="nsew")
        ttk.Separator(root).grid(sticky="ew")
        self.foot = ttk.Frame(root, padding=(self.px(24), self.px(10)))
        self.foot.grid(sticky="ew")
        style.configure("Good.TLabel", foreground=GREEN, font=(family, 10, "bold"))
        style.configure("New.TLabel", font=(family, 10, "bold"))
        self.version, self.newest, self.percent, self.foot_shape = update.current(), "", 0, None
        self.updating, self.failed = "", ""  # 받는 중이면 "download" 또는 "install", 실패했으면 그 이유
        if update.unfinished():
            self.newest, self.failed = update.unfinished(), "install"
        update.clean()
        self.look()
        self.tick()

    def px(self, size: int) -> int:
        return round(size * self.unit)

    # ----- 그리기 -----
    def label(self, text: str, style: str = "TLabel", gap: int = 0) -> ttk.Label:
        item = ttk.Label(self.box, text=text, style=style, wraplength=self.px(470), justify="left")
        item.grid(sticky="w", pady=(self.px(gap), 0))
        return item

    def buttons(self, *items) -> None:
        row = ttk.Frame(self.box)
        row.grid(sticky="e", pady=(self.px(18), 0))  # 주 버튼을 맨 오른쪽에 둔다
        for text, command in items:
            button = ttk.Button(row, text=text, command=command, state="disabled" if self.busy else "normal")
            button.pack(side="left", padx=(self.px(8), 0), ipadx=self.px(6), ipady=self.px(2))

    def draw(self, shape) -> None:
        """보여 줄 내용이 달라졌을 때만 다시 그린다 (입력 중인 내용을 지우지 않는다)."""
        if shape == self.shape:
            return
        self.shape = shape
        for child in self.box.winfo_children():
            child.destroy()
        ttk.Frame(self.box, width=self.px(470)).grid()
        if shape[0] == "form":
            self.draw_form()
        else:
            self.draw_status(*shape[1:])

    def draw_form(self) -> None:
        self.label(L("이 컴퓨터 연결하기", "Connect this computer"), "Title.TLabel")
        self.label(L("대시보드에서 터널을 만들고 토큰을 복사해 붙여 넣으세요.", "Create a tunnel in the dashboard, copy its token and paste it here."), "Muted.TLabel", 4)
        self.label(L("터널 토큰", "Tunnel token"), gap=18)
        entry = ttk.Entry(self.box, show="•")
        entry.grid(sticky="ew", pady=(self.px(4), 0), ipady=self.px(3))
        error = self.label("", "Error.TLabel", 6)

        def submit(_event=None) -> None:
            try:
                token = manage.read_token(entry.get())
            except manage.BadToken:
                error["text"] = L("토큰이 올바르지 않습니다. 전체를 복사했는지 확인하세요.", "This is not a valid token. Check that you copied all of it.")
                return
            self.editing = False
            self.work(lambda: manage.connect(token))

        entry.bind("<Return>", submit)
        if self.editing:
            self.buttons((L("취소", "Cancel"), self.cancel), (L("연결", "Connect"), submit))
        else:
            self.buttons((L("연결", "Connect"), submit))
        entry.focus_set()

    def draw_status(self, kind: str, name: str, detail: str, _busy: bool) -> None:
        color, title = {
            "on": (GREEN, L("연결됨", "Connected")), "wait": (AMBER, L("연결하는 중…", "Connecting…")),
            "bad": (RED, L("연결하지 못했습니다", "Could not connect")), "off": (GRAY, L("중지됨", "Stopped")),
        }[kind]
        row = ttk.Frame(self.box)
        row.grid(sticky="w")
        size = self.px(14)
        dot = tk.Canvas(row, width=size, height=size, highlightthickness=0, background=ttk.Style().lookup("TFrame", "background") or "SystemButtonFace")
        dot.create_oval(1, 1, size - 2, size - 2, fill=color, outline=color)
        dot.pack(side="left", padx=(0, self.px(10)))
        ttk.Label(row, text=title, style="Title.TLabel").pack(side="left")
        if name:
            self.label(L(f"터널: {name}", f"Tunnel: {name}"), gap=8)
        if detail:
            self.label(detail, "Error.TLabel" if kind == "bad" else "Muted.TLabel", 6)
        if kind == "on":
            self.label(L("공개할 주소와 포트는 대시보드에서 등록합니다. 이 창은 닫아도 됩니다.", "Add addresses and ports in the dashboard. You can close this window."), "Muted.TLabel", 6)
        toggle = (L("시작", "Start"), lambda: self.work(self.turn_on)) if kind == "off" else (L("중지", "Stop"), lambda: self.work(self.turn_off))
        self.buttons((L("로그", "Log"), self.open_log), toggle, (L("토큰 바꾸기", "Change token"), self.edit), (L("대시보드 열기", "Open dashboard"), self.dashboard))

    # ----- 동작 -----
    def work(self, job) -> None:
        """서비스를 켜고 끄는 동안 창이 멈추지 않게 한다."""
        self.busy = True
        failure = []

        def run() -> None:
            try:
                job()
            except Exception as exc:  # 이유를 창에 보여 준다
                where, why = getattr(exc, "funcname", ""), str(getattr(exc, "strerror", "") or exc)
                failure.append(f"{why} ({where})" if where else why)

        thread = threading.Thread(target=run, daemon=True)
        thread.start()

        def check() -> None:
            if thread.is_alive():
                self.root.after(100, check)
                return
            self.busy = False
            self.refresh()
            if failure:
                messagebox.showerror("Tunneler", L("작업을 마치지 못했습니다.", "That did not work.") + "\n\n" + failure[0])
        check()
        self.refresh()

    @staticmethod
    def turn_on() -> None:
        manage.register()
        manage.start()

    @staticmethod
    def turn_off() -> None:
        manage.set_start(False)
        manage.stop()

    def edit(self) -> None:
        self.editing = True
        self.refresh()

    def cancel(self) -> None:
        self.editing = False
        self.refresh()

    @staticmethod
    def dashboard() -> None:
        address = manage.server_of(manage.saved_token())
        if address:
            webbrowser.open(address)

    @staticmethod
    def open_log() -> None:
        if os.path.exists(manage.LOG_FILE):
            os.startfile(manage.LOG_FILE)

    # ----- 업데이트 -----
    def look(self) -> None:
        """창을 연 동안 하루에 한 번 새 버전이 있는지 본다. 확인하지 못하면 버전만 보여 준다."""
        def run() -> None:
            with contextlib.suppress(update.UpdateError):
                found = update.latest()
                if not self.updating:
                    self.newest = found
        if update.parse(self.version) and not self.updating:
            threading.Thread(target=run, daemon=True).start()
        self.root.after(CHECK_SECONDS * 1000, self.look)

    def start_update(self) -> None:
        self.updating, self.failed, self.percent, version = "download", "", 0, self.newest

        def run() -> None:
            try:
                path = update.download(version, lambda percent: setattr(self, "percent", percent))
                self.updating = "install"
                update.launch(path).wait()  # 잘되면 기다리는 동안 이 창이 닫힌다
                self.failed, self.updating = "install", ""
            except update.UpdateError as exc:
                self.failed, self.updating = str(exc), ""
            except OSError:
                self.failed, self.updating = "install", ""
        threading.Thread(target=run, daemon=True).start()
        self.draw_foot()

    def draw_foot(self) -> None:
        if self.updating == "download" and self.foot_shape == "download":
            self.bar["value"], self.share["text"] = self.percent, f"{self.percent}%"
            return
        newer = update.newer(self.newest, self.version)
        shape = self.updating or (self.failed, self.newest, newer)
        if shape == self.foot_shape:
            return
        self.foot_shape = shape
        for child in self.foot.winfo_children():
            child.destroy()
        ttk.Frame(self.foot, height=self.px(34)).pack(side="left")  # 버튼이 없어도 높이를 그대로 둔다

        def text(words: str, style: str = "Muted.TLabel") -> None:
            ttk.Label(self.foot, text=words, style=style).pack(side="left", padx=(0, self.px(8)))

        def action(words: str) -> None:
            ttk.Button(self.foot, text=words, command=self.start_update).pack(side="right", ipadx=self.px(6), ipady=self.px(2))

        if self.updating == "download":
            text(L(f"{self.newest} 내려받는 중", f"Downloading {self.newest}"))
            self.share = ttk.Label(self.foot, text="0%", style="Muted.TLabel", width=5, anchor="e")
            self.share.pack(side="right")
            self.bar = ttk.Progressbar(self.foot, maximum=100)
            self.bar.pack(side="left", fill="x", expand=True)
        elif self.updating:
            text(L(f"{self.newest} 설치하는 중. 창이 다시 열립니다.", f"Installing {self.newest}. This window will reopen."))
        elif self.failed:
            action(L("다시 시도", "Try again"))
            text({"network": L("내려받지 못했습니다. 인터넷 연결을 확인하세요.", "Could not download it. Check your internet connection."),
                  "checksum": L("받은 파일이 공개된 파일과 달라 설치하지 않았습니다.", "The file did not match the published one, so it was not installed."),
                  "install": L("새 버전을 설치하지 못했습니다.", "Could not install the new version.")}[self.failed], "Error.TLabel")
        else:
            if newer:
                action(L("업데이트", "Update"))
            text(L(f"버전 {self.version}", f"Version {self.version}"))
            if newer:
                text(L(f"새 버전 {self.newest}", f"New version {self.newest}"), "New.TLabel")
            elif self.newest:
                text(L("최신 버전", "Up to date"), "Good.TLabel")

    # ----- 상태 -----
    def refresh(self) -> None:
        if self.editing or (not self.busy and not manage.saved_token()):
            self.draw(("form", self.editing))
            return
        running = None if self.busy else manage.state()  # 작업하는 스레드와 동시에 서비스 관리자를 부르지 않는다
        now = manage.status()
        name, error = now.get("name") or "", now.get("error") or ""
        if self.busy:
            view = ("wait", name, "")
        elif running in (None, win32service.SERVICE_STOPPED):
            view = ("off", name, "")
        elif now.get("links"):
            view = ("on", name, "")
        elif now.get("refused"):
            view = ("bad", "", FULL if now["refused"] == "too_many_replicas" else REFUSED)
        else:
            view = ("wait", name, error)
        self.draw(("status", *view, self.busy))

    def tick(self) -> None:
        if not self.busy:
            self.refresh()
        self.draw_foot()
        self.root.after(200 if self.updating else 1000, self.tick)


def main() -> None:
    with contextlib.suppress(AttributeError, OSError):
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    root = tk.Tk()
    App(root)
    root.mainloop()


if __name__ == "__main__":
    main()
