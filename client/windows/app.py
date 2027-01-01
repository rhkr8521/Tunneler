# -*- coding: utf-8 -*-
"""Tunneler.exe: 토큰을 붙여 넣고 연결 상태를 보는 창. 연결은 서비스가 맡으므로 창을 닫아도 된다."""
from __future__ import annotations

import contextlib
import ctypes
import os
import re
import sys
import threading
import tkinter as tk
import webbrowser
from tkinter import messagebox, ttk

import win32service

import manage

KO = manage.korean()
GREEN, AMBER, RED, GRAY, MUTED = "#1f6b47", "#b87c23", "#b3352c", "#98a69e", "#5a675f"


def L(ko: str, en: str) -> str:
    return ko if KO else en


REFUSED = L("서버가 이 토큰을 거부했습니다. 대시보드에서 토큰을 다시 복사하세요.", "The server refused this token. Copy it again from the dashboard.")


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
        elif error.startswith("[ERR]"):
            view = ("bad", "", REFUSED if "(unauthorized)" in error else re.sub(r"^\[ERR\] ", "", error))
        else:
            view = ("wait", name, error)
        self.draw(("status", *view, self.busy))

    def tick(self) -> None:
        if not self.busy:
            self.refresh()
        self.root.after(1000, self.tick)


def main() -> None:
    with contextlib.suppress(AttributeError, OSError):
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    root = tk.Tk()
    App(root)
    root.mainloop()


if __name__ == "__main__":
    main()
