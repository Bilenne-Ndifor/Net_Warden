"""Desktop agent: tray icon + always-on-top permission pop-ups.

Runs on the main thread (Tk requires it). The tray icon (pystray) runs on its own thread and
hands work to the Tk thread through a queue. Both are optional: without Tk there are no pop-ups
(requests still appear in the NetWarden window and as tray notifications); without pystray there
is no tray icon.
"""
from __future__ import annotations

import logging
import threading
import time
from collections import deque

log = logging.getLogger("netwarden")

BG, PANEL, LINE, TEXT, MUTED = "#111821", "#16202b", "#2a3949", "#e6edf3", "#8a99ab"
DOWN, UP, OK, BAD = "#38bdf8", "#f5a524", "#34d399", "#f87171"
AV_COLORS = ["#38bdf8", "#f5a524", "#34d399", "#a78bfa", "#f472b6", "#60a5fa", "#fb923c", "#4ade80"]
MODE_NAMES = {"off": "Normal", "ask": "Ask before connecting", "allowlist": "Only allowed apps"}


def _initials(name):
    w = [x for x in name.replace(".exe", "").replace("-", " ").replace("_", " ").split() if x]
    return ((w[0][0] if w else "?") + (w[1][0] if len(w) > 1 else "")).upper()


def _work_area():
    """Desktop rectangle without the taskbar (Windows); falls back to the screen size."""
    try:
        import ctypes
        from ctypes import wintypes
        r = wintypes.RECT()
        if ctypes.windll.user32.SystemParametersInfoW(0x30, 0, ctypes.byref(r), 0):
            return r.left, r.top, r.right, r.bottom
    except Exception:
        pass
    return None


class Agent:
    def __init__(self, engine, open_ui, quit_app):
        self.engine = engine
        self.open_ui = open_ui
        self.quit_app = quit_app
        self.calls = deque()          # work for the Tk thread
        self.root = None
        self.tk = None
        self.popup = None
        self.popup_ids: list[str] = []
        self.icon = None
        self.icon_state = None
        self.notified: set[str] = set()
        self.tray_error = None
        self.tk_error = None
        self.tpopup = None            # watchlist warning window
        self.hpopup = None            # "stop and ask" window for a held site
        self.hpopup_id = None
        self._clip_last = None

    # ------------------------------------------------------------------ main loop
    def run(self, stopped: threading.Event):
        self._start_tray()
        try:
            try:
                import ctypes
                ctypes.windll.shcore.SetProcessDpiAwareness(1)
            except Exception:
                pass
            import tkinter as tk
            self.tk = tk
            self.root = tk.Tk()
            self.root.withdraw()
            self.root.title("NetWarden")
        except Exception as e:  # noqa: BLE001
            self.tk_error = str(e)
            log.warning("No pop-ups (tkinter unavailable): %s", e)
            self.root = None
        if self.root is not None:
            def loop():
                if stopped.is_set():
                    self.root.quit()
                    return
                self._tick()
                self.root.after(600, loop)
            self.root.after(300, loop)
            self.root.mainloop()
            try:
                self.root.destroy()
            except Exception:
                pass
        else:
            while not stopped.wait(0.8):
                self._tick()
        if self.icon:
            try:
                self.icon.stop()
            except Exception:
                pass

    def _tick(self):
        while self.calls:
            try:
                self.calls.popleft()()
            except Exception:
                log.exception("agent call failed")
        gaming = getattr(self.engine, "gaming", None)
        if gaming is not None and gaming.active:
            self._gaming_quiet(gaming)
            return
        try:
            self._update_tray()
            self._prompts()
        except Exception:
            log.exception("agent tick failed")
        try:
            self._clipboard()
            self._threat_alerts()
            self._holds()
            self._activity_alerts()
        except Exception:
            log.exception("watchlist alert failed")
        ended = getattr(self.engine, "gaming_ended", None)
        if ended:
            self.engine.gaming_ended = None
            n = len(ended.get("held", []))
            if n and self.icon:
                try:
                    self.icon.notify(f"{n} notification(s) were held while you played. Open NetWarden to see them.",
                                     "NetWarden: gaming mode ended")
                except Exception:
                    pass

    def _gaming_quiet(self, gaming):
        """Gaming mode: no pop-ups. Close any that are open, and collect what would have popped up."""
        try:
            self._update_tray()
        except Exception:
            pass
        for attr in ("popup", "tpopup", "hpopup", "apopup"):
            w = getattr(self, attr, None)
            if w is not None:
                try:
                    w.destroy()
                except Exception:
                    pass
                setattr(self, attr, None)
        self.popup_ids = []
        self.hpopup_id = None
        th = getattr(self.engine, "threats", None)
        if th is not None:
            for h in th.take_alerts():
                gaming.hold("watchlist", f"{h.get('app') or 'An app'} opened {h['what']} ({h['category_name']})")
        wd = getattr(self.engine, "watchdog", None)
        if wd is not None:
            for f in wd.take_alerts():
                gaming.hold("activity", f["title"])
        ld = self.engine.lockdown
        for p in (ld.pending_list() if ld.mode == "ask" else []):
            if p["id"] not in self.notified:
                self.notified.add(p["id"])
                gaming.hold("permission", f"{p['app_name']} wants to connect (blocked until you decide)")

    # ------------------------------------------------------------------ unusual activity
    def _activity_alerts(self):
        wd = getattr(self.engine, "watchdog", None)
        if wd is None or not wd.alerts:
            return
        flags = wd.take_alerts()
        f = next((x for x in flags if x["remote"]), flags[-1])   # remote-initiated ones first
        if self.root is None:
            if self.icon:
                try:
                    self.icon.notify(f["detail"], f["title"][:63])
                except Exception:
                    pass
            return
        if getattr(self, "apopup", None) is not None:
            try:
                self.apopup.destroy()
            except Exception:
                pass
        tk = self.tk
        P = self._palette()
        F = P["font"]
        w = tk.Toplevel(self.root)
        self.apopup = w
        w.overrideredirect(True)
        w.attributes("-topmost", True)
        color = "#7a1010" if f["remote"] else "#7a5a00"
        w.configure(bg=color)
        outer = tk.Frame(w, bg=P["bg"])
        outer.pack(fill="both", expand=True, padx=2, pady=2)
        bar = tk.Frame(outer, bg=color)
        bar.pack(fill="x")
        tk.Label(bar, text=" NetWarden - " + ("Activity from outside this PC" if f["remote"] else "Unusual activity"),
                 fg="#ffffff", bg=color, font=(F, 9, "bold")).pack(side="left", pady=3)

        def close():
            try:
                w.destroy()
            except Exception:
                pass
            if self.apopup is w:
                self.apopup = None
        x = tk.Label(bar, text=" x ", fg="#ffffff", bg=color, font=(F, 9, "bold"), cursor="hand2")
        x.pack(side="right")
        x.bind("<Button-1>", lambda e: close())
        body = tk.Frame(outer, bg=P["bg"], padx=14, pady=10)
        body.pack(fill="both", expand=True)
        tk.Label(body, text=f["title"], fg=P["text"], bg=P["bg"], font=(F, 10, "bold"), anchor="w",
                 wraplength=400, justify="left").pack(fill="x")
        tk.Label(body, text=f["detail"], fg=P["muted"], bg=P["bg"], font=(F, 8), anchor="w", wraplength=400,
                 justify="left").pack(fill="x", pady=(4, 8))
        if len(flags) > 1:
            tk.Label(body, text=f"+ {len(flags) - 1} more in NetWarden > Pro > Alerts", fg=P["muted"], bg=P["bg"],
                     font=(F, 8), anchor="w").pack(fill="x")
        btns = tk.Frame(body, bg=P["bg"])
        btns.pack(fill="x")

        def ignore():
            try:
                self.engine.watchdog.ignore((f.get("exe") or "").split("\\")[-1] or f.get("app"))
            except Exception:
                pass
            close()
        tk.Button(btns, text="Open NetWarden", bg=P["face"], fg=P["text"], relief="raised" if P["classic"] else "flat",
                  bd=2 if P["classic"] else 0, padx=10, font=(F, 9), command=lambda: (self.open_ui(), close())).pack(side="left")
        if f.get("app") and f["kind"] != "remote":
            tk.Button(btns, text="Ignore this app", bg=P["face"], fg=P["text"], relief="raised" if P["classic"] else "flat",
                      bd=2 if P["classic"] else 0, padx=10, font=(F, 9), command=ignore).pack(side="left", padx=8)
        tk.Button(btns, text="OK", bg=P["face"], fg=P["text"], relief="raised" if P["classic"] else "flat",
                  bd=2 if P["classic"] else 0, padx=14, font=(F, 9), command=close).pack(side="right")
        w.update_idletasks()
        width = max(420, w.winfo_reqwidth())
        height = w.winfo_reqheight()
        area = _work_area()
        x0 = (area[2] if area else w.winfo_screenwidth()) - width - 16
        y0 = (area[3] if area else w.winfo_screenheight() - 48) - height - 16
        w.geometry(f"{width}x{height}+{x0}+{y0}")
        w.after(30000, close)

    # ------------------------------------------------------------------ held sites: Continue or Leave
    def _holds(self):
        th = getattr(self.engine, "threats", None)
        if th is None:
            return
        pending = th.pending()
        ids = {h["id"] for h in pending}
        if self.hpopup is not None and self.hpopup_id not in ids:
            self._close_hold()          # answered in the main window
        if not pending or self.hpopup is not None:
            return
        if self.root is None:
            h = pending[0]
            if self.icon and h["id"] not in self.notified:
                self.notified.add(h["id"])
                try:
                    self.icon.notify(f"{h['what']} is a known {h['category_name'].lower()} site. It's on hold: "
                                     f"open NetWarden to continue or leave.", "NetWarden: dangerous site stopped")
                except Exception:
                    pass
            return
        self._show_hold(pending[0], len(pending) - 1)

    def _close_hold(self):
        if self.hpopup is not None:
            try:
                self.hpopup.destroy()
            except Exception:
                pass
        self.hpopup = None
        self.hpopup_id = None

    def _show_hold(self, h, more):
        tk = self.tk
        P = self._palette()
        classic = P["classic"]
        F = P["font"]
        w = tk.Toplevel(self.root)
        self.hpopup, self.hpopup_id = w, h["id"]
        w.overrideredirect(True)
        w.attributes("-topmost", True)
        w.configure(bg="#7a1010")
        outer = tk.Frame(w, bg=P["bg"], bd=2 if classic else 0, relief="raised" if classic else "flat")
        outer.pack(fill="both", expand=True, padx=2, pady=2)
        bar = tk.Frame(outer, bg="#7a1010")
        bar.pack(fill="x")
        tk.Label(bar, text=" NetWarden - Dangerous site stopped", fg="#ffffff", bg="#7a1010",
                 font=(F, 10, "bold")).pack(side="left", pady=4)
        if more:
            tk.Label(bar, text=f"{more} more waiting ", fg="#ffd4d4", bg="#7a1010", font=(F, 8)).pack(side="right")
        body = tk.Frame(outer, bg=P["bg"], padx=16, pady=12)
        body.pack(fill="both", expand=True)
        row = tk.Frame(body, bg=P["bg"])
        row.pack(fill="x")
        tk.Label(row, text="⛔", fg="#d02020", bg=P["bg"], font=(F, 26)).pack(side="left", padx=(0, 12))
        info = tk.Frame(row, bg=P["bg"])
        info.pack(side="left", fill="x", expand=True)
        who = h.get("app") or "An app on this PC"
        what = h["what"] if len(h["what"]) < 60 else h["what"][:57] + "…"
        tk.Label(info, text=f"{who} is trying to open", fg=P["text"], bg=P["bg"], font=(F, 9), anchor="w").pack(fill="x")
        tk.Label(info, text=what, fg=P["text"], bg=P["bg"], font=(F, 13, "bold"), anchor="w").pack(fill="x")
        listed = ("It's on your watchlist." if h["category"] == "custom" else
                  f"It's listed as {h['category_name'].lower()} by {h['source']}.")
        tk.Label(body, text=listed, fg=P["warn"], bg=P["bg"], font=(F, 9, "bold"), anchor="w",
                 wraplength=420, justify="left").pack(fill="x", pady=(10, 0))
        tk.Label(body, text="NetWarden is holding the connection. Nothing loads until you choose. "
                            "Sites like this steal passwords, card details or install malware.",
                 fg=P["muted"], bg=P["bg"], font=(F, 8), anchor="w", wraplength=420, justify="left").pack(fill="x", pady=(2, 8))
        remember = tk.BooleanVar(value=False)
        tk.Checkbutton(body, text="Remember my choice for this site", variable=remember, anchor="w", fg=P["text"],
                       bg=P["bg"], selectcolor=P["panel"], activebackground=P["bg"], activeforeground=P["text"],
                       font=(F, 8), highlightthickness=0).pack(fill="x", pady=(0, 8))
        btns = tk.Frame(body, bg=P["bg"])
        btns.pack(fill="x")

        def answer(action):
            def f():
                try:
                    self.engine.threats.decide(h["id"], action, remember.get())
                except KeyError:
                    pass
                except Exception as e:  # noqa: BLE001
                    log.warning("hold decision failed: %s", e)
                self._close_hold()
            return f
        if classic:
            tk.Button(btns, text="Leave site (recommended)", bg=P["face"], fg=P["text"], relief="raised", bd=2,
                      font=(F, 9, "bold"), padx=10, command=answer("leave")).pack(side="left")
            tk.Button(btns, text="Continue anyway", bg=P["face"], fg="#a00000" if P["text"] == "#000000" else "#ff8080",
                      relief="raised", bd=2, font=(F, 9), padx=10, command=answer("continue")).pack(side="right")
        else:
            tk.Button(btns, text="Leave site (recommended)", bg="#0e3a52", fg="#d5f0ff", relief="flat", bd=0, padx=16,
                      pady=7, font=("Segoe UI Semibold", 10), cursor="hand2", command=answer("leave")).pack(side="left")
            tk.Button(btns, text="Continue anyway", bg=P["panel"], fg="#ffb4b4", relief="flat", bd=0, padx=14, pady=7,
                      font=("Segoe UI", 10), cursor="hand2", command=answer("continue")).pack(side="right")
        w.update_idletasks()
        width = max(460, w.winfo_reqwidth())
        height = w.winfo_reqheight()
        x0 = (w.winfo_screenwidth() - width) // 2
        y0 = max(40, (w.winfo_screenheight() - height) // 3)
        w.geometry(f"{width}x{height}+{x0}+{y0}")
        try:
            w.focus_force()
        except Exception:
            pass
        try:
            import winsound
            winsound.MessageBeep(0x10)
        except Exception:
            pass

    # ------------------------------------------------------------------ watchlist warnings
    def _clipboard(self):
        th = getattr(self.engine, "threats", None)
        if th is None or self.root is None or not self.engine.settings.get("threat_check_clipboard", True):
            return
        try:
            text = self.root.clipboard_get()
        except Exception:
            return  # empty, or not text
        if text == self._clip_last:
            return
        self._clip_last = text
        th.check_text(text, "clipboard")

    def _threat_alerts(self):
        th = getattr(self.engine, "threats", None)
        if th is None or not th.alerts:
            return
        hits = th.take_alerts()
        if self.root is None:
            if self.icon:
                h = hits[-1]
                try:
                    self.icon.notify(f"{h['what']} is listed as {h['category_name'].lower()} ({h['source']}).",
                                     "NetWarden: dangerous site" + (" blocked" if h["blocked"] else ""))
                except Exception:
                    pass
            return
        if self.tpopup is not None:
            try:
                self.tpopup.destroy()
            except Exception:
                pass
        self._show_threat(hits[-1], len(hits) - 1)

    def _show_threat(self, h, more):
        tk = self.tk
        P = self._palette()
        classic = P["classic"]
        F = P["font"]
        w = tk.Toplevel(self.root)
        self.tpopup = w
        w.overrideredirect(True)
        w.attributes("-topmost", True)
        w.configure(bg=P["frame"])
        outer = tk.Frame(w, bg=P["bg"], bd=2 if classic else 0, relief="raised" if classic else "flat")
        outer.pack(fill="both", expand=True, padx=0 if classic else 1, pady=0 if classic else 1)
        red = "#7a1010" if classic else "#3a1416"
        bar = tk.Frame(outer, bg=red)
        bar.pack(fill="x", padx=2 if classic else 0, pady=2 if classic else 0)
        title = "Dangerous site blocked" if h["blocked"] else "Warning: dangerous site"
        tk.Label(bar, text=" NetWarden - " + title, fg="#ffffff", bg=red, font=(F, 9, "bold")).pack(side="left", pady=3)
        x = tk.Label(bar, text=" x ", fg="#ffffff", bg=red, font=(F, 9, "bold"), cursor="hand2")
        x.pack(side="right")
        x.bind("<Button-1>", lambda e: close())
        body = tk.Frame(outer, bg=P["bg"], padx=14, pady=10)
        body.pack(fill="both", expand=True)
        row = tk.Frame(body, bg=P["bg"])
        row.pack(fill="x")
        logo = self._app_logo(h.get("exe")) if h.get("exe") else None
        if logo is not None:
            w._logo = logo
            tk.Label(row, image=logo, bg=P["bg"]).pack(side="left", padx=(0, 10))
        else:
            tk.Label(row, text="⚠", fg="#e0a000" if not classic else "#a00000", bg=P["bg"],
                     font=(F, 22, "bold")).pack(side="left", padx=(0, 10))
        info = tk.Frame(row, bg=P["bg"])
        info.pack(side="left", fill="x", expand=True)
        who = {"clipboard": "The link you copied", "check": "This link"}.get(h["kind"]) or             (h.get("app") or "Something on this PC") + (" is opening" if h["kind"] != "dns" else " looked up")
        what = h["what"] if len(h["what"]) < 64 else h["what"][:61] + "…"
        tk.Label(info, text=who, fg=P["text"], bg=P["bg"], font=(F, 9), anchor="w").pack(fill="x")
        tk.Label(info, text=what, fg=P["text"], bg=P["bg"], font=P["bold"], anchor="w").pack(fill="x")
        tk.Label(body, text=f"Listed as {h['category_name'].lower()} by {h['source']}.", fg=P["warn"], bg=P["bg"],
                 font=(F, 9, "bold"), anchor="w", wraplength=380, justify="left").pack(fill="x", pady=(8, 0))
        tip = ("NetWarden blocked it. If you trust this site, choose Trust." if h["blocked"] else
               "Don't enter passwords or download files from it. Block it to stop every app from reaching it.")
        tk.Label(body, text=tip, fg=P["muted"], bg=P["bg"], font=(F, 8), anchor="w", wraplength=380,
                 justify="left").pack(fill="x", pady=(2, 8))
        if more:
            tk.Label(body, text=f"+ {more} more warning(s) in NetWarden > Watchlist", fg=P["muted"], bg=P["bg"],
                     font=(F, 8), anchor="w").pack(fill="x")
        btns = tk.Frame(body, bg=P["bg"])
        btns.pack(fill="x", pady=(4, 0))
        th = self.engine.threats

        def close():
            try:
                w.destroy()
            except Exception:
                pass
            if self.tpopup is w:
                self.tpopup = None

        def do(fn):
            def f():
                try:
                    fn(h["entry"])
                except Exception as e:  # noqa: BLE001
                    log.warning("watchlist action failed: %s", e)
                close()
            return f

        def mk(text, kind, cmd):
            bg, fg = P["btn"][kind]
            if classic:
                return tk.Button(btns, text=text, bg=bg, fg=fg, activebackground=bg, activeforeground=fg,
                                 relief="raised", bd=2, width=9, font=(F, 9), command=cmd)
            return tk.Button(btns, text=text, bg=bg, fg=fg, activebackground=bg, activeforeground=fg, relief="flat",
                             bd=0, padx=14, pady=5, font=("Segoe UI Semibold", 10), cursor="hand2", command=cmd)
        if not h["blocked"]:
            mk("Block it", "block", do(th.block)).pack(side="left")
        mk("Trust", "later", do(th.trust)).pack(side="left", padx=8)
        mk("OK", "allow", close).pack(side="right")
        w.update_idletasks()
        width = max(400, w.winfo_reqwidth())
        height = w.winfo_reqheight()
        area = _work_area()
        if area:
            x0, y0 = area[2] - width - 16, area[1] + 16
        else:
            x0, y0 = w.winfo_screenwidth() - width - 24, 24
        w.geometry(f"{width}x{height}+{x0}+{y0}")
        w.after(45000, close)
        try:
            import winsound
            winsound.MessageBeep(0x30)
        except Exception:
            pass

    # ------------------------------------------------------------------ prompts
    def _prompts(self):
        ld = self.engine.lockdown
        pending = ld.pending_list() if ld.mode == "ask" else []
        ids = {p["id"] for p in pending}
        if self.popup is not None and not (set(self.popup_ids) & ids):
            self._close_popup()  # answered elsewhere (e.g. in the main window)
        if not pending:
            return
        if self.root is None:
            for p in pending:
                if p["id"] not in self.notified and self.icon:
                    self.notified.add(p["id"])
                    try:
                        self.icon.notify(f"{p['app_name']} wants to connect to {p.get('host') or p['ip']}. "
                                         f"Open NetWarden to allow or block it.", "NetWarden: permission needed")
                    except Exception:
                        pass
            return
        if self.popup is None:
            first = pending[0]
            group = [p for p in pending if p["app"].lower() == first["app"].lower()]
            self._show_popup(group, len({p["app"].lower() for p in pending}))

    def _close_popup(self):
        if self.popup is not None:
            try:
                self.popup.destroy()
            except Exception:
                pass
        self.popup = None
        self.popup_ids = []

    def _palette(self):
        theme = self.engine.settings.get("theme", "classic")
        if theme in ("classic", "classic-dark"):
            if theme == "classic-dark":
                face, text, muted, bad, link, panel = "#3a3936", "#ebe9e3", "#b3b0a7", "#ff8080", "#8fb3ff", "#1c1c1b"
                hl, dk, warn, accent = "#67655f", "#0b0b0a", "#e6c45c", "#8fb3ff"
            else:
                face, text, muted, bad, link, panel = "#d4d0c8", "#000000", "#3c3c3c", "#a00000", "#0000ee", "#ffffff"
                hl, dk, warn, accent = "#ffffff", "#404040", "#7a1010", "#0a246a"
            return {"classic": True, "frame": face, "bg": face, "face": face, "panel": panel, "text": text,
                    "muted": muted, "accent": accent, "warn": warn, "title_bg": "#0a246a", "title_fg": "#ffffff",
                    "hl": hl, "dk": dk, "link": link, "font": "Tahoma", "bold": ("Tahoma", 11, "bold"),
                    "btn": {"block": (face, bad), "later": (face, text), "allow": (face, text)}}
        return {"classic": False, "frame": LINE, "bg": BG, "face": PANEL, "panel": PANEL, "text": TEXT, "muted": MUTED,
                "accent": DOWN, "warn": UP, "title_bg": BG, "title_fg": MUTED, "hl": LINE, "dk": BG, "link": DOWN,
                "font": "Segoe UI", "bold": ("Segoe UI Semibold", 12),
                "btn": {"block": ("#3a1416", "#ffd4d4"), "later": (PANEL, MUTED), "allow": ("#0e3a52", "#d5f0ff")}}

    def _show_popup(self, group, apps_waiting):
        from .safety import is_critical
        tk = self.tk
        P = self._palette()
        classic = P["classic"]
        p = group[0]
        pro = p["granularity"] == "address"
        w = tk.Toplevel(self.root)
        self.popup, self.popup_ids = w, [x["id"] for x in group]
        w.overrideredirect(True)
        w.attributes("-topmost", True)
        w.configure(bg=P["frame"])
        outer = tk.Frame(w, bg=P["bg"], bd=2 if classic else 0, relief="raised" if classic else "flat")
        outer.pack(fill="both", expand=True, padx=0 if classic else 1, pady=0 if classic else 1)
        F = P["font"]
        f_small, f_norm = (F, 8 if classic else 9), (F, 9 if classic else 10)

        # title bar
        if classic:
            bar = tk.Frame(outer, bg=P["title_bg"])
            bar.pack(fill="x", padx=2, pady=2)
            tk.Label(bar, text=" NetWarden - Permission Needed", fg=P["title_fg"], bg=P["title_bg"],
                     font=(F, 9, "bold")).pack(side="left", pady=2)
            xb = tk.Button(bar, text="x", font=(F, 7, "bold"), width=2, bd=2, relief="raised", bg=P["face"],
                           fg=P["text"], activebackground=P["face"], activeforeground=P["text"], padx=0, pady=0, command=lambda: self._later(group))
            xb.pack(side="right", padx=2, pady=2)
            if apps_waiting > 1:
                tk.Label(bar, text=f"{apps_waiting} apps waiting ", fg="#dfe8f5", bg=P["title_bg"],
                         font=f_small).pack(side="right")
        body = tk.Frame(outer, bg=P["bg"], padx=14, pady=10)
        body.pack(fill="both", expand=True)
        if not classic:
            top = tk.Frame(body, bg=P["bg"])
            top.pack(fill="x")
            tk.Label(top, text="●", fg=UP, bg=P["bg"], font=f_small).pack(side="left")
            tk.Label(top, text=" NetWarden · permission needed", fg=P["muted"], bg=P["bg"], font=f_small).pack(side="left")
            x = tk.Label(top, text="✕", fg=P["muted"], bg=P["bg"], font=f_norm, cursor="hand2")
            x.pack(side="right")
            x.bind("<Button-1>", lambda e: self._later(group))
            if apps_waiting > 1:
                tk.Label(top, text=f"{apps_waiting} apps waiting  ", fg=P["muted"], bg=P["bg"], font=f_small).pack(side="right")

        row = tk.Frame(body, bg=P["bg"], pady=8)
        row.pack(fill="x")
        av = tk.Canvas(row, width=40, height=40, bg=P["bg"], highlightthickness=0)
        col = AV_COLORS[sum(map(ord, p["app_name"])) % len(AV_COLORS)]
        logo = self._app_logo(p["app"])
        if logo is not None:
            w._logo = logo  # Tk drops images that Python no longer references
            av.create_image(20, 20, image=logo)
        else:
            if classic:
                av.create_rectangle(0, 0, 39, 39, fill=col, outline=P["dk"])
                av.create_line(1, 38, 1, 1, 38, 1, fill=P["hl"])
            else:
                av.create_rectangle(0, 0, 40, 40, fill=col, outline=col)
            av.create_text(20, 20, text=_initials(p["app_name"]), fill="#000000" if classic else BG,
                           font=(F, 12, "bold"))
        av.pack(side="left", padx=(0, 12))
        info = tk.Frame(row, bg=P["bg"])
        info.pack(side="left", fill="x", expand=True)
        tk.Label(info, text=p["app_name"], fg=P["text"], bg=P["bg"], font=P["bold"], anchor="w").pack(fill="x")
        path = p["app"] if len(p["app"]) < 58 else "…" + p["app"][-56:]
        tk.Label(info, text=path, fg=P["muted"], bg=P["bg"], font=(F, 8), anchor="w").pack(fill="x")

        if pro:
            tk.Label(body, text="wants to connect to", fg=P["muted"], bg=P["bg"], font=f_norm, anchor="w").pack(fill="x")
            tk.Label(body, text=f"{p.get('host') or p['ip']}", fg=P["accent"], bg=P["bg"],
                     font=(F, 11 if not classic else 10, "bold"), anchor="w").pack(fill="x")
            tk.Label(body, text=f"{p['ip']} · port {p['port']} · {p['proto'].upper()} · {p['count']} attempt(s)",
                     fg=P["muted"], bg=P["bg"], font=f_small, anchor="w").pack(fill="x")
            if len(group) > 1:
                tk.Label(body, text=f"+ {len(group) - 1} more address(es) from this app are waiting",
                         fg=P["warn"], bg=P["bg"], font=f_small, anchor="w").pack(fill="x")
        else:
            tk.Label(body, text="wants to connect to the internet.", fg=P["text"], bg=P["bg"], font=f_norm,
                     anchor="w").pack(fill="x")
            tk.Label(body, text="First tried: " + ", ".join(p["dests"][:2]), fg=P["muted"], bg=P["bg"],
                     font=f_small, anchor="w", wraplength=380, justify="left").pack(fill="x")
        if is_critical(p["app"]):
            tk.Label(body, text="This is part of Windows. Blocking it can break your internet.", fg=P["warn"],
                     bg=P["bg"], font=(F, 8, "bold"), anchor="w").pack(fill="x", pady=(4, 0))

        scope = tk.StringVar(value="address" if pro else "app")
        opt = dict(fg=P["text"], bg=P["bg"], selectcolor=P["panel"], activebackground=P["bg"],
                   activeforeground=P["text"], font=f_small, highlightthickness=0)
        if pro:
            sf = tk.Frame(body, bg=P["bg"], pady=6)
            sf.pack(fill="x")
            tk.Label(sf, text="Apply to:", fg=P["muted"], bg=P["bg"], font=f_small).pack(side="left")
            for label, val in [("this address", "address"), ("this domain", "domain"), ("whole app", "app")]:
                rb = tk.Radiobutton(sf, text=label, value=val, variable=scope, **opt)
                if val == "domain" and not p.get("host"):
                    rb.configure(state="disabled")
                rb.pack(side="left", padx=(6, 0))
        hour = tk.BooleanVar(value=False)
        tk.Checkbutton(body, text="Only for 1 hour", variable=hour, anchor="w", **opt).pack(fill="x", pady=(2, 8))

        btns = tk.Frame(body, bg=P["bg"])
        btns.pack(fill="x")

        def mk(kind, text, cmd):
            bg, fg = P["btn"][kind]
            if classic:
                return tk.Button(btns, text=text, bg=bg, fg=fg, activebackground=bg, activeforeground=fg,
                                 relief="raised", bd=2, width=9, font=(F, 9, "bold" if kind == "allow" else "normal"),
                                 command=cmd)
            return tk.Button(btns, text=text, bg=bg, fg=fg, activebackground=bg, activeforeground=fg, relief="flat",
                             bd=0, highlightthickness=0, padx=16, pady=6, font=("Segoe UI Semibold", 10),
                             cursor="hand2", command=cmd)
        mk("block", "Block", lambda: self._answer(group, "deny", scope.get(), hour.get())).pack(side="left")
        mk("later", "Later", lambda: self._later(group)).pack(side="left", padx=8)
        mk("allow", "Allow", lambda: self._answer(group, "allow", scope.get(), hour.get())).pack(side="right")
        link = tk.Label(body, text="Open NetWarden", fg=P["link"], bg=P["bg"],
                        font=(F, 8, "underline"), cursor="hand2")
        link.pack(anchor="w", pady=(8, 0))
        link.bind("<Button-1>", lambda e: self.open_ui())

        w.update_idletasks()
        width = max(400, w.winfo_reqwidth())
        height = w.winfo_reqheight()
        area = _work_area()
        if area:
            x0, y0 = area[2] - width - 16, area[3] - height - 16
        else:
            x0, y0 = w.winfo_screenwidth() - width - 24, w.winfo_screenheight() - height - 72
        w.geometry(f"{width}x{height}+{x0}+{y0}")
        try:
            import winsound
            winsound.MessageBeep(0x40)
        except Exception:
            pass

    def _app_logo(self, path):
        """The program's own icon as a Tk image (40 px), or None to fall back to the letters."""
        try:
            from PIL import Image, ImageTk
            from .icons import icon_png
            import io
            png = icon_png(path)
            if not png:
                return None
            img = Image.open(io.BytesIO(png)).convert("RGBA")
            if img.size != (40, 40):
                img = img.resize((40, 40), Image.LANCZOS)
            return ImageTk.PhotoImage(img, master=self.root)
        except Exception:
            return None

    def _answer(self, group, action, scope, one_hour):
        ld = self.engine.lockdown
        minutes = 60 if (one_hour and action == "allow") else None
        p = group[0]
        from .safety import NeedsConfirm

        def do(force):
            if scope == "app" or p["granularity"] == "app":
                ld.add_decision(p["app"], p["app_name"], "app", None, action, minutes, force)
            else:
                ld.answer(p["id"], action, scope, minutes, force)
        try:
            try:
                do(False)
            except NeedsConfirm as e:
                from tkinter import messagebox
                if not messagebox.askyesno("NetWarden - are you sure?", "\n\n".join(e.reasons) +
                                           "\n\nBlock it anyway?", icon="warning", parent=self.popup):
                    return
                do(True)
        except Exception as e:  # noqa: BLE001
            log.warning("answer failed: %s", e)
        self.engine._enforce_soon()
        self._close_popup()

    def _later(self, group):
        for p in group:
            self.engine.lockdown.snooze(p["id"])
        self._close_popup()

    # ------------------------------------------------------------------ tray
    def _icon_image(self, color):
        from PIL import Image, ImageDraw
        im = Image.new("RGBA", (64, 64), (0, 0, 0, 0))
        d = ImageDraw.Draw(im)
        d.polygon([(32, 3), (7, 12), (7, 32), (14, 47), (32, 61), (50, 47), (57, 32), (57, 12)], fill=color)
        d.line([(17, 35), (25, 35), (29, 23), (36, 45), (40, 33), (47, 33)], fill=(11, 15, 20), width=5, joint="curve")
        return im

    def _state(self):
        e = self.engine
        paused = any(r.get("pause_all") for r in e.rules)
        mode = e.lockdown.mode
        waiting = len(e.lockdown.pending) if mode == "ask" else 0
        return mode, paused, waiting

    def _start_tray(self):
        try:
            import pystray
        except Exception as e:  # noqa: BLE001
            self.tray_error = str(e)
            log.warning("No tray icon (pystray unavailable): %s", e)
            return
        e = self.engine
        ld = e.lockdown

        def set_mode(m):
            def f(icon, item):
                try:
                    e.set_lockdown_mode(m)
                except Exception as ex:  # noqa: BLE001
                    log.warning("mode change failed: %s", ex)
            return f

        def toggle_gaming(icon, item):
            try:
                if e.gaming.active:
                    e.gaming.stop_mode("you turned it off", by_user=True)
                else:
                    e.gaming.start_mode("", manual=True)
                    icon.notify("Gaming mode is on: pop-ups held, background apps paused.", "NetWarden")
            except Exception as ex:  # noqa: BLE001
                try:
                    icon.notify(str(ex), "NetWarden: gaming mode")
                except Exception:
                    pass

        def toggle_install(icon, item):
            im = e.installmode
            try:
                if im.s.get("active"):
                    im.finish()
                    msg = "Installation mode finished. Open NetWarden > Install mode to review the report."
                else:
                    im.start()
                    msg = "Installation mode is on. Run the installer now."
                icon.notify(msg, "NetWarden")
            except Exception as ex:  # noqa: BLE001
                try:
                    icon.notify(str(ex), "NetWarden: installation mode")
                except Exception:
                    pass

        def quit_(icon, item):
            self.calls.append(self._confirm_quit)

        menu = pystray.Menu(
            pystray.MenuItem("Open NetWarden", lambda icon, item: self.open_ui(), default=True),
            pystray.Menu.SEPARATOR,
            pystray.MenuItem("Normal — apps connect freely", set_mode("off"),
                             checked=lambda item: ld.mode == "off", radio=True),
            pystray.MenuItem("Block all — ask me for each app", set_mode("ask"),
                             checked=lambda item: ld.mode == "ask", radio=True),
            pystray.MenuItem("Block all except allowed apps", set_mode("allowlist"),
                             checked=lambda item: ld.mode == "allowlist", radio=True),
            pystray.Menu.SEPARATOR,
            pystray.MenuItem("Gaming mode", toggle_gaming,
                             checked=lambda item: bool(e.gaming.active),
                             enabled=lambda item: not e.sim and e.admin),
            pystray.MenuItem("Installation mode", toggle_install,
                             checked=lambda item: bool(e.installmode.s.get("active")),
                             enabled=lambda item: not e.sim and e.admin),
            pystray.MenuItem("Pause internet for 15 min", lambda icon, item: e.pause_all(15)),
            pystray.MenuItem("Resume internet", lambda icon, item: e.resume_all(),
                             enabled=lambda item: any(r.get("pause_all") for r in e.rules)),
            pystray.Menu.SEPARATOR,
            pystray.MenuItem("Quit NetWarden", quit_),
        )
        try:
            self.icon = pystray.Icon("NetWarden", self._icon_image((56, 189, 248)), "NetWarden", menu)
            self.icon.run_detached()
        except Exception as ex:  # noqa: BLE001
            self.tray_error = str(ex)
            self.icon = None
            log.warning("Tray icon failed: %s", ex)

    def _update_tray(self):
        if not self.icon:
            return
        st = self._state()
        if st == self.icon_state:
            return
        self.icon_state = st
        mode, paused, waiting = st
        color = (167, 139, 250) if paused else {"off": (56, 189, 248), "ask": (245, 165, 36),
                                                 "allowlist": (52, 211, 153)}[mode]
        try:
            self.icon.icon = self._icon_image(color)
            title = "NetWarden — " + ("internet paused" if paused else MODE_NAMES[mode])
            if waiting:
                title += f" — {waiting} waiting for you"
            self.icon.title = title
            self.icon.update_menu()
        except Exception:
            pass

    def _confirm_quit(self):
        mode = self.engine.lockdown.mode
        msg = "Quit NetWarden?\n\n"
        if mode != "off":
            msg += ("Block-all mode stays on while NetWarden is closed: apps you haven't allowed stay blocked "
                    "and won't be able to ask. Switch to Normal first if you want everything open again.")
        else:
            msg += "Monitoring stops and NetWarden's blocks and limits are lifted until it starts again."
        ok = True
        if self.root is not None:
            from tkinter import messagebox
            self.root.attributes("-topmost", True)
            ok = messagebox.askyesno("NetWarden", msg, parent=self.root)
        if ok:
            threading.Thread(target=self.quit_app, daemon=True).start()


def make_ico(path):
    """Write the NetWarden shield as a multi-size .ico (used for shortcuts by the installer)."""
    from PIL import Image, ImageDraw
    im = Image.new("RGBA", (256, 256), (0, 0, 0, 0))
    d = ImageDraw.Draw(im)
    pts = [(32, 3), (7, 12), (7, 32), (14, 47), (32, 61), (50, 47), (57, 32), (57, 12)]
    d.polygon([(x * 4, y * 4) for x, y in pts], fill=(56, 189, 248))
    d.line([(x * 4, y * 4) for x, y in [(17, 35), (25, 35), (29, 23), (36, 45), (40, 33), (47, 33)]],
           fill=(11, 15, 20), width=20, joint="curve")
    im.save(path, sizes=[(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)])
