"""Local HTTP server (127.0.0.1 only) serving the UI and a small JSON API protected by a token."""
from __future__ import annotations

import json
import mimetypes
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from .safety import NeedsConfirm
from .util import WEB_DIR


def make_server(engine, port: int, token: str, on_quit, on_open=None):
    last_open = [0.0]

    class Handler(BaseHTTPRequestHandler):
        server_version = "NetWarden"

        def log_message(self, *a):  # keep the console quiet
            pass

        # ---------------------------------------------------------------- helpers
        def _host_ok(self):
            host = (self.headers.get("Host") or "").split(":")[0]
            return host in ("127.0.0.1", "localhost")

        def _auth(self):
            return self.headers.get("X-Token") == token

        def _json(self, obj, code=200):
            body = json.dumps(obj, default=_default).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _body(self):
            n = int(self.headers.get("Content-Length") or 0)
            if not n:
                return {}
            return json.loads(self.rfile.read(n).decode() or "{}")

        def _guard(self):
            if not self._host_ok():
                self.send_error(403)
                return False
            if not self._auth():
                self._json({"error": "bad token — reopen NetWarden from run.bat"}, 401)
                return False
            return True

        def _icon(self, q):
            # <img> can't send headers, so this one endpoint takes the token in the query string
            if q.get("t", [""])[0] != token:
                return self.send_error(401)
            from .icons import icon_png
            png = icon_png(q.get("p", [""])[0])
            if not png:
                self.send_response(404)
                self.send_header("Cache-Control", "private, max-age=3600")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Type", "image/png")
            self.send_header("Cache-Control", "private, max-age=86400")
            self.send_header("Content-Length", str(len(png)))
            self.end_headers()
            self.wfile.write(png)

        # ---------------------------------------------------------------- GET
        def do_GET(self):
            if not self._host_ok():
                return self.send_error(403)
            u = urlparse(self.path)
            if u.path == "/api/hello":  # unauthenticated: lets the Start-menu launcher find us
                return self._json({"app": "NetWarden"})
            if u.path == "/api/icon":
                return self._icon(parse_qs(u.query))
            if u.path == "/api/install/report":   # a download link: token in the query, like /api/icon
                q = parse_qs(u.query)
                if q.get("t", [""])[0] != token:
                    return self.send_error(401)
                try:
                    body, name, ctype = engine.installmode.report(q.get("fmt", ["html"])[0])
                except KeyError as e:
                    return self._json({"error": str(e).strip("'")}, 404)
                self.send_response(200)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Disposition", f'attachment; filename="{name}"')
                self.send_header("Cache-Control", "no-store")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            if u.path.startswith("/api/"):
                if not self._auth():
                    return self._json({"error": "bad token"}, 401)
                q = parse_qs(u.query)
                if u.path == "/api/state":
                    return self._json(engine.state(full=q.get("full", ["0"])[0] == "1"))
                if u.path == "/api/app":
                    d = engine.monitor.app_detail(q.get("key", [""])[0])
                    return self._json(d or {"error": "not found"}, 200 if d else 404)
                return self._json({"error": "not found"}, 404)
            path = "index.html" if u.path in ("/", "") else u.path.lstrip("/")
            f = (WEB_DIR / path).resolve()
            if WEB_DIR.resolve() not in f.parents or not f.is_file():
                return self.send_error(404)
            data = f.read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", (mimetypes.guess_type(str(f))[0] or "application/octet-stream")
                             + ("; charset=utf-8" if f.suffix in (".html", ".js", ".css") else ""))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        # ---------------------------------------------------------------- POST / PATCH / DELETE
        def do_POST(self):
            p = urlparse(self.path).path
            if p == "/api/open" and self._host_ok():  # unauthenticated, only opens our own window
                import time as _t
                if on_open and _t.time() - last_open[0] > 1.5:
                    last_open[0] = _t.time()
                    threading.Thread(target=on_open, daemon=True).start()
                return self._json({"ok": True})
            if not self._guard():
                return
            try:
                b = self._body()
                if p == "/api/rules":
                    return self._json(engine.add_rule(b))
                if p == "/api/pause":
                    return self._json(engine.pause_all(b.get("minutes"), bool(b.get("force"))))
                if p == "/api/resume":
                    engine.resume_all()
                    return self._json({"ok": True})
                if p == "/api/allow_app":
                    return self._json({"removed": engine.allow_app(b.get("app"))})
                if p == "/api/kill":
                    return self._json({"ok": engine.kill(b["lip"], b["lport"], b["rip"], b["rport"])})
                if p == "/api/settings":
                    engine.set_settings(b)
                    return self._json(engine.settings)
                if p == "/api/cleanup":
                    engine.cleanup_all()
                    return self._json({"ok": True})
                if p == "/api/update/check":
                    return self._json(engine.updater.check())
                if p == "/api/update/install":
                    return self._json(engine.updater.install_async())
                if p.startswith("/api/install/"):
                    im = engine.installmode
                    what = p[len("/api/install/"):]
                    if what == "start":
                        return self._json(im.start(b.get("block_installer"), b.get("block_scripts", True),
                                                   b.get("scan", True), b.get("installer")))
                    if what == "finish":
                        return self._json(im.finish())
                    if what == "allow":
                        return self._json(im.allow(b.get("path")))
                    if what == "block":
                        return self._json(im.block(b.get("path")))
                    if what == "allow_all":
                        return self._json(im.allow_all())
                    if what == "revert":
                        return self._json(im.revert(b.get("id")))
                    if what == "processes":
                        return self._json(im.recent_processes())
                    if what == "add_root":
                        return self._json(im.add_root(b.get("path") or ""))
                    if what == "remove_root":
                        return self._json(im.remove_root(b.get("path") or ""))
                    if what == "mark_installer":
                        return self._json(im.mark_installer(b.get("pid")))
                    return self._json({"error": "not found"}, 404)
                if p == "/api/activity/ignore":
                    engine.watchdog.ignore(b.get("value"))
                    return self._json({"ok": True})
                if p == "/api/activity/unignore":
                    engine.watchdog.unignore(b.get("value"))
                    return self._json({"ok": True})
                if p.startswith("/api/threats/"):
                    return self._json(self._threats_post(p[len("/api/threats/"):], b, engine.threats))
                if p == "/api/usage/reset":
                    engine.usage.reset(b.get("key"))
                    return self._json({"ok": True})
                ld = engine.lockdown
                if p.startswith("/api/lockdown/"):
                    r = self._lockdown_post(p[len("/api/lockdown/"):], b, ld)
                    engine._enforce_soon()
                    return self._json(r)
                if p == "/api/quit":
                    self._json({"ok": True})
                    threading.Thread(target=on_quit, daemon=True).start()
                    return
                return self._json({"error": "not found"}, 404)
            except NeedsConfirm as e:
                return self._json({"error": "needs confirmation", "confirm": e.reasons}, 409)
            except (ValueError, KeyError) as e:
                return self._json({"error": str(e).strip("'")}, 400)

        def _threats_post(self, what, b, th):
            v = b.get("value", "")
            if what == "update":
                threading.Thread(target=th.update, daemon=True).start()
                return {"ok": True}
            if what == "check":
                return th.check(v)
            if what == "decide":
                if b.get("action") not in ("continue", "leave"):
                    raise ValueError("action must be continue or leave")
                return th.decide(b.get("id"), b["action"], bool(b.get("remember")))
            if what == "block":
                return {"ok": th.block(v)}
            if what == "unblock":
                return {"ok": th.unblock(v)}
            if what == "trust":
                return {"value": th.trust(v)}
            if what == "untrust":
                th.untrust(v)
                return {"ok": True}
            if what == "custom":
                return {"value": th.add_custom(v, b.get("note", ""))}
            if what == "custom_remove":
                th.remove_custom(v)
                return {"ok": True}
            raise KeyError("unknown watchlist action")

        def _lockdown_post(self, what, b, ld):
            if what == "mode":
                engine.set_lockdown_mode(b.get("mode"), bool(b.get("force")))
                return {"mode": ld.mode}
            if what == "answer":
                return ld.answer(b["id"], b["action"], b.get("scope", "app"), b.get("minutes"), bool(b.get("force")))
            if what == "answer_app":  # answer every pending request of one app at once
                return ld.add_decision(b["app"], b.get("app_name") or b["app"], "app", None,
                                       b["action"], b.get("minutes"), bool(b.get("force")))
            if what == "snooze":
                return {"ok": ld.snooze(b["id"])}
            if what == "decision":
                return ld.add_decision(b["app"], b.get("app_name") or b["app"].split("\\")[-1],
                                       b.get("scope", "app"), b.get("remote"), b.get("action", "allow"),
                                       b.get("minutes"), bool(b.get("force")))
            if what == "group":
                return ld.add_group(b.get("name"))
            if what == "firewall_on":
                engine.turn_on_firewall()
                return {"ok": True}
            raise KeyError("unknown lockdown action")

        def do_PATCH(self):
            if not self._guard():
                return
            p = urlparse(self.path).path
            if p.startswith("/api/lockdown/group/"):
                try:
                    g = engine.lockdown.update_group(p.rsplit("/", 1)[1], self._body())
                    engine._enforce_soon()
                    return self._json(g)
                except NeedsConfirm as e:
                    return self._json({"error": "needs confirmation", "confirm": e.reasons}, 409)
                except (KeyError, ValueError) as e:
                    return self._json({"error": str(e).strip("'")}, 400)
            if p.startswith("/api/rules/"):
                try:
                    return self._json(engine.update_rule(p.rsplit("/", 1)[1], self._body()))
                except NeedsConfirm as e:
                    return self._json({"error": "needs confirmation", "confirm": e.reasons}, 409)
                except KeyError:
                    return self._json({"error": "rule not found"}, 404)
                except ValueError as e:
                    return self._json({"error": str(e)}, 400)
            return self._json({"error": "not found"}, 404)

        def do_DELETE(self):
            if not self._guard():
                return
            p = urlparse(self.path).path
            if p.startswith("/api/rules/"):
                return self._json({"ok": engine.delete_rule(p.rsplit("/", 1)[1])})
            if p.startswith("/api/lockdown/decision/"):
                ok = engine.lockdown.delete_decision(p.rsplit("/", 1)[1])
                engine._enforce_soon()
                return self._json({"ok": ok})
            if p.startswith("/api/lockdown/group/"):
                try:
                    engine.lockdown.delete_group(p.rsplit("/", 1)[1])
                    engine._enforce_soon()
                    return self._json({"ok": True})
                except (KeyError, ValueError) as e:
                    return self._json({"error": str(e).strip("'")}, 400)
            return self._json({"error": "not found"}, 404)

    srv = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    srv.daemon_threads = True
    return srv


def _default(o):
    if isinstance(o, (set, frozenset)):
        return sorted(o)
    return str(o)
