"""UI smoke test: opens every screen of a running NetWarden in headless Edge and reports JavaScript errors.

    python -m netwarden --sim --no-window --no-agent --port 47950     (one window)
    python tests/ui_smoke.py                                          (another)
"""
import json
import pathlib
import shutil
import subprocess
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

ROOT = pathlib.Path(__file__).resolve().parents[1]
WEB = ROOT / "netwarden" / "web"
EDGE = r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"
PORT = 47950

PROBE = """
window.__errs = [];
window.addEventListener("error", (e) => __errs.push(e.message));
const _ce = console.error; console.error = (...a) => { __errs.push(a.join(" ")); _ce(...a); };
window.addEventListener("unhandledrejection", (e) => __errs.push("promise: " + (e.reason && e.reason.message || e.reason)));
"""
DRIVE = """
setTimeout(async () => {
  const seen = [];
  const step = async (name, fn) => {
    try { fn(); await new Promise((r) => setTimeout(r, 350)); seen.push(name); }
    catch (e) { __errs.push(name + ": " + e.message); }
  };
  await step("beginner", () => { S.mode = "beginner"; S.shellKey = null; render(true); });
  for (const [tab] of TABS) await step("pro:" + tab, () => { S.mode = "pro"; S.tab = tab; S.shellKey = null; render(true); });
  if (typeof GROUPS !== "undefined") for (const g of GROUPS) await step("group:" + g.id, () => H.group({ group: g.id }));
  const d = (S.data.apps || [])[0];
  if (d) await step("app details", () => { S.mode = "pro"; S.tab = "apps"; render(true); H.appDetail({ key: d.key }); });
  await step("close", () => closeModal());
  await step("pause menu", () => H.pauseMenu());
  await step("close", () => closeModal());
  await step("new rule", () => H.newRule({}));
  await step("close", () => closeModal());
  if (d) await step("limit dialog", () => H.limitApp({ key: d.key }));
  await step("close", () => closeModal());
  await step("list viewer", () => H.wFeed({ id: "stevenblack" }));
  // the friendlier controls: status tiles, app search, link check, install intro, settings sections
  S.mode = "beginner"; S.shellKey = null; render(true);
  const expect = (cond, what) => { if (!cond) __errs.push("expected: " + what); };
  await step("status card", () => expect(document.querySelector("#b-status .quick .tile-btn"), "quick actions on the status card"));
  await step("search apps", () => { const q = document.querySelector("#b-q"); q.value = "zzz-no-such-app"; q.oninput();
    expect(/No app matches/.test(document.querySelector("#b-apps").textContent), "search filters the app list"); q.value = ""; q.oninput(); });
  await step("check link dialog", () => { H.checkLink(); document.querySelector("#ck-q").value = "google.com"; H.ckRun(); });
  await new Promise((r) => setTimeout(r, 1200));
  await step("check link result", () => expect(/Not on any list|trust/.test(document.querySelector("#ck-result").textContent), "a result for a safe site"));
  await step("close", () => closeModal());
  await step("install intro", () => { H.imIntro(); expect(document.querySelector("#modal-root .modal"), "install intro dialog"); });
  await step("close", () => closeModal());
  S.mode = "pro"; S.tab = "settings"; S.shellKey = null; render(true);
  for (const k of ["gaming", "system", "general"]) await step("settings:" + k, () => H.sset({ k }));

  fetch("http://127.0.0.1:__RESULT_PORT__/", { method: "POST", mode: "no-cors", body: JSON.stringify({ seen: seen.length, errors: __errs }) });
}, 2500);
"""


def main():
    token = json.loads((ROOT / "data" / "demo" / "session.json").read_text())["token"]
    test = WEB / "zz_smoke.html"
    profile = tempfile.mkdtemp()
    got = {}
    done = threading.Event()

    class Receiver(BaseHTTPRequestHandler):
        def do_POST(self):
            got["body"] = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
            self.send_response(204)
            self.end_headers()
            done.set()

        def log_message(self, *a):
            pass

    srv = HTTPServer(("127.0.0.1", 0), Receiver)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    edge = None
    try:
        html = (WEB / "index.html").read_text(encoding="utf-8")
        drive = DRIVE.replace("__RESULT_PORT__", str(srv.server_address[1]))
        html = html.replace('<script src="app.js"></script>',
                            f"<script>{PROBE}</script><script src=\"app.js\"></script><script>{drive}</script>")
        test.write_text(html, encoding="utf-8")
        edge = subprocess.Popen([EDGE, "--headless=new", "--disable-gpu", f"--user-data-dir={profile}",
                                 "--remote-debugging-port=0", f"http://127.0.0.1:{PORT}/zz_smoke.html?t={token}"],
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if not done.wait(90):
            print("FAIL: the page didn't report back (a script error before the test could run?)")
            return 1
        res = json.loads(got["body"])
        print(f"visited {res['seen']} screens; {len(res['errors'])} error(s)")
        for e in res["errors"]:
            print("  -", e)
        return 1 if res["errors"] else 0
    finally:
        if edge:
            subprocess.run(["taskkill", "/PID", str(edge.pid), "/T", "/F"], capture_output=True)
        srv.shutdown()
        test.unlink(missing_ok=True)
        shutil.rmtree(profile, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
