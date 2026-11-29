"""Installation report: everything installation mode saw and flagged, as a document to keep or hand to
someone for analysis.

- HTML: readable and printable (Print > Save as PDF), self-contained, no scripts, no external files.
- JSON: the same data, structured, for tools and analysts.
Each new program gets its SHA-256 fingerprint (with a VirusTotal search link: the link only looks the
fingerprint up, nothing is uploaded) so it can be checked elsewhere.
"""
from __future__ import annotations

import hashlib
import html
import json
import os
import platform
import time

from . import __version__

SEV_ORDER = {"high": 0, "medium": 1, "info": 2}
SEV_LABEL = {"high": "Serious", "medium": "Check", "info": "Info"}


def sha256(path, limit=1024 * 1024 * 1024):
    try:
        if os.path.getsize(path) > limit:
            return None
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(1024 * 1024), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return None


def _t(ts):
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ts)) if ts else "—"


def _dur(a, b):
    s = int(max(0, (b or time.time()) - (a or time.time())))
    h, m = divmod(s // 60, 60)
    return f"{h} h {m} min" if h else f"{m} min {s % 60} s"


def build(im) -> dict:
    """Collect the session into one dict (also what the JSON download contains)."""
    s = im.s
    programs = []
    for rec in s.get("programs", {}).values():
        p = rec["path"]
        if "sha256" not in rec and os.path.isfile(p):
            rec["sha256"] = sha256(p)
        try:
            size = os.path.getsize(p)
        except OSError:
            size = None
        programs.append({
            "path": p, "name": rec.get("name"), "why": rec.get("why", []), "size": size,
            "exists": os.path.isfile(p), "sha256": rec.get("sha256"),
            "signature": rec.get("checks", {}).get("signature"), "publisher": rec.get("checks", {}).get("publisher"),
            "defender": rec.get("checks", {}).get("defender"), "entropy": rec.get("checks", {}).get("entropy"),
            "flags": rec.get("flags", []), "internet": "blocked" if rec.get("blocked") else
            ("allowed by user" if rec.get("allowed") else "allowed"), "ran": bool(rec.get("ran")),
            "first_seen": rec.get("first"),
        })
    programs.sort(key=lambda r: (-len(r["flags"]), r["internet"] != "blocked", r["path"]))
    findings = sorted(s.get("findings", []), key=lambda f: (SEV_ORDER.get(f["severity"], 3), f["t"]))
    outside = sorted(s.get("outside", {}).values(), key=lambda g: (SEV_ORDER.get(g["severity"], 3), -g["count"]))
    procs = s.get("processes", [])
    suspicious = [p for p in procs if p.get("why")]
    threats = [p for p in programs if p["defender"] == "threat"]
    high = [f for f in findings if f["severity"] == "high" and not f.get("reverted")]
    risky_progs = [p for p in programs if p["flags"]]
    if threats or high:
        risk, why = "High", ("Microsoft Defender found a threat" if threats else f"{len(high)} serious change(s) not undone")
    elif risky_progs or any(f["severity"] == "medium" and not f.get("reverted") for f in findings) or \
            any(g["severity"] == "high" for g in outside):
        risk, why = "Medium", "changes or programs worth checking"
    else:
        risk, why = "Low", "nothing unusual was seen"
    inst = s.get("installer") or {}
    if inst.get("exe") and os.path.isfile(inst["exe"]):
        inst = dict(inst, sha256=sha256(inst["exe"]))
    return {
        "report": "NetWarden installation report", "netwarden_version": __version__,
        "generated": time.time(), "computer": platform.node(), "windows": platform.platform(),
        "user": os.environ.get("USERNAME"),
        "session": {"started": s.get("started"), "finished": s.get("finished"), "active": s.get("active", False),
                    "ended_by": s.get("ended_by") or ("you" if s.get("finished") else None),
                    "options": s.get("options", {}), "snapshot_ok": s.get("snap_ok", False)},
        "risk": {"level": risk, "reason": why},
        "installer": inst, "app_folders": s.get("roots", []),
        "counts": {"programs": len(programs), "blocked": sum(1 for p in programs if p["internet"] == "blocked"),
                   "flagged_programs": len(risky_progs), "defender_threats": len(threats),
                   "serious_changes": len(high), "changes": len(findings), "suspicious_commands": len(suspicious),
                   "processes": len(procs), "outside_folders": len(outside)},
        "programs": programs, "changes": findings, "suspicious_commands": suspicious, "processes": procs,
        "outside_changes": outside,
    }


def to_json(data) -> bytes:
    return json.dumps(data, indent=2, default=str).encode("utf-8")


CSS = """
:root { --bad:#b3261e; --warn:#8a5a00; --ok:#1e6b3a; --line:#d6d9de; --muted:#5b6470; --bg:#fff; --head:#0a246a; }
* { box-sizing: border-box; }
body { margin: 0; background: #eef1f5; color: #111; font: 13.5px/1.45 "Segoe UI", system-ui, sans-serif; }
main { max-width: 1100px; margin: 24px auto; background: var(--bg); padding: 32px 40px; box-shadow: 0 1px 4px rgba(0,0,0,.12); }
h1 { margin: 0 0 4px; font-size: 24px; color: var(--head); }
h2 { margin: 30px 0 8px; font-size: 17px; color: var(--head); border-bottom: 2px solid var(--head); padding-bottom: 4px; }
.sub { color: var(--muted); margin: 0 0 10px; }
.meta { display: grid; grid-template-columns: 180px 1fr; gap: 3px 14px; margin: 14px 0; }
.meta div:nth-child(odd) { color: var(--muted); }
.risk { padding: 14px 18px; border-radius: 6px; margin: 16px 0; font-size: 15px; border: 1px solid; }
.risk.High { background: #fdeceb; border-color: var(--bad); color: var(--bad); }
.risk.Medium { background: #fff6e0; border-color: var(--warn); color: var(--warn); }
.risk.Low { background: #e9f6ee; border-color: var(--ok); color: var(--ok); }
.counts { display: grid; grid-template-columns: repeat(4, 1fr); gap: 8px; margin: 10px 0; }
.counts div { border: 1px solid var(--line); border-radius: 6px; padding: 8px 10px; }
.counts b { display: block; font-size: 20px; }
table { width: 100%; border-collapse: collapse; margin: 6px 0 4px; font-size: 12.5px; }
th, td { text-align: left; vertical-align: top; padding: 6px 8px; border-bottom: 1px solid var(--line); }
th { background: #f3f5f8; font-weight: 600; }
.mono { font-family: Consolas, "Cascadia Mono", monospace; font-size: 11.5px; word-break: break-all; }
.tag { display: inline-block; padding: 0 7px; border-radius: 99px; border: 1px solid; font-size: 11px; font-weight: 600; white-space: nowrap; }
.tag.high { color: var(--bad); border-color: var(--bad); } .tag.medium { color: var(--warn); border-color: var(--warn); }
.tag.info { color: var(--muted); border-color: var(--line); } .tag.ok { color: var(--ok); border-color: var(--ok); }
.flag { color: var(--bad); font-size: 12px; }
.empty { color: var(--muted); font-style: italic; }
.note { color: var(--muted); font-size: 12px; }
@media print { body { background: #fff; } main { box-shadow: none; margin: 0; max-width: none; padding: 0; }
  h2 { break-after: avoid; } tr { break-inside: avoid; } }
"""


def to_html(d) -> bytes:
    e = lambda x: html.escape(str(x if x is not None else ""))  # noqa: E731
    s, c = d["session"], d["counts"]
    out = [f"<!doctype html><html lang='en'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'>"
           f"<title>Installation report - {e(os.path.basename((d['installer'] or {}).get('exe') or 'NetWarden'))}</title><style>{CSS}</style></head><body><main>"]
    out.append("<h1>NetWarden installation report</h1>")
    out.append(f"<p class='sub'>What happened while installation mode was on, and what was flagged for analysis."
               f"{' <b>The session was still running when this report was made.</b>' if s['active'] else ''}</p>")
    inst = d["installer"] or {}
    ended = f" (ended by {e(s['ended_by'])})" if s.get("ended_by") else ""
    out.append("<div class='meta'>"
               f"<div>Installer</div><div><b>{e(os.path.basename(inst.get('exe', '')) or 'not identified')}</b> "
               f"<span class='mono'>{e(inst.get('exe', ''))}</span></div>"
               + (f"<div>Installer SHA-256</div><div class='mono'>{e(inst['sha256'])}</div>" if inst.get("sha256") else "")
               + (f"<div>Installer command</div><div class='mono'>{e(inst.get('cmd'))}</div>" if inst.get("cmd") else "")
               + f"<div>App folder(s)</div><div class='mono'>{'<br>'.join(e(r) for r in d['app_folders']) or '—'}</div>"
               f"<div>Started</div><div>{_t(s['started'])}</div><div>Finished</div><div>{_t(s['finished']) if s['finished'] else 'still running'}"
               f"{ended}</div>"
               f"<div>Duration</div><div>{_dur(s['started'], s['finished'])}</div>"
               f"<div>Computer</div><div>{e(d['computer'])} · {e(d['windows'])} · user {e(d['user'])}</div>"
               f"<div>Options</div><div>script tools blocked: {'yes' if s['options'].get('block_scripts') else 'no'} · "
               f"Defender scan: {'yes' if s['options'].get('scan') else 'no'} · installer blocked: {'yes' if s['options'].get('block_installer') else 'no'}</div>"
               f"<div>Report made</div><div>{_t(d['generated'])} by NetWarden {e(d['netwarden_version'])}</div></div>")
    r = d["risk"]
    out.append(f"<div class='risk {e(r['level'])}'><b>Overall: {e(r['level'])} risk</b> — {e(r['reason'])}.</div>")
    out.append("<div class='counts'>"
               f"<div><b>{c['programs']}</b>new programs</div><div><b>{c['blocked']}</b>blocked from the internet</div>"
               f"<div><b>{c['flagged_programs']}</b>programs flagged</div><div><b>{c['defender_threats']}</b>Defender threats</div>"
               f"<div><b>{c['serious_changes']}</b>serious changes open</div><div><b>{c['changes']}</b>system changes</div>"
               f"<div><b>{c['suspicious_commands']}</b>suspicious commands</div><div><b>{c['outside_folders']}</b>folders changed outside the app</div></div>")

    # flagged first: what an analyst should look at
    flagged = [p for p in d["programs"] if p["flags"]]
    serious = [f for f in d["changes"] if f["severity"] == "high"]
    out.append("<h2>1. Flagged for analysis</h2>")
    if not (flagged or serious or d["suspicious_commands"]):
        out.append("<p class='empty'>Nothing was flagged.</p>")
    else:
        out.append("<table><tr><th>What</th><th>Details</th></tr>")
        for p in flagged:
            out.append(f"<tr><td><span class='tag high'>Program</span><br><b>{e(p['name'])}</b></td><td><span class='mono'>{e(p['path'])}</span>"
                       + "".join(f"<div class='flag'>⚠ {e(f)}</div>" for f in p["flags"])
                       + (f"<div class='mono'>SHA-256 {e(p['sha256'])}</div>" if p["sha256"] else "") + "</td></tr>")
        for f in serious:
            out.append(f"<tr><td><span class='tag high'>{e(SEV_LABEL[f['severity']])}</span><br><b>{e(f['title'])}</b></td>"
                       f"<td>{e(f['detail'])}{' <b>(undone)</b>' if f.get('reverted') else ''}</td></tr>")
        for p in d["suspicious_commands"]:
            if any(f["cat"] == "command" and p["exe"] in f.get("item", {}).get("exe", "") for f in serious):
                continue
            out.append(f"<tr><td><span class='tag high'>Command</span><br><b>{e(os.path.basename(p['exe']))}</b></td>"
                       f"<td>It {e(p['why'])}.<div class='mono'>{e(p['cmd'])}</div></td></tr>")
        out.append("</table>")

    out.append("<h2>2. New programs</h2><p class='sub'>Programs that appeared, ran or were set to start during the installation. "
               "Look a fingerprint up with the VirusTotal link (nothing is uploaded).</p>")
    if d["programs"]:
        out.append("<table><tr><th>Program</th><th>Why it's listed</th><th>Checks</th><th>Internet</th></tr>")
        for p in d["programs"]:
            sig = p["signature"] or "not checked"
            sig_tag = "ok" if sig == "Valid" else "medium"
            out.append(
                f"<tr><td><b>{e(p['name'])}</b><div class='mono'>{e(p['path'])}</div>"
                f"{'<div class=note>file no longer exists</div>' if not p['exists'] else ''}"
                + (f"<div class='mono'>SHA-256 {e(p['sha256'])} · <a href='https://www.virustotal.com/gui/file/{e(p['sha256'])}'>VirusTotal</a></div>" if p["sha256"] else "")
                + f"</td><td>{e('; '.join(p['why']))}{' · it ran' if p['ran'] else ''}</td>"
                f"<td><span class='tag {sig_tag}'>{e('Signed' if sig == 'Valid' else sig)}</span> {e(p['publisher'] or '')}"
                f"<div>Defender: {e(p['defender'] or 'not scanned')}</div>"
                + (f"<div class='note'>entropy {e(p['entropy'])}</div>" if p["entropy"] is not None else "")
                + "".join(f"<div class='flag'>⚠ {e(f)}</div>" for f in p["flags"])
                + f"</td><td>{e(p['internet'])}</td></tr>")
        out.append("</table>")
    else:
        out.append("<p class='empty'>No new programs.</p>")

    out.append("<h2>3. System changes</h2><p class='sub'>Compared with the snapshot taken when installation mode started"
               f"{'' if s['snapshot_ok'] else ' (the snapshot could not be taken, so this list may be incomplete)'}.</p>")
    sys_changes = [f for f in d["changes"] if f["cat"] not in ("command", "program")]   # those are in 1 and 5
    if sys_changes:
        out.append("<table><tr><th></th><th>Change</th><th>When</th><th>Status</th></tr>")
        for f in sys_changes:
            out.append(f"<tr><td><span class='tag {e(f['severity'])}'>{e(SEV_LABEL[f['severity']])}</span></td>"
                       f"<td><b>{e(f['title'])}</b><div>{e(f['detail'])}</div></td><td>{_t(f['t'])}</td>"
                       f"<td>{'undone' if f.get('reverted') else 'still in place'}</td></tr>")
        out.append("</table>")
    else:
        out.append("<p class='empty'>No changes to startup entries, services, security settings or certificates.</p>")

    out.append("<h2>4. Changes outside the app's folder</h2><p class='sub'>Files created, changed or deleted outside the app's own "
               "folder while installation mode was on. Other programs running at the same time can appear here too.</p>")
    if d["outside_changes"]:
        out.append("<table><tr><th>Where</th><th>Folder</th><th>Files</th><th>Examples</th></tr>")
        for g in d["outside_changes"]:
            deleted = f" ({g['deleted']} deleted)" if g.get("deleted") else ""
            out.append(f"<tr><td><span class='tag {e(g['severity'])}'>{e(g['where'])}</span></td><td class='mono'>{e(g['folder'])}</td>"
                       f"<td>{g['count']}{deleted}</td>"
                       f"<td class='mono'>{e(', '.join(g['samples']))}</td></tr>")
        out.append("</table>")
    else:
        out.append("<p class='empty'>None.</p>")

    out.append("<h2>5. Programs the installer started</h2><p class='sub'>Every process started by the installer (and any "
               "suspicious command from other programs), with its full command line.</p>")
    if d["processes"]:
        out.append("<table><tr><th>Time</th><th>Program</th><th>Command line</th></tr>")
        for p in d["processes"]:
            out.append(f"<tr><td>{_t(p['t'])}</td><td><b>{e(os.path.basename(p['exe']))}</b><div class='mono'>{e(p['exe'])}</div>"
                       f"<div class='note'>{'started by the installer' if p.get('family') else 'other program'}</div></td>"
                       f"<td class='mono'>{e(p['cmd'])}" + (f"<div class='flag'>⚠ {e(p['why'])}</div>" if p.get("why") else "") + "</td></tr>")
        out.append("</table>")
    else:
        out.append("<p class='empty'>None recorded.</p>")

    out.append("<h2>About this report</h2><p class='note'>Made by NetWarden's installation mode. It shows what the installer and "
               "the programs it added did on this PC, and blocks or flags what looks risky; it does not prove a program is safe "
               "or malicious. Fingerprints (SHA-256) identify the exact files, so they can be checked with other tools. "
               "A machine-readable copy of this report is available as JSON from NetWarden (Pro > Install mode).</p>")
    out.append("</main></body></html>")
    return "".join(out).encode("utf-8")
