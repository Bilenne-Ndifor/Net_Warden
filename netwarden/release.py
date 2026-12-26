"""Signed releases. Each release carries release-manifest.json (the SHA-256 of every file the installer
uses) and release.sig (an Ed25519 signature of that manifest by the NetWarden release key). The updater
installs a download only if the signature is valid for RELEASE_PUBLIC_KEY, the version matches, every
file matches its fingerprint and no unlisted file was added.

Line endings are normalised (CRLF -> LF) before hashing, because GitHub archives and Windows checkouts
may store text files either way; that can't change what the code does.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

from . import ed25519

# The public half of the release key (the private half never leaves the maintainer's PC).
RELEASE_PUBLIC_KEY = "c5f0ced1d564a3f1dd33c79a0f4a49880b28b8be1f78885aff548d2e35ddac30"  # set by scripts/sign_release.py --new-key
MANIFEST, SIGNATURE = "release-manifest.json", "release.sig"
TREES = ("netwarden", "installer")
FILES = ("requirements.txt", "README.md", "LICENSE", "cleanup.bat", "cleanup.ps1")
SKIP_PARTS = {"__pycache__", ".pytest_cache"}


def _hash(path: Path) -> str:
    data = path.read_bytes()
    if b"\0" not in data[:8192]:
        data = data.replace(b"\r\n", b"\n")
    return hashlib.sha256(data).hexdigest()


def release_files(root: Path):
    root = Path(root)
    out = []
    for t in TREES:
        for f in sorted((root / t).rglob("*")):
            if f.is_file() and not (SKIP_PARTS & set(f.relative_to(root).parts)) and f.suffix != ".pyc":
                out.append(f.relative_to(root).as_posix())
    out += [f for f in FILES if (root / f).is_file()]
    return out


def _version(root: Path):
    import re
    m = re.search(r'__version__\s*=\s*"([0-9.]+)"', (Path(root) / "netwarden" / "__init__.py").read_text(encoding="utf-8"))
    return m.group(1) if m else None


def build_manifest(root: Path) -> bytes:
    root = Path(root)
    files = {rel: _hash(root / rel) for rel in release_files(root)}
    return json.dumps({"version": _version(root), "files": files}, indent=1, sort_keys=True).encode() + b"\n"


def write_signed_manifest(root: Path, secret: bytes):
    root = Path(root)
    manifest = build_manifest(root)
    (root / MANIFEST).write_bytes(manifest)
    (root / SIGNATURE).write_text(ed25519.sign(secret, manifest).hex() + "\n", encoding="ascii")
    return json.loads(manifest)


def verify_release(root: Path, public_key: bytes, expected_version: str):
    """None if the release at `root` is genuine, otherwise the reason it isn't."""
    root = Path(root)
    mp, sp = root / MANIFEST, root / SIGNATURE
    if not mp.is_file() or not sp.is_file():
        return "the update is not signed"
    manifest = mp.read_bytes()
    try:
        sig = bytes.fromhex(sp.read_text(encoding="ascii").strip())
    except ValueError:
        return "the update's signature is unreadable"
    for candidate in (manifest, manifest.replace(b"\r\n", b"\n")):
        if ed25519.verify(public_key, candidate, sig):
            break
    else:
        return "the update's signature doesn't match the NetWarden release key"
    m = json.loads(manifest)
    if m.get("version") != expected_version or _version(root) != expected_version:
        return f"the signed version ({m.get('version')}) doesn't match the update ({expected_version})"
    listed = m.get("files", {})
    for rel, digest in listed.items():
        f = root / rel
        if not f.is_file():
            return f"a signed file is missing: {rel}"
        if _hash(f) != digest:
            return f"a file was modified after signing: {rel}"
    extra = [rel for rel in release_files(root) if rel not in listed]
    if extra:
        return f"unsigned file(s) were added: {', '.join(extra[:5])}"
    return None
