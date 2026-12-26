"""Sign a NetWarden release (run by release.ps1, or by hand from the repository root):

    python scripts/sign_release.py            writes release-manifest.json + release.sig
    python scripts/sign_release.py --new-key  creates the release key (once; then put the printed
                                              public key into netwarden/release.py)

The private key lives in %USERPROFILE%\\.netwarden\\release-signing.key, never in the repository.
Back it up somewhere safe: without it you can't publish updates that installed copies accept.
"""
import os
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from netwarden import ed25519, release  # noqa: E402

KEY = pathlib.Path(os.environ.get("NETWARDEN_RELEASE_KEY") or pathlib.Path.home() / ".netwarden" / "release-signing.key")


def main():
    if "--new-key" in sys.argv:
        if KEY.exists():
            sys.exit(f"A release key already exists at {KEY}; refusing to overwrite it.")
        KEY.parent.mkdir(parents=True, exist_ok=True)
        secret = os.urandom(32)
        KEY.write_text(secret.hex() + "\n", encoding="ascii")
        pub = ed25519.public_key(secret).hex()
        src = (ROOT / "netwarden" / "release.py").read_text(encoding="utf-8")
        src = re.sub(r'RELEASE_PUBLIC_KEY = "[0-9a-f]*"', f'RELEASE_PUBLIC_KEY = "{pub}"', src)
        (ROOT / "netwarden" / "release.py").write_text(src, encoding="utf-8", newline="\n")
        print(f"Created {KEY}\nPublic key {pub} written to netwarden/release.py\nBACK UP THE KEY FILE.")
        return
    if not KEY.exists():
        sys.exit(f"No release key at {KEY}. Create one with: python scripts/sign_release.py --new-key")
    secret = bytes.fromhex(KEY.read_text(encoding="ascii").strip())
    pub = ed25519.public_key(secret).hex()
    if pub != release.RELEASE_PUBLIC_KEY:
        sys.exit("This key doesn't match RELEASE_PUBLIC_KEY in netwarden/release.py: installed copies would refuse the update.")
    m = release.write_signed_manifest(ROOT, secret)
    err = release.verify_release(ROOT, bytes.fromhex(pub), m["version"])
    if err:
        sys.exit(f"Self-check failed: {err}")
    print(f"Signed NetWarden {m['version']}: {len(m['files'])} files -> {release.MANIFEST}, {release.SIGNATURE}")


if __name__ == "__main__":
    main()
