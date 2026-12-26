"""Release signing: Ed25519 against the RFC 8032 test vectors, and the release manifest check.

    python tests/test_signing.py          (from the repository root)
"""
import pathlib
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from netwarden import ed25519, release  # noqa: E402

ok = lambda c, m: print(("PASS " if c else "FAIL ") + m) or (c or sys.exit(1))  # noqa: E731

# RFC 8032, section 7.1, tests 1-3
VECTORS = [
    ("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
     "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "",
     "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"),
    ("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
     "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", "72",
     "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"),
    ("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
     "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025", "af82",
     "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"),
]
for i, (sk, pk, msg, sig) in enumerate(VECTORS, 1):
    sk, pk, msg, sig = (bytes.fromhex(x) for x in (sk, pk, msg, sig))
    ok(ed25519.public_key(sk) == pk, f"RFC 8032 test {i}: public key")
    ok(ed25519.sign(sk, msg) == sig, f"RFC 8032 test {i}: signature")
    ok(ed25519.verify(pk, msg, sig), f"RFC 8032 test {i}: verifies")
    ok(not ed25519.verify(pk, msg + b"x", sig), f"RFC 8032 test {i}: a changed message fails")
    bad = bytearray(sig)
    bad[5] ^= 1
    ok(not ed25519.verify(pk, msg, bytes(bad)), f"RFC 8032 test {i}: a changed signature fails")

# the release manifest: sign a fake release, then tamper with it
secret = bytes(range(32))
pub = ed25519.public_key(secret)
root = pathlib.Path(tempfile.mkdtemp())
(root / "netwarden").mkdir()
(root / "installer").mkdir()
(root / "netwarden" / "__init__.py").write_text('__version__ = "9.9.9"\n')
(root / "netwarden" / "engine.py").write_bytes(b"print('hi')\r\n")         # CRLF: hashed as LF
(root / "installer" / "install.ps1").write_text("Write-Host hi\n")
for f in ("requirements.txt", "README.md", "LICENSE", "cleanup.bat", "cleanup.ps1"):
    (root / f).write_text(f + "\n")
release.write_signed_manifest(root, secret)
ok(release.verify_release(root, pub, "9.9.9") is None, "a correctly signed release passes")
ok("version" in (release.verify_release(root, pub, "9.9.8") or ""), "a release claiming another version fails")
(root / "netwarden" / "engine.py").write_bytes(b"print('hi')\n")             # LF vs CRLF: same content
ok(release.verify_release(root, pub, "9.9.9") is None, "line-ending differences don't matter")
(root / "netwarden" / "engine.py").write_bytes(b"print('pwned')\n")
ok("engine.py" in (release.verify_release(root, pub, "9.9.9") or ""), "a modified file is caught")
(root / "netwarden" / "engine.py").write_bytes(b"print('hi')\n")
(root / "netwarden" / "evil.py").write_text("x")
ok("evil.py" in (release.verify_release(root, pub, "9.9.9") or ""), "an extra (unlisted) file is caught")
(root / "netwarden" / "evil.py").unlink()
other = ed25519.public_key(bytes(32))
ok("signature" in (release.verify_release(root, other, "9.9.9") or ""), "a release signed with another key fails")
(root / "release.sig").unlink()
ok("not signed" in (release.verify_release(root, pub, "9.9.9") or ""), "an unsigned release fails")
print("all signing tests passed")
