#!/usr/bin/env python3
"""End-to-end OpenSSL ECDSA P-256 sign/verify/tamper-reject/SPKI tests (scripts/sign_catalog.py)."""

from __future__ import annotations

import base64
import subprocess
import tempfile
import unittest
from pathlib import Path

from scripts.sign_catalog import export_spki_base64, main as sign_main, sign_file, verify_file


def _gen_p256_keypair(directory: Path, prefix: str) -> tuple[Path, Path]:
    priv = directory / f"{prefix}.key"
    pub = directory / f"{prefix}.pub.pem"
    subprocess.run(
        ["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(priv)],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        ["openssl", "ec", "-in", str(priv), "-pubout", "-out", str(pub)],
        check=True,
        capture_output=True,
    )
    return priv, pub


class SignCatalogTests(unittest.TestCase):
    def test_ecdsa_p256_sign_verify_tamper_wrong_key_and_spki(self) -> None:
        with tempfile.TemporaryDirectory(prefix="oronix-mirrors-sign-") as tmp:
            tmp_dir = Path(tmp)
            priv1, pub1 = _gen_p256_keypair(tmp_dir, "k1")
            _priv2, pub2 = _gen_p256_keypair(tmp_dir, "k2")

            payload = tmp_dir / "index.json"
            payload.write_text('{"format":"oronix-mirrors","schemaVersion":1,"catalogSeq":1}\n', encoding="utf-8")
            sig = tmp_dir / "index.json.sig"

            b64 = sign_file(payload, sig, priv1)
            raw_sig_text = sig.read_text(encoding="ascii")
            self.assertTrue(raw_sig_text.endswith("\n"))
            self.assertEqual(raw_sig_text.count("\n"), 1)
            self.assertEqual(raw_sig_text.strip(), b64)
            self.assertGreater(len(b64), 64)

            # Exact payload + matching public key succeeds
            self.assertTrue(verify_file(payload, sig, pub1))

            # Wrong public key fails
            self.assertFalse(verify_file(payload, sig, pub2))

            # Tampering a single byte fails
            payload.write_text('{"format":"oronix-mirrors","schemaVersion":1,"catalogSeq":2}\n', encoding="utf-8")
            self.assertFalse(verify_file(payload, sig, pub1))

            # Restore payload and verify malformed/non-canonical signatures fail
            payload.write_text('{"format":"oronix-mirrors","schemaVersion":1,"catalogSeq":1}\n', encoding="utf-8")
            bad_sig = tmp_dir / "bad.sig"
            bad_sig.write_text("not!!base64\n", encoding="ascii")
            self.assertFalse(verify_file(payload, bad_sig, pub1))

            multiline_sig = tmp_dir / "multiline.sig"
            multiline_sig.write_text(b64[:20] + "\n" + b64[20:] + "\n", encoding="ascii")
            self.assertFalse(verify_file(payload, multiline_sig, pub1))

            # SPKI export yields valid P-256 SubjectPublicKeyInfo (91 bytes DER -> 124 chars Base64)
            spki = export_spki_base64(pub1)
            der = base64.b64decode(spki, validate=True)
            self.assertEqual(len(der), 91)
            self.assertEqual(base64.b64encode(der).decode("ascii"), spki)

            # CLI smoke check
            sig_cli = tmp_dir / "cli.sig"
            self.assertEqual(
                sign_main(["sign", "--input", str(payload), "--output", str(sig_cli), "--private-key", str(priv1)]),
                0,
            )
            self.assertEqual(
                sign_main(["verify", "--input", str(payload), "--signature", str(sig_cli), "--public-key", str(pub1)]),
                0,
            )
            self.assertEqual(
                sign_main(["verify", "--input", str(payload), "--signature", str(sig_cli), "--public-key", str(pub2)]),
                1,
            )
            self.assertEqual(sign_main(["spki", "--public-key", str(pub1)]), 0)


if __name__ == "__main__":
    unittest.main()
