#!/usr/bin/env python3
"""End-to-end OpenSSL ECDSA P-256 sign/verify/tamper-reject/SPKI tests (scripts/sign_catalog.py)."""

from __future__ import annotations

import base64
import subprocess
import tempfile
import unittest
from pathlib import Path

from scripts.sign_catalog import (
    export_spki_base64,
    list_pinned_public_keys,
    main as sign_main,
    sign_file,
    verify_file,
    verify_file_against_dir,
)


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

    def test_public_keys_dir_multi_key_rotation_and_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="oronix-mirrors-rot-") as tmp:
            tmp_dir = Path(tmp)
            keys_dir = tmp_dir / "keys"
            keys_dir.mkdir()
            priv_dir = tmp_dir / "priv"
            priv_dir.mkdir()

            priv1, pub1 = _gen_p256_keypair(priv_dir, "k1")
            priv2, pub2 = _gen_p256_keypair(priv_dir, "k2")
            priv3, pub3 = _gen_p256_keypair(priv_dir, "k3")

            k1_pinned = keys_dir / "mirrors-k1.pub.pem"
            k2_pinned = keys_dir / "mirrors-k2.pub.pem"
            k1_pinned.write_bytes(pub1.read_bytes())
            k2_pinned.write_bytes(pub2.read_bytes())
            # Non-matching filename must never be trusted by --public-keys-dir
            (keys_dir / "other-k3.pub.pem").write_bytes(pub3.read_bytes())
            (keys_dir / "README.md").write_text("# keys\n", encoding="utf-8")

            self.assertEqual(list_pinned_public_keys(keys_dir), [k1_pinned, k2_pinned])

            payload = tmp_dir / "index.json"
            original_payload = '{"format":"oronix-mirrors","schemaVersion":1,"catalogSeq":2}\n'
            payload.write_text(original_payload, encoding="utf-8")

            sig_k1 = tmp_dir / "k1.sig"
            sig_k2 = tmp_dir / "k2.sig"
            sig_k3 = tmp_dir / "k3.sig"
            sign_file(payload, sig_k1, priv1)
            sign_file(payload, sig_k2, priv2)
            sign_file(payload, sig_k3, priv3)

            # Both pinned keys (k1 and k2) verify cleanly during rotation window
            self.assertEqual(verify_file_against_dir(payload, sig_k1, keys_dir), k1_pinned)
            self.assertEqual(verify_file_against_dir(payload, sig_k2, keys_dir), k2_pinned)
            self.assertEqual(
                sign_main(
                    ["verify", "--input", str(payload), "--signature", str(sig_k1), "--public-keys-dir", str(keys_dir)]
                ),
                0,
            )
            self.assertEqual(
                sign_main(
                    ["verify", "--input", str(payload), "--signature", str(sig_k2), "--public-keys-dir", str(keys_dir)]
                ),
                0,
            )

            # Unpinned key (k3) fails closed even though other-k3.pub.pem sits in keys_dir
            self.assertIsNone(verify_file_against_dir(payload, sig_k3, keys_dir))
            self.assertEqual(
                sign_main(
                    ["verify", "--input", str(payload), "--signature", str(sig_k3), "--public-keys-dir", str(keys_dir)]
                ),
                1,
            )

            # Tampered payload fails against both pinned keys
            payload.write_text('{"format":"oronix-mirrors","schemaVersion":1,"catalogSeq":9}\n', encoding="utf-8")
            self.assertIsNone(verify_file_against_dir(payload, sig_k1, keys_dir))
            self.assertIsNone(verify_file_against_dir(payload, sig_k2, keys_dir))
            payload.write_text(original_payload, encoding="utf-8")

            # After retiring k1, k2 still verifies while k1 now fails closed
            k1_pinned.unlink()
            self.assertIsNone(verify_file_against_dir(payload, sig_k1, keys_dir))
            self.assertEqual(verify_file_against_dir(payload, sig_k2, keys_dir), k2_pinned)
            self.assertEqual(
                sign_main(
                    ["verify", "--input", str(payload), "--signature", str(sig_k2), "--public-keys-dir", str(keys_dir)]
                ),
                0,
            )
            self.assertEqual(
                sign_main(
                    ["verify", "--input", str(payload), "--signature", str(sig_k1), "--public-keys-dir", str(keys_dir)]
                ),
                1,
            )

            # Empty directory and missing directory both fail closed
            empty_dir = tmp_dir / "empty_keys"
            empty_dir.mkdir()
            self.assertIsNone(verify_file_against_dir(payload, sig_k2, empty_dir))
            self.assertEqual(
                sign_main(
                    ["verify", "--input", str(payload), "--signature", str(sig_k2), "--public-keys-dir", str(empty_dir)]
                ),
                1,
            )
            missing_dir = tmp_dir / "does_not_exist"
            self.assertIsNone(verify_file_against_dir(payload, sig_k2, missing_dir))
            self.assertEqual(
                sign_main(
                    [
                        "verify",
                        "--input",
                        str(payload),
                        "--signature",
                        str(sig_k2),
                        "--public-keys-dir",
                        str(missing_dir),
                    ]
                ),
                1,
            )


if __name__ == "__main__":
    unittest.main()
