#!/usr/bin/env python3
"""Detached ECDSA P-256 (SHA256withECDSA) catalog signing and verification via OpenSSL CLI.

Pure Python 3 standard library + system `openssl` binary (zero external Python crypto deps).
Produces a single-line standard Base64 ASN.1 DER signature + trailing newline over exact raw
UTF-8 bytes of `catalog/v1/index.json` so Java 11 / Android API 29+ can verify directly with
`Signature.getInstance("SHA256withECDSA")`.
"""

from __future__ import annotations

import argparse
import base64
import subprocess
import tempfile
from pathlib import Path


def _run_openssl(args: list[str]) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        ["openssl", *args],
        capture_output=True,
        check=False,
    )


def sign_file(input_path: Path, output_sig_path: Path, private_key_path: Path) -> str:
    """Sign exact raw bytes of `input_path` and write Base64 DER signature to `output_sig_path`."""
    if not input_path.is_file():
        raise FileNotFoundError(f"Input file not found: {input_path}")
    if not private_key_path.is_file():
        raise FileNotFoundError(f"Private key not found: {private_key_path}")

    with tempfile.NamedTemporaryFile(prefix="oronix-mirrors-sig-", suffix=".der", delete=True) as tmp:
        proc = _run_openssl(
            [
                "dgst",
                "-sha256",
                "-sign",
                str(private_key_path),
                "-out",
                tmp.name,
                str(input_path),
            ]
        )
        if proc.returncode != 0:
            raise RuntimeError(
                f"openssl sign failed (rc={proc.returncode}): {proc.stderr.decode('utf-8', 'replace')}"
            )
        der_bytes = Path(tmp.name).read_bytes()

    b64 = base64.b64encode(der_bytes).decode("ascii")
    output_sig_path.parent.mkdir(parents=True, exist_ok=True)
    output_sig_path.write_text(b64 + "\n", encoding="ascii")
    return b64


def _decode_canonical_signature(signature_path: Path) -> bytes | None:
    try:
        raw_text = signature_path.read_text(encoding="ascii")
    except UnicodeDecodeError:
        return None

    b64_text = raw_text.rstrip("\n")
    if not b64_text or "\n" in b64_text or "\r" in b64_text or b64_text != b64_text.strip():
        return None
    try:
        der_bytes = base64.b64decode(b64_text, validate=True)
    except Exception:
        return None
    if not der_bytes or base64.b64encode(der_bytes).decode("ascii") != b64_text:
        return None
    return der_bytes


def list_pinned_public_keys(public_keys_dir: Path) -> list[Path]:
    """Return sorted `mirrors-*.pub.pem` files in `public_keys_dir` (empty if missing)."""
    if not public_keys_dir.is_dir():
        return []
    return sorted(p for p in public_keys_dir.glob("mirrors-*.pub.pem") if p.is_file())


def verify_file(input_path: Path, signature_path: Path, public_key_path: Path) -> bool:
    """Verify single-line canonical Base64 DER signature against exact raw bytes of `input_path`."""
    if not input_path.is_file():
        raise FileNotFoundError(f"Input file not found: {input_path}")
    if not signature_path.is_file():
        raise FileNotFoundError(f"Signature file not found: {signature_path}")
    if not public_key_path.is_file():
        raise FileNotFoundError(f"Public key not found: {public_key_path}")

    der_bytes = _decode_canonical_signature(signature_path)
    if der_bytes is None:
        return False

    with tempfile.NamedTemporaryFile(prefix="oronix-mirrors-verify-", suffix=".der", delete=True) as tmp:
        Path(tmp.name).write_bytes(der_bytes)
        proc = _run_openssl(
            [
                "dgst",
                "-sha256",
                "-verify",
                str(public_key_path),
                "-signature",
                tmp.name,
                str(input_path),
            ]
        )
        return proc.returncode == 0


def verify_file_against_dir(input_path: Path, signature_path: Path, public_keys_dir: Path) -> Path | None:
    """Verify against every `mirrors-*.pub.pem` in `public_keys_dir`; return matched key or None (fail closed)."""
    if not input_path.is_file():
        raise FileNotFoundError(f"Input file not found: {input_path}")
    if not signature_path.is_file():
        raise FileNotFoundError(f"Signature file not found: {signature_path}")

    keys = list_pinned_public_keys(public_keys_dir)
    if not keys:
        return None

    der_bytes = _decode_canonical_signature(signature_path)
    if der_bytes is None:
        return None

    with tempfile.NamedTemporaryFile(prefix="oronix-mirrors-verify-", suffix=".der", delete=True) as tmp:
        Path(tmp.name).write_bytes(der_bytes)
        for key_path in keys:
            proc = _run_openssl(
                [
                    "dgst",
                    "-sha256",
                    "-verify",
                    str(key_path),
                    "-signature",
                    tmp.name,
                    str(input_path),
                ]
            )
            if proc.returncode == 0:
                return key_path
    return None


def export_spki_base64(public_key_path: Path) -> str:
    """Return raw SPKI Base64 string suitable for Java X509EncodedKeySpec pinning."""
    if not public_key_path.is_file():
        raise FileNotFoundError(f"Public key not found: {public_key_path}")
    lines = [
        line.strip()
        for line in public_key_path.read_text(encoding="ascii").splitlines()
        if line.strip() and not line.strip().startswith("-----")
    ]
    raw = "".join(lines)
    if not raw:
        raise ValueError(f"Empty PEM public key: {public_key_path}")
    decoded = base64.b64decode(raw, validate=True)
    if base64.b64encode(decoded).decode("ascii") != raw:
        raise ValueError(f"Non-canonical Base64 in public key: {public_key_path}")
    return raw


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Sign or verify Oronix Mirrors Catalog v1 with ECDSA P-256.")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_sign = sub.add_parser("sign", help="Sign catalog index.json into index.json.sig")
    p_sign.add_argument("--input", type=Path, required=True)
    p_sign.add_argument("--output", type=Path, required=True)
    p_sign.add_argument("--private-key", type=Path, required=True)

    p_verify = sub.add_parser("verify", help="Verify catalog index.json against index.json.sig")
    p_verify.add_argument("--input", type=Path, required=True)
    p_verify.add_argument("--signature", type=Path, required=True)
    key_group = p_verify.add_mutually_exclusive_group(required=True)
    key_group.add_argument("--public-key", type=Path, help="Single PEM public key file")
    key_group.add_argument(
        "--public-keys-dir",
        type=Path,
        help="Directory of pinned mirrors-*.pub.pem public keys (any match succeeds)",
    )

    p_spki = sub.add_parser("spki", help="Print compact SPKI Base64 for pinning in Oronix Java")
    p_spki.add_argument("--public-key", type=Path, required=True)

    args = parser.parse_args(argv)
    if args.cmd == "sign":
        b64 = sign_file(args.input, args.output, args.private_key)
        print(f"Signed {args.input} -> {args.output} ({len(b64)} chars base64)")
        return 0
    if args.cmd == "verify":
        if args.public_keys_dir is not None:
            matched = verify_file_against_dir(args.input, args.signature, args.public_keys_dir)
            if matched is not None:
                print(f"OK: signature verification for {args.input} (matched {matched.name})")
                return 0
            print(f"FAIL: signature verification for {args.input} (no matching mirrors-*.pub.pem in {args.public_keys_dir})")
            return 1
        ok = verify_file(args.input, args.signature, args.public_key)
        print(f"{'OK' if ok else 'FAIL'}: signature verification for {args.input}")
        return 0 if ok else 1
    if args.cmd == "spki":
        print(export_spki_base64(args.public_key))
        return 0
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
