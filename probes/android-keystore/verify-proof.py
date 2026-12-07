#!/usr/bin/env python3
"""Verify only the fixed D.4 diagnostic vector and a copied public proof."""
import argparse
import base64
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile

PAYLOAD = b"BITA U1-D.4 hardware diagnostic ONLY\nfixed synthetic payload 01\n"
LIMIT = 8192


def unique_dict(items):
    result = dict(items)
    if len(result) != len(items):
        raise ValueError("Duplicate JSON field")
    return result


def decode(value, minimum, maximum):
    if not isinstance(value, str):
        raise ValueError("Base64 string expected")
    raw = base64.b64decode(value, validate=True)
    if not minimum <= len(raw) <= maximum or base64.b64encode(raw).decode() != value:
        raise ValueError("Noncanonical base64 or wrong size")
    return raw


def verify(path):
    with open(path, "rb") as source:
        serialized = source.read(LIMIT + 1)
    if len(serialized) > LIMIT:
        raise ValueError("Proof too large")
    proof = json.loads(serialized.decode("utf-8"), object_pairs_hook=unique_dict)
    if not isinstance(proof, dict) or set(proof) != {"public_key_der_b64", "signature_b64"}:
        raise ValueError("Unexpected proof schema")
    der = decode(proof["public_key_der_b64"], 400, 650)
    signature = decode(proof["signature_b64"], 384, 384)
    with tempfile.TemporaryDirectory(prefix="bita-d4-proof-") as work:
        tmp = Path(work)
        (tmp / "public.der").write_bytes(der)
        (tmp / "sig.dat").write_bytes(signature)
        (tmp / "fixed.txt").write_bytes(PAYLOAD)
        pub = subprocess.run(
            ["openssl", "pkey", "-pubin", "-inform", "DER", "-in", str(tmp / "public.der"), "-text_pub", "-noout"],
            capture_output=True, check=True, timeout=15, text=True,
        )
        if "Public-Key: (3072 bit)" not in pub.stdout.splitlines():
            raise ValueError("Public key has the wrong size")
        subprocess.run(["openssl", "pkey", "-pubin", "-inform", "DER", "-in", str(tmp / "public.der"),
                        "-out", str(tmp / "public.pem")], capture_output=True, check=True, timeout=15)
        subprocess.run(["openssl", "dgst", "-sha256", "-verify", str(tmp / "public.pem"),
                        "-signature", str(tmp / "sig.dat"), "-sigopt", "rsa_padding_mode:pkcs1",
                        str(tmp / "fixed.txt")], capture_output=True, check=True, timeout=15)
    print("Fixed diagnostic vector verified with RSA-3072 / SHA-256 / PKCS1 v1.5.")
    print("Payload SHA-256:", hashlib.sha256(PAYLOAD).hexdigest())
    print("Public DER SHA-256:", hashlib.sha256(der).hexdigest())
    print("This verifies cryptography only, not Android or hardware identity.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("public_proof")
    try:
        verify(parser.parse_args().public_proof)
    except (ValueError, OSError, subprocess.SubprocessError) as exc:
        raise SystemExit("Diagnostic proof rejected: " + type(exc).__name__) from None
