#!/usr/bin/env python3
"""Offline check of the actual Android SDK AAPT2/apksigner and the release baseline validator.

The generated app is just a fixture and isn't an executable BITA build. Temporary private material
is deleted. Run from any directory: python3 tests/signed_baseline_fixture.py
    /path/to/build-tools/36.0.0 /path/to/platforms/android-36/android.jar
"""
import base64
import hashlib
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from catalog import protocol as release

BUILD = "bita-qa-fixture-a"
RUNTIME = "godot-4.7.2-arm64-bita-u1b-1"
URL = "https://github.com/TacTicRush/bita-update/releases/download/u1-1-fixture/game.pck"


def run(*args, env=None):
    return subprocess.check_output(args, stderr=subprocess.STDOUT, env=env)


def digest(path):
    with path.open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


def rejected(name, callback):
    try:
        callback()
    except (ValueError, subprocess.CalledProcessError):
        print(f"PASS {name}")
    else:
        raise AssertionError(name)


def main():
    sdk, platform = map(Path, sys.argv[1:])
    aapt, signer = sdk / "aapt2", sdk / "apksigner"
    with tempfile.TemporaryDirectory(prefix="bita-real-signed-fixture-") as work:
        root = Path(work)
        assets = root / "assets"
        assets.mkdir()
        pubs = {}
        for role in ("owner", "internal"):
            pem = root / f"{role}.pem"
            run("openssl", "genpkey", "-quiet", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:3072", "-out", pem)
            pubs[role] = base64.b64encode(run("openssl", "pkey", "-in", pem, "-pubout", "-outform", "DER")).decode()
        manifest = root / "AndroidManifest.xml"
        manifest.write_text('<manifest xmlns:android="http://schemas.android.com/apk/res/android" '
                            'package="org.bita.fixture"><application android:hasCode="false"/></manifest>')
        password = secrets.token_hex(24)
        env = os.environ | {"BITA_FIXTURE_PASSWORD": password}
        keystore = root / "qa.p12"
        run("keytool", "-genkeypair", "-alias", "qa", "-keyalg", "RSA", "-keysize", "3072",
            "-keystore", keystore, "-storetype", "PKCS12", "-dname", "CN=BITA D.0 fixture",
            "-storepass:env", "BITA_FIXTURE_PASSWORD", "-validity", "1", env=env)
        certificate = run("keytool", "-exportcert", "-alias", "qa", "-keystore", keystore,
                          "-storepass:env", "BITA_FIXTURE_PASSWORD", env=env)
        cert_hash = hashlib.sha256(certificate).hexdigest()

        exact = assets / "baseline.pck"
        exact.write_bytes(b"GDPC" + b"\x00embedded A fixture\n" * 10000)
        unsigned, apk = root / "unsigned.apk", root / "signed.apk"

        def build(channel, store=True):
            unsigned.unlink(missing_ok=True)
            apk.unlink(missing_ok=True)
            (assets / "bita-updater.properties").write_text(
                f"baseline_build={BUILD}\nbaseline_sequence=1\nruntime={RUNTIME}\nlauncher=2\nchannel={channel}\n"
                f"key.owner={pubs['owner']}\nkey.internal={pubs['internal']}\n")
            run(aapt, "link", "-o", unsigned, "-I", platform, "--manifest", manifest,
                "--min-sdk-version", "26", "--target-sdk-version", "36", "-A", assets,
                *(["-0", "pck"] if store else []))
            run(signer, "sign", "--ks", keystore, "--ks-key-alias", "qa", "--ks-pass", "env:BITA_FIXTURE_PASSWORD",
                "--v1-signing-enabled", "false", "--v3-signing-enabled", "false", "--out", apk, unsigned, env=env)
            return {"sequence": 1, "size": exact.stat().st_size, "sha256": digest(exact), "version": "fixture",
                    "apk_sha256": digest(apk), "build_id": BUILD, "min_launcher": 2,
                    "runtime": RUNTIME, "url": URL}

        def inspect(meta, cert=cert_hash):
            return release.inspect_apk(apk, meta, pubs["owner"], pubs["internal"], signer, cert)

        data = build("owner")
        result = inspect(data)
        assert result["sha256"] == digest(exact) and result["size"] == exact.stat().st_size and result["apk_sha256"] == digest(apk)
        print(f"PASS real APK v2, stored exact A: SHA-256={result['sha256']} bytes={result['size']}")
        rejected("real APK with wrong pinned certificate", lambda: inspect(data, "0" * 64))
        rejected("real APK with different authoritative PCK SHA", lambda: inspect(data | {"sha256": "1" * 64}))
        rejected("real APK with different authoritative APK SHA", lambda: inspect(data | {"apk_sha256": "2" * 64}))
        rejected("validly signed Internal APK cannot be Owner A", lambda: inspect(build("internal")))
        data = build("owner",store=False)
        with zipfile.ZipFile(apk) as ar:
            assert ar.getinfo(release.APK_MEMBER).compress_type == zipfile.ZIP_DEFLATED
        rejected("compressed signed APK cannot register a seekable baseline", lambda: inspect(data))
        print("BITA_EMBEDDED_APK_REAL 6/6")


if __name__ == "__main__":
    main()
