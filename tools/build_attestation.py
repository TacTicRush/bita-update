#!/usr/bin/env python3
"""Stage and sign an allowlisted BITA release batch; run only on the trusted private build workstation.

No network, no GitHub credentials, no export, no use of paths from metadata.
"""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile

CATALOG = "TacTicRush/bita-update"
KIND = "bita-release-only-build"
RUNTIME = "godot-4.7.2-arm64-bita-u1b-1"
PLAYABLE = ("project.godot", "export_presets.cfg", "default_bus_layout.tres", "assets", "scenes", "scripts", "story")
SAVE = b"scripts/systems/save_manager.gd"
STAMP = re.compile(rb'^const BUILD_ID := "([A-Za-z0-9._-]{1,128})"$', re.MULTILINE)
SHA1 = re.compile(r"[0-9a-f]{40}\Z")
SHA256 = re.compile(r"[0-9a-f]{64}\Z")
SAFE_BRANCHES = {"refs/heads/experiment/borov-architecture-pilot",
                 "refs/remotes/origin/experiment/borov-architecture-pilot"}
MAX_PCK = 2 ** 31 - 1
MAX_APK = 2 ** 31 - 1


def unique_pairs(items):
    result = {}
    for key, value in items:
        if key in result:
            raise ValueError(f"duplicate JSON key {key}")
        result[key] = value
    return result


def git(repo, *args):
    return subprocess.check_output(["git", "-C", str(repo), *args], stderr=subprocess.DEVNULL, timeout=60)


def commit(repo, ref):
    value = git(repo, "rev-parse", "--verify", "--end-of-options", ref + "^{commit}").decode().strip()
    if not SHA1.fullmatch(value):
        raise ValueError("unsupported private Git revision")
    return value


def fingerprint(repo, sha):
    source = git(repo, "show", sha + ":" + SAVE.decode())
    stamps = STAMP.findall(source)
    if len(stamps) != 1:
        raise ValueError("source must contain exactly one supported BUILD_ID")
    source_hash = hashlib.sha256(STAMP.sub(b'const BUILD_ID := ""', source)).hexdigest().encode()
    tree = hashlib.sha256()
    for entry in git(repo, "ls-tree", "-r", "-z", sha, "--", *PLAYABLE).split(b"\0"):
        if not entry:
            continue
        description, path = entry.split(b"\t", 1)
        if path.startswith(b"assets/pixel/source/"):
            continue
        if path == SAVE:
            mode, kind, _ = description.split()
            description = b" ".join((mode, kind, source_hash))
        tree.update(description + b"\t" + path + b"\0")
    return stamps[0].decode(), tree.hexdigest()


def take_file(directory, name, cap):
    p = directory / name
    fd = os.open(p, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    f = os.fdopen(fd, "rb")
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode) or not 1 <= st.st_size <= cap:
        f.close()
        raise ValueError(f"{name} must be a regular nonempty in-budget file")
    return f


def copy_identity(src, destination, name, cap, is_pck=False):
    collected = 0
    digest = hashlib.sha256()
    with take_file(src, name, cap) as read, (destination / name).open("xb") as target:
        before = os.fstat(read.fileno())
        if is_pck:
            if read.read(4) != b"GDPC":
                raise ValueError("not a Godot PCK")
            read.seek(0)
        while part := read.read(1024 * 1024):
            collected += len(part)
            if collected > cap:
                raise ValueError("artifact mutated past size limit")
            digest.update(part)
            target.write(part)
        after = os.fstat(read.fileno())
        if (before.st_size != collected or after.st_size != collected
                or before.st_mtime_ns != after.st_mtime_ns or before.st_ctime_ns != after.st_ctime_ns):
            raise ValueError("artifact changed during staging")
        target.flush()
        os.fsync(target.fileno())
    return {"size": collected, "sha256": digest.hexdigest()}


def ssl(*args, input=None, prompt=False):
    # For an encrypted local key OpenSSL may prompt on the user's own tty.
    return subprocess.check_output(["openssl", *args], input=input,
                                   stderr=None if prompt else subprocess.DEVNULL, timeout=90 if prompt else 30)


def rsa_mod(der):
    line = ssl("rsa", "-pubin", "-inform", "DER", "-noout", "-modulus", input=der)
    modulus = int(line.removeprefix(b"Modulus=").strip(), 16)
    if modulus.bit_length() < 3072:
        raise ValueError("all manifest and attestation keys must be RSA >=3072")
    return modulus


def make_signature(payload, private, internal_key, owner_key):
    build = ssl("pkey", "-in", str(private), "-pubout", "-outform", "DER", prompt=True)
    if len({rsa_mod(der) for der in (build, internal_key, owner_key)}) != 3:
        raise ValueError("three distinct keys are required: private builder, Internal, Owner")
    with tempfile.NamedTemporaryFile() as f:
        f.write(payload)
        f.flush()
        sig = ssl("dgst", "-sha256", "-sign", str(private), f.name, prompt=True)
        with tempfile.TemporaryDirectory() as work:
            sig_file = Path(work) / "signature.bin"
            sig_file.write_bytes(sig)
            pub_file = Path(work) / "public.pem"
            pub_file.write_bytes(ssl("pkey", "-pubin", "-inform", "DER", input=build))
            ssl("dgst", "-sha256", "-verify", str(pub_file), "-signature", str(sig_file), f.name)
    envelope = {"payload": base64.b64encode(payload).decode(), "signature": base64.b64encode(sig).decode()}
    return envelope, hashlib.sha256(build).hexdigest()


def limits(value, minimum, maximum, name):
    if (not minimum <= len(value.encode("utf-16-le")) // 2 <= maximum
            or any(ord(c) < 32 and c not in "\r\n\t" for c in value)):
        raise ValueError(f"invalid {name}")


def stage(args, internal_key, owner_key):
    if args.approved_ref not in SAFE_BRANCHES or not SHA1.fullmatch(args.source_sha) or not SHA1.fullmatch(args.previous_sha):
        raise ValueError("use full private Git SHAs and the approved working ref")
    if not 1 <= args.sequence < 2 ** 53 or not 1 <= args.min_launcher <= 2147483647:
        raise ValueError("invalid bounded sequence or minimum launcher")
    limits(args.version, 1, 80, "version")
    limits(args.changelog, 1, 512, "changelog")
    if len(args.version.encode("utf-8")) > 120 or args.version.strip() != args.version or not args.version.isprintable():
        raise ValueError("version is not acceptable to the release approval UI")
    if not any(c.isalnum() for c in args.changelog) or not all(c.isprintable() or c in "\n\r\t" for c in args.changelog):
        raise ValueError("changelog is not acceptable to the release approval UI")
    if args.register_embedded_baseline != args.include_apk:
        raise ValueError("this protocol stages an APK exactly when registering its embedded baseline")
    source = commit(args.repo, args.source_sha)
    previous = commit(args.repo, args.previous_sha)
    approved = commit(args.repo, args.approved_ref)
    for older, newer in ((previous, source), (source, approved)):
        git(args.repo, "merge-base", "--is-ancestor", older, newer)
    build_id, tree = fingerprint(args.repo, source)
    old_id, old_tree = fingerprint(args.repo, previous)
    if (build_id == old_id) != (tree == old_tree):
        raise ValueError("BUILD_ID and the prior playable tree disagree")
    with take_file(args.artifacts, "build.json", 16384) as f:
        receipt = json.loads(f.read(16385), object_pairs_hook=unique_pairs)
    expected = {"source_sha": source, "previous_sha": previous, "build_id": build_id, "runtime": RUNTIME}
    if not isinstance(receipt, dict) or any(receipt.get(k) != v for k, v in expected.items()):
        raise ValueError("private build receipt does not match approved commit, BUILD_ID and runtime")
    if type(receipt.get("size")) is not int or not SHA256.fullmatch(str(receipt.get("sha256"))):
        raise ValueError("malformed private build receipt")
    out = args.release_dir
    out.mkdir(mode=0o700, parents=False, exist_ok=False)
    try:
        pck = copy_identity(args.artifacts, out, "game.pck", MAX_PCK, is_pck=True)
        if pck != {k: receipt[k] for k in ("size", "sha256")}:
            raise ValueError("exact PCK does not match the private build receipt")
        signed = {"schema": 1, "kind": KIND, "catalog": CATALOG, "tree_sha256": tree, "pck": pck, **expected,
                  "sequence": args.sequence, "version": args.version, "min_launcher": args.min_launcher,
                  "changelog": args.changelog, "register_embedded_baseline": args.register_embedded_baseline}
        if args.include_apk:
            signed["apk"] = copy_identity(args.artifacts, out, "launcher.apk", MAX_APK)
        body = json.dumps(signed, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
        envelope, key_hash = make_signature(body, args.key, internal_key, owner_key)
        dest = out / "build.attestation.json"
        with dest.open("x", encoding="ascii") as f:
            json.dump(envelope, f, sort_keys=True, separators=(",", ":"))
            f.write("\n")
            f.flush()
            os.fsync(f.fileno())
        fd = os.open(out, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    except BaseException:
        shutil.rmtree(out)
        raise
    print(json.dumps({"approved_tag": f"u1-{args.sequence}-{source[:12]}", "approved_source_sha": source,
                      "approved_pck_sha256": pck["sha256"],
                      "approved_attestation_sha256": hashlib.sha256(dest.read_bytes()).hexdigest(),
                      "sequence": args.sequence, "version": args.version, "changelog": args.changelog,
                      "min_launcher": args.min_launcher, "register_embedded_baseline": args.register_embedded_baseline,
                      "public_build_key_sha256": key_hash, "upload_allowlist": sorted(x.name for x in out.iterdir())}))
    return signed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("repo", "artifacts", "release-dir", "key"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--approved-ref", default="refs/remotes/origin/experiment/borov-architecture-pilot")
    for name in ("source-sha", "previous-sha", "version", "changelog"):
        parser.add_argument("--" + name, required=True)
    for name in ("sequence", "min-launcher"):
        parser.add_argument("--" + name, type=int, required=True)
    parser.add_argument("--include-apk", action="store_true")
    parser.add_argument("--register-embedded-baseline", action="store_true")
    args = parser.parse_args()
    args.release_dir = args.release_dir.absolute()
    try:
        keys = [base64.b64decode(os.environ[f"BITA_{role}_PUBLIC_DER_B64"], validate=True)
                for role in ("INTERNAL", "OWNER")]
        stage(args, *keys)
    except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError) as failure:
        print(f"Attestation refused: {failure}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
