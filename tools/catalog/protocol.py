"""Release protocol helpers. Pure format/safety checks; no network or publication."""
import hashlib
import json
import re
import resource
import subprocess
import zipfile

from . import deltas as publish_delta

APK_MEMBER = "assets/baseline.pck"
PROPERTIES = "assets/bita-updater.properties"
HEX = re.compile(r"[0-9a-f]{64}")
TAG = re.compile(r"u1-[a-zA-Z0-9._-]+")
MAX_NOTES = 32
MAX_NOTES_BYTES = 24 * 1024


def utf16(value):
    return len(value.encode("utf-16-le")) // 2


def note(sequence, version, text):
    if (type(sequence) is not int or not 1 <= sequence <= 2**53
            or not isinstance(version, str) or not 1 <= utf16(version) <= 80
            or not isinstance(text, str) or not 1 <= utf16(text) <= 512
            or any(ord(char) < 32 and char not in "\n\r\t" for char in version + text)):
        raise ValueError("Invalid signed changelog entry")
    return {"sequence": sequence, "version": version, "text": text}


def notes(previous, current):
    latest = note(current["sequence"], current["version"], current["changelog"])
    if not previous:
        return [latest]
    if previous["sequence"] == current["sequence"]:
        return previous["changelog_entries"]
    if "changelog_entries" in previous:
        history = previous["changelog_entries"]
        if not isinstance(history, list) or not 1 <= len(history) <= MAX_NOTES:
            raise ValueError("Invalid archived changelog length")
        last = 0
        for item in history:
            if note(item["sequence"], item["version"], item["text"]) != item or item["sequence"] <= last:
                raise ValueError("Invalid archived changelog order")
            last = item["sequence"]
        if last != previous["sequence"]:
            raise ValueError("Archived changelog does not cover its own release")
    else:
        text = previous.get("changelog", "").strip()
        while utf16(text) > 512:  # bootstrap original schema with a bounded fallback note
            text = text[:512] if len(text) > 512 else text[:-1]
        history = [note(previous["sequence"], previous["version"], text)] if text else []
    suffix = (history + [latest])[-MAX_NOTES:]
    while len(json.dumps(suffix, ensure_ascii=False, separators=(",", ":")).encode()) > MAX_NOTES_BYTES:
        suffix.pop(0)
    return suffix


def identity(payload):
    item = {key: payload[key] for key in ("sequence", "size", "sha256", "runtime", "url")}
    tag = publish_delta.release_tag(item)
    if (not TAG.fullmatch(tag) or not HEX.fullmatch(item["sha256"])
            or type(item["size"]) is not int or not 1 <= item["size"] <= publish_delta.MAX_PCK
            or type(item["sequence"]) is not int or not 1 <= item["sequence"] <= 2**53
            or not isinstance(item["runtime"], str) or not item["runtime"]):
        raise ValueError("Invalid Owner PCK provenance")
    return item


def trusted_owner_bases(previous, target):
    if not previous:
        return []
    if previous["channel"] != "owner":
        raise ValueError("Owner trust required")
    older = previous.get("owner_history", [])
    if not isinstance(older, list) or len(older) >= publish_delta.MAX_BASES:
        raise ValueError("Owner history exceeds bound")
    first = previous.get("embedded_baseline")
    top = identity(previous)
    # Reserve one slot for the first installed APK so skipping all intermediate
    # releases can continue to use an exact, frozen base.
    candidates = ([top] if top["sequence"] < target["sequence"] else []) + older + ([first] if first else [])
    result = []
    seen = set()
    for entry in candidates:
        item = identity(entry)
        if item["runtime"] != target["runtime"] or item["sequence"] >= target["sequence"]:
            continue
        if item["sha256"] == target["sha256"] or item["sha256"] in seen:
            continue
        seen.add(item["sha256"])
        result.append(item)
    return result[:publish_delta.MAX_BASES]


def retained_owner_history(previous, target, first):
    values = trusted_owner_bases(previous, target)
    # Baseline is retained separately, and so is the signed full receipt itself.
    return [entry for entry in values if not first or entry["sha256"] != first["sha256"]][:publish_delta.MAX_BASES - 2]


def assert_apk_signature(apk, apksigner, expected_cert):
    if not apksigner or not expected_cert or not HEX.fullmatch(expected_cert):
        raise ValueError("Initial Owner APK requires apksigner and the pinned certificate SHA-256")
    report = subprocess.run([apksigner, "verify", "--verbose", "--print-certs", str(apk)], check=True,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=120, env=publish_delta.tool_environment()).stdout
    certs = re.findall(r"(?m)^Signer #\d+ certificate SHA-256 digest: ([0-9a-f]{64})$", report)
    if certs != [expected_cert] or "Verified using v2 scheme (APK Signature Scheme v2): true" not in report:
        raise ValueError("Initial APK certificate or signing scheme mismatch")


def inspect_apk(apk, full, owner_der, internal_der, apksigner, expected_cert):
    assert_apk_signature(apk, apksigner, expected_cert)
    if not full.get("apk_sha256"):
        raise ValueError("Initial registration requires the signed APK digest")
    with apk.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != full["apk_sha256"]:
            raise ValueError("Initial APK digest mismatch")
    with zipfile.ZipFile(apk) as archive:
        if any(archive.namelist().count(member) != 1 for member in (APK_MEMBER, PROPERTIES)):
            raise ValueError("Missing or duplicate embedded baseline resources")
        baseline = archive.getinfo(APK_MEMBER)
        if baseline.compress_type != zipfile.ZIP_STORED or baseline.file_size != full["size"]:
            raise ValueError("Embedded baseline is not an exact seekable PCK")
        with archive.open(baseline) as stream:
            if hashlib.file_digest(stream, "sha256").hexdigest() != full["sha256"]:
                raise ValueError("Embedded PCK SHA-256 does not match the released game.pck")
        with archive.open(PROPERTIES) as stream:
            encoded = stream.read(16385)
        if len(encoded) > 16384:
            raise ValueError("Oversized embedded metadata")
        props = {}
        for line in encoded.decode("ascii").splitlines():
            key, value = line.split("=", 1)
            if key in props:
                raise ValueError("Duplicate embedded property")
            props[key] = value
        expected = {"runtime": full["runtime"], "baseline_build": full["build_id"],
                    "baseline_sequence": str(full["sequence"]), "launcher": str(full["min_launcher"]),
                    "channel": "owner", "key.owner": owner_der, "key.internal": internal_der}
        if any(props.get(key) != value for key, value in expected.items()):
            raise ValueError("Embedded updater metadata mismatch")
    return identity(full) | {"apk_sha256": full["apk_sha256"], "certificate_sha256": expected_cert}


def owner_recipe(approved, target, sources):
    """Build the Owner sidecar body from a bounded, authenticated Internal plan.

    The Owner job must additionally verify every resulting patch asset against
    the immutable release record before signing and advancing its channel.
    """
    approved_plan = approved.get("owner_candidates", [])
    if not isinstance(approved_plan, list) or len(approved_plan) > publish_delta.MAX_BASES:
        raise ValueError("Invalid frozen Owner recipe plan")
    eligible = {entry["sha256"]: entry for entry in sources}
    names = set()
    recipes = []
    for entry in approved_plan:
        base = entry["base_sha256"]
        name = f"delta-{base}.vcdiff"
        if (not HEX.fullmatch(base) or base == target["sha256"] or base in names
                or type(entry["base_size"]) is not int or not 1 <= entry["base_size"] <= publish_delta.MAX_PCK
                or entry["url"] != target["url"].removesuffix("game.pck") + name
                or entry["codec"] != publish_delta.CODEC or not HEX.fullmatch(entry["patch_sha256"])
                or type(entry["patch_size"]) is not int or not 1 <= entry["patch_size"] <= publish_delta.MAX_PATCH
                or entry["patch_size"] * 5 > target["size"] * 4):
            raise ValueError("Invalid frozen Owner recipe")
        names.add(base)
        if base not in eligible:
            continue  # Not yet approved on Owner; never sign this candidate.
        if eligible[base]["size"] != entry["base_size"]:
            raise ValueError("Owner source size disagrees with exact archived receipt")
        recipes.append(entry)
    return {"schema": 1, "channel": "owner", "runtime": target["runtime"],
            "sequence": target["sequence"], "build_id": target["build_id"],
            "target_sha256": target["sha256"], "target_size": target["size"], "recipes": recipes}

def decode_for_owner(executable, source, patch, output, target_size):
    """Check reconstruction without exporting or increasing the allowed output."""
    cmd = publish_delta.xdelta_command(executable)
    def limits():
        resource.setrlimit(resource.RLIMIT_FSIZE, (target_size, target_size))
        resource.setrlimit(resource.RLIMIT_AS, (512 * 1024 * 1024, 512 * 1024 * 1024))
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))

    subprocess.run([*cmd, "-d", "-R", "-s", str(source), str(patch), str(output)],
                   env=publish_delta.tool_environment(), check=True, preexec_fn=limits,
                   timeout=publish_delta.TOOL_TIMEOUT)
