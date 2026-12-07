"""Pinned VCDIFF construction and exact PCK decoding, no game source."""
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

CODEC = "vcdiff-xdelta3-3.2.2-32m-4m-none"
MAX_BASES = 8
MAX_PATCH = 128 * 1024 * 1024
MAX_PCK = (1 << 31) - 1
SOURCE_WINDOW = 32 * 1024 * 1024
TARGET_WINDOW = 4 * 1024 * 1024
# A full PCK is always published. Do not spend scratch/CPU on marginal savings.
MAX_RATIO_NUM, MAX_RATIO_DEN = 4, 5
TOOL_TIMEOUT = 600
RELEASE = re.compile(
    r"https://github\.com/TacTicRush/bita-update/releases/download/"
    r"(u1-[a-zA-Z0-9._-]+)/game\.pck"
)
HASH = re.compile(r"[a-f0-9]{64}")


def release_tag(data):
    match = RELEASE.fullmatch(data["url"])
    if match is None:
        raise ValueError("Full receipt must identify an exact BITA release asset")
    return match[1]


def verify_metadata(validate_pack, path, data, channel):
    if (data["schema"] != 1 or data["channel"] != channel
            or type(data["sequence"]) is not int or not 1 <= data["sequence"] <= 2**53
            or type(data["size"]) is not int or not 1 <= data["size"] <= MAX_PCK
            or not HASH.fullmatch(data["sha256"])):
        raise ValueError("Incompatible full receipt")
    release_tag(data)
    validate_pack(path, data)


def tool_environment():
    # The CLI consumes XDELTA as extra flags. Never inherit instructions from it.
    return {"PATH": os.defpath, "LC_ALL": "C"}


def xdelta_command(executable):
    resolved = shutil.which(os.fspath(executable))
    if resolved is None:
        raise ValueError("xdelta3 3.2.2 is required for delta construction")
    tool = str(Path(resolved).resolve(strict=True))
    output = subprocess.run([tool, "-V"], check=True, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, env=tool_environment(), timeout=10).stdout
    if not re.search(rb"(?m)^Xdelta version 3\.2\.2,", output):
        raise ValueError("Only xdelta3 3.2.2 is supported for this release profile")
    return [tool, "-D", "-B", str(SOURCE_WINDOW), "-W", str(TARGET_WINDOW)]


def construct(validate_pack, digest, full, target, archives, destination, xdelta="xdelta3"):
    """Build verified assets below an empty scratch directory, not channel refs.

    All metadata must come from previously verified signed full receipts (the
    current target receipt was just signed for online publication).
    """
    if len(archives) > MAX_BASES:
        raise ValueError(f"At most {MAX_BASES} direct bases can be offered")
    channel = full["channel"]
    verify_metadata(validate_pack, target, full, channel)
    seen = set()
    for data, source in archives:
        verify_metadata(validate_pack, source, data, channel)
        if (data["runtime"] != full["runtime"] or data["sequence"] >= full["sequence"]
                or data["url"] == full["url"]):
            raise ValueError("Direct delta base must be an older release of this runtime and channel")
        if data["sha256"] in seen:
            raise ValueError("Duplicate archived artifact SHA-256")
        seen.add(data["sha256"])
    recipe = {"schema": 1, "channel": channel, "runtime": full["runtime"],
              "sequence": full["sequence"], "build_id": full["build_id"],
              "target_sha256": full["sha256"], "target_size": full["size"], "recipes": []}
    if not archives:
        return recipe, []
    cmd = xdelta_command(xdelta)
    assets = []
    with tempfile.TemporaryDirectory(dir=destination, prefix="delta-verify-") as work:
        check = Path(work) / "game.pck"
        for data, source in sorted(archives, key=lambda archive: archive[0]["sequence"], reverse=True):
            base_sha = data["sha256"]
            if base_sha == full["sha256"]:
                continue  # Exact target already present; no recipe needed.
            basename = f"delta-{base_sha}.vcdiff"
            patch = Path(work) / basename
            subprocess.run([*cmd, "-e", "-6", "-A", "-S", "none", "-s", str(source.resolve()),
                            str(target.resolve()), str(patch)], check=True,
                           env=tool_environment(), timeout=TOOL_TIMEOUT)
            length = patch.stat().st_size
            if length < 1:
                raise ValueError("Encoder produced an empty patch")
            if length > MAX_PATCH or length * MAX_RATIO_DEN > full["size"] * MAX_RATIO_NUM:
                patch.unlink()
                continue
            subprocess.run([*cmd, "-d", "-R", "-s", str(source.resolve()), str(patch),
                            str(check)], check=True, env=tool_environment(), timeout=TOOL_TIMEOUT)
            validate_pack(check, full)
            validate_pack(source, data)
            check.unlink()
            entry = {"base_sha256": base_sha, "base_size": data["size"],
                     "patch_sha256": digest(patch), "patch_size": length,
                     "url": full["url"].rsplit("/", 1)[0] + "/" + basename, "codec": CODEC}
            asset = destination / basename
            if asset.exists():
                raise FileExistsError(asset)
            patch.replace(asset)
            assets.append(asset)
            recipe["recipes"].append(entry)
    validate_pack(target, full)
    return recipe, assets
