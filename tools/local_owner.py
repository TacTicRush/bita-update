#!/usr/bin/env python3
"""U1-D.4, no-key Owner approval handoff for the BITA release-only catalog.

prepare: live reads + exact frozen-byte verification to canonical signable bytes
check:   repeat reads and validate existing signatures without any writes
publish: repeat reads and validation, then copy exact signed bytes via CAS

The signer (for example a device-local Keystore app) is external. This tool
never creates, opens, accepts, transmits, or uses an Owner private key.
"""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import tempfile
import time

import catalog_publish as catalog

FULL_PAYLOAD = "owner.full.payload.json"
DELTA_PAYLOAD = "owner.delta.payload.json"
PLAN = "owner.plan.json"
APPROVAL_FIELD = "owner_local_approval"
PLAN_KIND = "bita-local-owner-plan"
APPROVAL_KIND = "bita-local-owner-approval"
MAX_TTL = 2 * 60 * 60
MAX_FUTURE_SKEW = 60
PRIVATE_ENV_KEYS = ("BITA_MANIFEST_KEY_PEM", "BITA_OWNER_MANIFEST_KEY_PEM", "BITA_OWNER_PRIVATE_KEY")


def canonical(value):
    """Frozen wire format for the RSA signer; UTF-8, no BOM/newline."""
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")


def sha(blob):
    return hashlib.sha256(blob).hexdigest()


def require_no_signing_key():
    if any(os.environ.get(key) for key in PRIVATE_ENV_KEYS):
        raise ValueError("This handoff must run without an Owner signing key")


def approval_tuple(args):
    return {"catalog": catalog.REPO, "channel": "owner", "tag": args.approved_tag,
            "source_sha": args.approved_sha, "pck_sha256": args.approved_pck_sha256,
            "attestation_sha256": args.approved_attestation_sha256, "sequence": args.sequence,
            "min_launcher": args.min_launcher, "version": args.version, "changelog": args.changelog}


def consent(args, old_signed, body_side, issued_at, expires_at):
    return {"schema": 1, "kind": APPROVAL_KIND, "catalog": catalog.REPO,
            "tuple_sha256": sha(canonical(approval_tuple(args))),
            "expected_owner_full_sha256": sha(old_signed) if old_signed is not None else None,
            "issued_at": issued_at, "expires_at": expires_at,
            "sidecar_sha256": sha(canonical(body_side)) if body_side is not None else None}


def ensure_current_time(approval, now):
    issued, expires = approval.get("issued_at"), approval.get("expires_at")
    if (type(issued) is not int or type(expires) is not int or issued < 1
            or issued > now + MAX_FUTURE_SKEW or expires <= now or not 1 <= expires - issued <= MAX_TTL):
        raise ValueError("Local Owner approval expired or outside its allowed lifetime")


def read_signed(path):
    # Reject symlinks, devices, FIFOs and oversize inputs. No arbitrary paths
    # are named by the signed pair; caller passes exactly the two local files.
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0)
    if path.is_symlink():  # explicit on platforms where O_NOFOLLOW is absent
        raise ValueError("Signed approval file must not be a symlink")
    fd = os.open(path, flags)
    with os.fdopen(fd, "rb") as stream:
        file = os.fstat(stream.fileno())
        if not stat.S_ISREG(file.st_mode) or not 1 <= file.st_size <= catalog.MAX_ENVELOPE:
            raise ValueError("Signed approval must be a regular in-budget file")
        blob = stream.read(catalog.MAX_ENVELOPE + 1)
        if len(blob) != file.st_size:
            raise ValueError("Signed approval file changed while opening")
        return blob


def verified_canonical(blob, key):
    value = catalog.verify(blob, key)
    envelope = json.loads(blob, object_pairs_hook=catalog.unique_object)
    if base64.b64decode(envelope["payload"], validate=True) != canonical(value):
        raise ValueError("Owner signature must cover the exact canonical payload bytes")
    return value


def exact_sidecar(side, signed_side, owner_key):
    if (side is None) != (signed_side is None):
        raise ValueError("Expected exactly the signed Owner full and required sidecar pair")
    if side is not None and canonical(verified_canonical(signed_side, owner_key)) != canonical(side):
        raise ValueError("Signed Owner sidecar does not reconstruct the approved exact plan")


def normalized_side(side):
    return side if side["recipes"] else None


def local_payloads(args, gh, work, keys, now):
    internal_key, owner_key, attest_key = keys
    _, old_blob, _, repair, data, side = catalog.owner_plan(gh, args, work, internal_key, owner_key, attest_key)
    if repair:
        raise ValueError("This Owner sequence already exists; retry only the original signed pair")
    body_side = normalized_side(side)
    # TTL begins after the potentially expensive reads and decode verification.
    started = now()
    grant = consent(args, old_blob, body_side, started, started + args.ttl_minutes * 60)
    data = data | {APPROVAL_FIELD: grant}
    body_full = canonical(data)
    side_bytes = canonical(body_side) if body_side is not None else None
    # Budget Base64 and the RSA signature/envelope overhead before asking for
    # signatures. Payloads produced by the audited release tools are well below this.
    if len(body_full) > 40000 or side_bytes is not None and len(side_bytes) > 40000:
        raise ValueError("Owner payload exceeds its signing budget")
    plan = {"schema": 1, "kind": PLAN_KIND, "approval_tuple": approval_tuple(args),
            "owner_public_key_der_sha256": sha(base64.b64decode(owner_key, validate=True)),
            "full_payload_sha256": sha(body_full), "full_pck_size": data["size"],
            "sidecar_payload_sha256": grant["sidecar_sha256"], "expected_owner_full_sha256": grant["expected_owner_full_sha256"],
            "issued_at": grant["issued_at"], "expires_at": grant["expires_at"],
            "required_rsa_signatures": 2 if side_bytes is not None else 1}
    return plan, body_full, side_bytes


def make_local_plan(args, gh, work, keys, now):
    plan, body_full, side_bytes = local_payloads(args, gh, work, keys, now)
    out = args.output
    out.mkdir(mode=0o700, parents=False, exist_ok=False)
    try:
        # A partially written plan never has its display descriptor.
        (out / FULL_PAYLOAD).write_bytes(body_full)
        if side_bytes is not None:
            (out / DELTA_PAYLOAD).write_bytes(side_bytes)
        (out / PLAN).write_bytes(canonical(plan) + b"\n")
    except BaseException:
        shutil.rmtree(out)
        raise
    print(json.dumps({"result": "READ_ONLY_PLAN", "sequence": args.sequence, "signatures": plan["required_rsa_signatures"],
                      "full_payload_sha256": plan["full_payload_sha256"], "expires_at": plan["expires_at"],
                      "sidecar_payload_sha256": plan["sidecar_payload_sha256"]}, sort_keys=True))


def submit(args, gh, work, keys, now):
    internal_key, owner_key, attest_key = keys
    signed_full = read_signed(args.signed_full)
    signed_side = read_signed(args.signed_sidecar) if args.signed_sidecar is not None else None
    supplied = verified_canonical(signed_full, owner_key)
    grant = supplied.get(APPROVAL_FIELD)
    if not isinstance(grant, dict):
        raise ValueError("No signed local Owner approval in the full receipt")
    ensure_current_time(grant, now())
    # Check the caller-visible approved tuple before expensive immutable reads.
    if grant.get("tuple_sha256") != sha(canonical(approval_tuple(args))):
        raise ValueError("Local approval belongs to a different exact release tuple")

    old_oid, old_signed, previous, repair, data, side = catalog.owner_plan(
        gh, args, work, internal_key, owner_key, attest_key)
    body_side = normalized_side(side)
    if repair:
        # Exactly the same signed full already committed; no full CAS, no
        # resigner, and no substituting an existing different same-seq release.
        if old_signed != signed_full or previous != supplied:
            raise ValueError("Owner sequence already holds different signed full bytes")
        predecessor_hash = grant.get("expected_owner_full_sha256")
        if predecessor_hash is not None and (not isinstance(predecessor_hash, str) or not catalog.HASH.fullmatch(predecessor_hash)):
            raise ValueError("Local approval has invalid predecessor identity")
        expected = consent(args, None, body_side, grant["issued_at"], grant["expires_at"])
        expected["expected_owner_full_sha256"] = predecessor_hash
    else:
        expected = consent(args, old_signed, body_side, grant["issued_at"], grant["expires_at"])
        if grant.get("expected_owner_full_sha256") != expected["expected_owner_full_sha256"]:
            raise ValueError("Authenticated Owner predecessor no longer equals the approved bytes")
    if canonical(grant) != canonical(expected) or canonical(supplied) != canonical(data | {APPROVAL_FIELD: expected}):
        raise ValueError("Signed full does not equal the verified frozen Owner plan")
    exact_sidecar(body_side, signed_side, owner_key)

    # Revalidate freshness and compare both the raw signed bytes and ref OID
    # immediately before the CAS, including first-null and sidecar repair.
    ensure_current_time(grant, now())
    if gh.content("owner") != (old_oid, old_signed):
        raise ValueError("Owner channel changed during verification")
    if args.operation == "check":
        print(f"LOCAL_OWNER_CHECK exact pair verified; sequence={args.sequence} no publication")
        return
    if not repair:
        gh.cas("owner", old_oid, signed_full, args.sequence)
    ensure_current_time(grant, now())
    catalog.publish_sidecar(gh, args, signed_side, signed_full, owner_key)
    print(f"LOCAL_OWNER_{'CONFIRMED' if repair else 'PUBLISHED'} sequence={args.sequence} pck_sha256={data['sha256']}")


def parser():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("operation", choices=("prepare", "check", "publish"))
    cli.add_argument("--approved-tag", required=True)
    cli.add_argument("--approved-sha", required=True)
    cli.add_argument("--approved-pck-sha256", required=True)
    cli.add_argument("--approved-attestation-sha256", required=True)
    cli.add_argument("--sequence", required=True, type=int)
    cli.add_argument("--min-launcher", required=True, type=int)
    cli.add_argument("--version", required=True)
    cli.add_argument("--changelog", required=True)
    cli.add_argument("--xdelta", default="xdelta3")
    cli.add_argument("--apksigner", default=os.environ.get("BITA_APKSIGNER", "apksigner"))
    cli.add_argument("--apk-cert-sha256", default=os.environ.get("BITA_ANDROID_CERT_SHA256", ""))
    cli.add_argument("--ttl-minutes", default=60, type=int)
    cli.add_argument("--output", type=Path)
    cli.add_argument("--signed-full", type=Path)
    cli.add_argument("--signed-sidecar", type=Path)
    return cli


def main(argv=None, gh=None, now=None):
    cli = parser()
    args = cli.parse_args(argv)
    args.channel = "owner"
    require_no_signing_key()
    catalog.check_metadata(args)
    if args.operation == "prepare":
        if args.output is None or args.signed_full is not None or args.signed_sidecar is not None:
            cli.error("prepare requires --output and does not accept signed receipts")
        if not 1 <= args.ttl_minutes <= MAX_TTL // 60:
            cli.error("invalid approval TTL")
    elif args.signed_full is None or args.output is not None:
        cli.error("check/publish requires --signed-full and may require --signed-sidecar")
    if args.operation == "publish" and os.environ.get("BITA_IMMUTABLE_RELEASES_APPROVED") != "true":
        raise ValueError("Immutable catalog policy has not been approved")
    keys = catalog.require_three_distinct_keys()
    gh = gh if gh is not None else catalog.GitHub()
    gh.binding_protected()
    now = now if now is not None else lambda: int(time.time())
    with tempfile.TemporaryDirectory(prefix="bita-owner-handoff-") as work:
        (make_local_plan if args.operation == "prepare" else submit)(args, gh, Path(work), keys, now)


if __name__ == "__main__":
    main()
