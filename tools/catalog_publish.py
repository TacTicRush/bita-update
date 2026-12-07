#!/usr/bin/env python3
"""Signed publication for the dedicated BITA release-only catalog.

This process reads only the distribution repository and an attested draft.
It does not rely on Git checkout/authentication of any source game repository.
"""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

from catalog import deltas, protocol

REPO = "TacTicRush/bita-update"
RUNTIME = "godot-4.7.2-arm64-bita-u1b-1"
API_VERSION = "2026-03-10"
ATTEST = "build.attestation.json"
BINDING_RULE = "refs/tags/bita-build/*"
HASH = re.compile(r"[a-f0-9]{64}")
OID = re.compile(r"[a-f0-9]{40}")
BUILD_ID = re.compile(r"[a-zA-Z0-9._-]{1,128}")
ATTESTATION_FIELDS = {"schema", "kind", "catalog", "sequence", "version", "min_launcher", "changelog",
                      "register_embedded_baseline", "source_sha", "previous_sha", "build_id", "tree_sha256",
                      "runtime", "pck"}
MAX_ENVELOPE = 65536
MAX_APK = (1 << 31) - 1
SHARED_APPROVAL_FIELDS = ("sequence", "version", "min_launcher", "changelog")


def run_crypto(*args, **kwargs):
    # No publishing or other credentials in crypto/parser/codec children.
    return subprocess.check_output(args, timeout=30, env=deltas.tool_environment(), **kwargs)


def require_three_distinct_keys():
    keys = [os.environ[f"BITA_{label}_PUBLIC_DER_B64"] for label in ("INTERNAL", "OWNER", "BUILD_ATTESTATION")]
    moduli = []
    for key in keys:
        raw = base64.b64decode(key, validate=True)
        if not 1 <= len(raw) <= 8192:
            raise ValueError("Invalid pinned key length")
        output = run_crypto("openssl", "rsa", "-pubin", "-inform", "DER", "-noout", "-modulus", input=raw)
        modulus = int(output.removeprefix(b"Modulus=").strip(), 16)
        if modulus.bit_length() < 3072:
            raise ValueError("Every public key must be RSA 3072+")
        moduli.append(modulus)
    if len(set(moduli)) != 3:
        raise ValueError("Internal, Owner and private build attestation keys must be distinct")
    return keys


def unique_object(items):
    result = {}
    for key, value in items:
        if key in result:
            raise ValueError("Duplicate key in signed metadata")
        result[key] = value
    return result


def verify(blob, public_der):
    if not 1 <= len(blob) <= MAX_ENVELOPE:
        raise ValueError("Signed metadata exceeds the wire limit")
    envelope = json.loads(blob, object_pairs_hook=unique_object)
    if type(envelope) is not dict or set(envelope) != {"payload", "signature"}:
        raise ValueError("Invalid signed envelope")
    payload = base64.b64decode(envelope["payload"], validate=True)
    with tempfile.TemporaryDirectory(prefix="bita-signature-") as work:
        root = Path(work)
        (root / "key").write_bytes(base64.b64decode(public_der, validate=True))
        (root / "sig").write_bytes(base64.b64decode(envelope["signature"], validate=True))
        run_crypto("openssl", "dgst", "-sha256", "-keyform", "DER", "-verify", str(root / "key"),
                   "-signature", str(root / "sig"), input=payload)
    data = json.loads(payload, object_pairs_hook=unique_object)
    if type(data) is not dict:
        raise ValueError("Signed payload must be an object")
    return data


def sign(data, public_der, private_text=None):
    if private_text is None:
        private_text = os.environ["BITA_MANIFEST_KEY_PEM"]
    payload = json.dumps(data, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
    with tempfile.TemporaryDirectory(prefix="bita-sign-") as work:
        key = Path(work) / "manifest.pem"
        key.touch(mode=0o600)
        key.write_text(private_text)
        signature = run_crypto("openssl", "dgst", "-sha256", "-sign", str(key), input=payload)
    blob = json.dumps({"payload": base64.b64encode(payload).decode(),
                       "signature": base64.b64encode(signature).decode()}, separators=(",", ":")).encode()
    if verify(blob, public_der) != data:
        raise ValueError("Signed metadata did not roundtrip")
    return blob


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def validate_pack(path, metadata):
    if path.stat().st_size != metadata["size"] or digest(path) != metadata["sha256"]:
        raise ValueError(f"{path.name}: size or SHA-256 disagrees with provenance")


def blob_limit(path, cap=MAX_ENVELOPE):
    with path.open("rb") as stream:
        blob = stream.read(cap + 1)
    if len(blob) > cap:
        raise ValueError(f"{path.name}: exceeds metadata limit")
    return blob


def binary_record(record, cap):
    if (type(record) is not dict or set(record) != {"sha256", "size"}
            or type(record["size"]) is not int or not 1 <= record["size"] <= cap
            or not isinstance(record["sha256"], str) or not HASH.fullmatch(record["sha256"])):
        raise ValueError("Invalid attested artifact metadata")
    return record


def check_metadata(args):
    protocol.note(args.sequence, args.version, args.changelog)
    if (type(args.min_launcher) is not int or not 1 <= args.min_launcher <= 2**31 - 1
            or not OID.fullmatch(args.approved_sha) or not HASH.fullmatch(args.approved_pck_sha256)
            or not HASH.fullmatch(args.approved_attestation_sha256)
            or args.approved_tag != f"u1-{args.sequence}-{args.approved_sha[:12]}"):
        raise ValueError("Approval must identify exact sequence, source SHA, PCK SHA-256, attestation SHA-256 and derived tag")


def attest(blob, key, args, register=None):
    if hashlib.sha256(blob).hexdigest() != args.approved_attestation_sha256:
        raise ValueError("The exact attestation SHA-256 differs from the manual approval tuple")
    data = verify(blob, key)
    if (data.keys() not in (ATTESTATION_FIELDS, ATTESTATION_FIELDS | {"apk"})
            or type(data["schema"]) is not int or data["schema"] != 1
            or data["kind"] != "bita-release-only-build" or data["catalog"] != REPO
            or type(data["sequence"]) is not int or type(data["min_launcher"]) is not int
            or type(data["register_embedded_baseline"]) is not bool
            or not OID.fullmatch(data["source_sha"]) or not OID.fullmatch(data["previous_sha"])
            or not HASH.fullmatch(data["tree_sha256"]) or not BUILD_ID.fullmatch(data["build_id"])
            or data["runtime"] != RUNTIME):
        raise ValueError("Unrecognized private build attestation")
    if any(data[field] != getattr(args, field) for field in SHARED_APPROVAL_FIELDS):
        raise ValueError("Approval version/sequence/launcher/changelog differs from signed private build")
    if register is not None and data["register_embedded_baseline"] != register:
        raise ValueError("Initial APK registration choice differs from signed private build")
    pck = binary_record(data["pck"], deltas.MAX_PCK)
    if data["source_sha"] != args.approved_sha or pck["sha256"] != args.approved_pck_sha256:
        raise ValueError("Approval source or exact PCK hash differs from signed private build")
    if ("apk" in data) != data["register_embedded_baseline"]:
        raise ValueError("Only signed initial baseline registration may carry an APK")
    if "apk" in data:
        binary_record(data["apk"], MAX_APK)
    return data


def build_data(private, envelope, args, previous):
    out = {key: private[key] for key in ("source_sha", "build_id", "runtime", "tree_sha256")}
    out.update(private["pck"], schema=1, channel=args.channel, build_attestation_sha256=hashlib.sha256(envelope).hexdigest(),
               url=f"https://github.com/{REPO}/releases/download/{args.approved_tag}/game.pck")
    out.update({field: private[field] for field in SHARED_APPROVAL_FIELDS})
    if "apk" in private:
        out["apk_sha256"] = private["apk"]["sha256"]
    out["changelog_entries"] = protocol.notes(previous, out)
    protocol.identity(out)
    return out


class GitHub:
    """Narrow HTTP/gh adapter targeted only at the fixed release catalog."""

    @staticmethod
    def _environment():
        return {key: value for key, value in os.environ.items() if key != "BITA_MANIFEST_KEY_PEM"}

    def _api(self, path, *, method="GET", body=None, raw=None, paginate=False):
        cmd = ["gh", "api", "--hostname", "github.com", "-H", f"X-GitHub-Api-Version: {API_VERSION}"]
        if paginate:
            cmd += ["--paginate", "--slurp"]
        cmd += ["--method", method, f"repos/{REPO}{path}"]
        if body is not None:
            cmd += ["--input", "-"]
        if raw is not None:
            cmd += ["-H", "Accept: application/octet-stream"]
        response = subprocess.run(cmd, check=True, input=json.dumps(body).encode() if body is not None else None,
                                  stdout=raw if raw is not None else subprocess.PIPE, timeout=240, env=self._environment())
        return None if raw is not None else json.loads(response.stdout)

    def draft(self, tag):
        # /releases/tags exposes published releases, not drafts.
        pages = self._api("/releases?per_page=100", paginate=True)
        matches = [item for page in pages for item in page if item["tag_name"] == tag]
        if len(matches) != 1 or matches[0]["draft"] is not True:
            raise ValueError("Select exactly one authenticated draft with the approved tag")
        obj = self.release_id(matches[0]["id"])
        check_draft(obj, tag)
        return obj

    def release_id(self, release_id):
        if type(release_id) is not int or release_id < 1:
            raise ValueError("Invalid release ID")
        return self._api(f"/releases/{release_id}")

    def frozen(self, tag):
        if not protocol.TAG.fullmatch(tag):
            raise ValueError("Invalid frozen release tag")
        out = self._api(f"/releases/tags/{tag}")
        if out.get("tag_name") != tag or out.get("draft") is not False or out.get("immutable") is not True:
            raise ValueError("Selected release is not published and immutable")
        return out

    def download(self, entry, destination):
        asset_id = entry.get("id")
        if type(asset_id) is not int or asset_id < 1:
            raise ValueError("Invalid release asset ID")
        with destination.open("xb") as stream:
            self._api(f"/releases/assets/{asset_id}", raw=stream)
        if destination.stat().st_size != entry["size"] or digest(destination) != entry["digest"][7:]:
            raise ValueError(f"{destination.name}: released bytes disagree with GitHub digest")

    def upload(self, tag, paths):
        # No clobber and no arbitrary asset-name selectors.
        subprocess.run(["gh", "release", "upload", tag, *map(str, paths), "--repo", f"github.com/{REPO}"],
                       check=True, timeout=240, env=self._environment())

    def freeze(self, release_id):
        self._api(f"/releases/{release_id}", method="PATCH", body={"draft": False, "make_latest": "false"})

    def content(self, channel, delta=False):
        name = f"{channel}.delta.json" if delta else f"{channel}.json"
        path = f"/contents/channels/{name}"
        try:
            record = self._api(path + "?ref=main")
        except subprocess.CalledProcessError:
            listing = self._api("/contents?ref=main")
            if any(item["name"] == "channels" for item in listing):
                children = self._api("/contents/channels?ref=main")
                if any(item["name"] == name for item in children):
                    raise
            return None, None
        return record["sha"], base64.b64decode(record["content"])

    def cas(self, channel, old, blob, seq, delta=False):
        name = f"{channel}.delta.json" if delta else f"{channel}.json"
        fields = {"message": f"Publish BITA {channel} {'delta ' if delta else ''}sequence {seq}",
                  "content": base64.b64encode(blob).decode(), "branch": "main"}
        if old is not None:
            fields["sha"] = old
        self._api(f"/contents/channels/{name}", method="PUT", body=fields)

    def binding_protected(self):
        for summary in self._api("/rulesets?targets=tag&per_page=100"):
            if summary["target"] != "tag" or summary["enforcement"] != "active":
                continue
            rule = self._api(f"/rulesets/{summary['id']}")
            refs = rule.get("conditions", {}).get("ref_name", {})
            actions = {entry["type"] for entry in rule.get("rules", [])}
            if (BINDING_RULE in refs.get("include", []) and not refs.get("exclude")
                    and rule.get("bypass_actors") == [] and {"update", "deletion"} <= actions):
                return
        raise ValueError(f"Catalog requires an active non-bypassable update/deletion rule for {BINDING_RULE}")

    def binding(self, data, create=False, required=False):
        tag = f"bita-build/{data['build_id']}"
        binding = {"schema": 1, "build_id": data["build_id"], "tree_sha256": data["tree_sha256"]}

        def read():
            ref = self._api(f"/git/ref/tags/{tag}")["object"]
            if ref["type"] != "tag":
                raise ValueError("BUILD_ID must refer to a protected annotated tag")
            obj = self._api(f"/git/tags/{ref['sha']}")
            if obj["tag"] != tag or json.loads(obj["message"]) != binding:
                raise ValueError("BUILD_ID is already bound to another game tree")

        try:
            read()
            return
        except subprocess.CalledProcessError:
            if required and not create:
                raise
            if not create:
                # A non-existent binding is acceptable only for Internal preflight.
                return
        anchor = self._api("/git/ref/heads/main")["object"]["sha"]
        fields = {"tag": tag, "message": json.dumps(binding, sort_keys=True, separators=(",", ":")),
                  "type": "commit", "object": anchor}
        tagged = self._api("/git/tags", method="POST", body=fields)["sha"]
        try:
            self._api("/git/refs", method="POST", body={"ref": f"refs/tags/{tag}", "sha": tagged})
        except subprocess.CalledProcessError:
            pass  # concurrent binding must still match exactly
        read()


def check_draft(record, tag):
    if record.get("tag_name") != tag or record.get("draft") is not True or record.get("target_commitish") != "main":
        raise ValueError("Draft must match the exact approved tag and public main target")


def listing(record):
    assets = record.get("assets")
    if not isinstance(assets, list):
        raise ValueError("Release asset inventory unavailable")
    result = {}
    for item in assets:
        name = item["name"]
        if (name in result or type(item.get("size")) is not int or item["size"] < 1
                or item.get("state") != "uploaded" or not re.fullmatch(r"sha256:[a-f0-9]{64}", item.get("digest") or "")):
            raise ValueError("Invalid, duplicate or unverified asset inventory")
        result[name] = item
    return result


def get_asset(gh, assets, root, name, cap):
    entry = assets.get(name)
    if entry is None or entry["size"] > cap:
        raise ValueError(f"Required asset missing or oversize: {name}")
    file = root / name
    gh.download(entry, file)
    validate_pack(file, {"size": entry["size"], "sha256": entry["digest"][7:]})
    return file


def expected_assets(private, envelope, generated):
    assets = {"game.pck": private["pck"], ATTEST: {"size": len(envelope), "sha256": hashlib.sha256(envelope).hexdigest()}}
    if "apk" in private:
        assets["launcher.apk"] = private["apk"]
    for file in generated:
        if file.name in assets:
            raise ValueError("Duplicate generated asset")
        assets[file.name] = {"size": file.stat().st_size, "sha256": digest(file)}
    return assets


def exact_inventory(record, expected):
    got = listing(record)
    if set(got) != set(expected):
        raise ValueError("Release has missing or unapproved assets")
    for name, metadata in expected.items():
        if got[name]["size"] != metadata["size"] or got[name]["digest"] != "sha256:" + metadata["sha256"]:
            raise ValueError(f"Release asset size or SHA-256 mismatch: {name}")
    return got


def read_current(gh, channel, key):
    old_oid, blob = gh.content(channel)
    if blob is None:
        return old_oid, blob, None
    data = verify(blob, key)
    if data.get("schema") != 1 or data.get("channel") != channel:
        raise ValueError("Catalog channel manifest provenance mismatch")
    protocol.identity(data)
    return old_oid, blob, data


def prior_archive(gh, root, identity, internal_key, destination_channel):
    tag = deltas.release_tag(identity)
    assets = listing(gh.frozen(tag))
    sub = root / tag
    sub.mkdir()
    receipt = get_asset(gh, assets, sub, "internal.json", MAX_ENVELOPE)
    data = verify(blob_limit(receipt), internal_key)
    if (data.get("schema") != 1 or data.get("channel") != "internal"
            or protocol.identity(data) != protocol.identity(identity)):
        raise ValueError("Frozen Internal archive doesn't match the authenticated base")
    pack = get_asset(gh, assets, sub, "game.pck", deltas.MAX_PCK)
    validate_pack(pack, data)
    return data | {"channel": destination_channel}, pack


def selected_draft(gh, root, args, key):
    record = gh.draft(args.approved_tag)
    check_draft(record, args.approved_tag)
    inventory = listing(record)
    if set(inventory) not in ({ATTEST, "game.pck"}, {ATTEST, "game.pck", "launcher.apk"}):
        raise ValueError("Draft must contain only authenticated build attestation, game.pck and optional launcher.apk")
    envelope = blob_limit(get_asset(gh, inventory, root, ATTEST, MAX_ENVELOPE))
    private = attest(envelope, key, args, args.register_embedded_baseline)
    exact_inventory(record, expected_assets(private, envelope, []))
    pack = get_asset(gh, inventory, root, "game.pck", deltas.MAX_PCK)
    validate_pack(pack, private["pck"])
    with pack.open("rb") as stream:
        if stream.read(4) != b"GDPC":
            raise ValueError("Attested game.pck has no Godot PCK header")
    if "apk" in private:
        validate_pack(get_asset(gh, inventory, root, "launcher.apk", MAX_APK), private["apk"])
    return record, private, envelope, pack


def publish_sidecar(gh, args, bundle, signed_full, key):
    if bundle is None:
        return
    old_oid, old = gh.content(args.channel, delta=True)
    if old is not None:
        previous = verify(old, key)
        if previous.get("channel") != args.channel or previous.get("schema") != 1:
            raise ValueError("Delta ref has unexpected signed provenance")
        if previous["sequence"] > args.sequence:
            return
        if old == bundle:
            return
    if gh.content(args.channel)[1] != signed_full:
        return  # full manifest CAS changed in another process
    gh.cas(args.channel, old_oid, bundle, args.sequence, delta=True)


def internal_preparation(gh, args, root, data, prior_internal, owner_prior, target, internal_key):
    first = ([protocol.identity(prior_internal)] if prior_internal and prior_internal["runtime"] == data["runtime"]
             and prior_internal["sha256"] != data["sha256"] else [])
    configured = [*args.delta_base_tag]
    if len(configured) > deltas.MAX_BASES or len(configured) != len(set(configured)):
        raise ValueError("At most eight distinct Internal base tags")
    internal_sources = root / "internal-sources"
    owner_sources = root / "owner-sources"
    internal_out = root / "internal-out"
    owner_out = root / "owner-out"
    for folder in (internal_sources, owner_sources, internal_out, owner_out):
        folder.mkdir()
    verified = [prior_archive(gh, internal_sources, identity, internal_key, "internal") for identity in first]
    existing_tags = {deltas.release_tag(receipt) for receipt, _ in verified}
    for tag in configured:
        if tag in existing_tags:
            continue
        if len(verified) >= deltas.MAX_BASES:
            raise ValueError("Configured Internal history plus current base exceeds eight")
        archive = listing(gh.frozen(tag))
        receipt_dir = root / "internal-extra" / tag
        receipt_dir.mkdir(parents=True)
        receipt_path = get_asset(gh, archive, receipt_dir, "internal.json", MAX_ENVELOPE)
        identity = verify(blob_limit(receipt_path), internal_key)
        if deltas.release_tag(identity) != tag:
            raise ValueError("Configured Internal base provenance points to another release")
        verified.append(prior_archive(gh, internal_sources, identity, internal_key, "internal"))
        existing_tags.add(tag)
    internal, files = deltas.construct(validate_pack, digest, data, target, verified, internal_out, args.xdelta)
    owner_identities = protocol.trusted_owner_bases(owner_prior, data)
    if first and len(owner_identities) < deltas.MAX_BASES and first[0]["sha256"] not in {item["sha256"] for item in owner_identities}:
        # A prospective source is never signed as Owner until its Owner receipt is trusted.
        owner_identities.append(first[0])
    archives = [prior_archive(gh, owner_sources, item, internal_key, "owner") for item in owner_identities]
    owner, owner_files = deltas.construct(validate_pack, digest, data | {"channel": "owner"}, target, archives,
                                         owner_out, args.xdelta)
    data["owner_candidates"] = owner["recipes"]
    data["owner_sources"] = sorted(item["sha256"] for item in owner_identities)
    by_name = {path.name: path for path in files}
    for path in owner_files:
        if path.name in by_name:
            if digest(path) != digest(by_name[path.name]):
                raise ValueError("Same immutable patch name generated different bytes")
        else:
            files.append(path)
    return internal, files


def initial_registration(args, package, data, owner_prior, owner_key, internal_key):
    if not package["register_embedded_baseline"]:
        return None
    if owner_prior is not None:
        raise ValueError("The initial APK baseline cannot replace an existing Owner baseline")
    return protocol.inspect_apk(args.temp_apk, data, owner_key, internal_key, args.apksigner, args.apk_cert_sha256)


def internal_action(gh, args, root, internal_key, owner_key, attestation_key):
    old_oid, _, prior = read_current(gh, "internal", internal_key)
    _, owner_before, owner_prior = read_current(gh, "owner", owner_key)
    record, private, envelope, target = selected_draft(gh, root, args, attestation_key)
    if prior and (private["sequence"] <= prior["sequence"] or private["previous_sha"] != prior["source_sha"]):
        raise ValueError("Internal sequence/current source gate rejected this build")
    data = build_data(private, envelope, args, prior)
    args.temp_apk = root / "launcher.apk"
    baseline = initial_registration(args, private, data, owner_prior, owner_key, internal_key)
    if baseline:
        data["embedded_baseline"] = baseline
    gh.binding(data)
    internal_side, generated = internal_preparation(gh, args, root, data, prior, owner_prior, target, internal_key)
    if args.check_only:
        print("INTERNAL_CHECK_ONLY exact private attestation/draft/base/roundtrips verified; no publication")
        return
    signed = sign(data, internal_key)
    (root / "internal.json").write_bytes(signed)
    generated.append(root / "internal.json")
    side_blob = None
    if internal_side["recipes"]:
        side_blob = sign(internal_side, internal_key)
        (root / "internal.delta.json").write_bytes(side_blob)
        generated.append(root / "internal.delta.json")
    expected = expected_assets(private, envelope, generated)
    # Re-read both records before mutation, verify the exact original draft ID,
    # and check its exact inventory once more immediately before freeze.
    if gh.content("internal")[0] != old_oid or gh.content("owner")[1] != owner_before:
        raise ValueError("A channel changed since draft verification")
    record_id = record["id"]
    live = gh.release_id(record_id)
    check_draft(live, args.approved_tag)
    exact_inventory(live, expected_assets(private, envelope, []))
    gh.binding(data, create=True)
    gh.upload(args.approved_tag, generated)
    live = gh.release_id(record_id)
    check_draft(live, args.approved_tag)
    exact_inventory(live, expected)
    gh.freeze(record_id)
    frozen = gh.frozen(args.approved_tag)
    if frozen["id"] != record_id:
        raise ValueError("Verified draft and frozen release are not the same object")
    exact_inventory(frozen, expected)
    gh.cas("internal", old_oid, signed, args.sequence)
    publish_sidecar(gh, args, side_blob, signed, internal_key)
    print(f"INTERNAL_PUBLISHED sequence={args.sequence} pck_sha256={data['sha256']}")


def validate_recipe_records(recipes, full):
    if not isinstance(recipes, list):
        raise ValueError("Release delta recipes must be a list")
    # Validate canonical filenames/URLs/limits independently of eligibility.
    identities = [{"sha256": item["base_sha256"], "size": item["base_size"]} for item in recipes]
    return protocol.owner_recipe({"owner_candidates": recipes}, full, identities)["recipes"]


def selected_frozen(gh, args, root, internal_key, attestation_key):
    record = gh.frozen(args.approved_tag)
    assets = listing(record)
    envelope = blob_limit(get_asset(gh, assets, root, ATTEST, MAX_ENVELOPE))
    private = attest(envelope, attestation_key, args)
    approved_path = get_asset(gh, assets, root, "internal.json", MAX_ENVELOPE)
    approved = verify(blob_limit(approved_path), internal_key)
    # Changelog history belongs to Internal's signed receipt, not the raw attestation.
    expected = build_data(private, envelope, args, None)
    if approved.get("channel") != "internal" or any(approved.get(key) != value for key, value in expected.items()
                                                    if key not in {"channel", "changelog_entries"}):
        raise ValueError("Frozen Internal receipt doesn't match the exact private build attestation")
    expected_assets_map = expected_assets(private, envelope, [approved_path])
    internal_records = []
    if "internal.delta.json" in assets:
        path = get_asset(gh, assets, root, "internal.delta.json", MAX_ENVELOPE)
        side = verify(blob_limit(path), internal_key)
        fields = {"schema": 1, "channel": "internal", "runtime": approved["runtime"], "sequence": approved["sequence"],
                  "build_id": approved["build_id"], "target_sha256": approved["sha256"], "target_size": approved["size"]}
        if any(side.get(key) != value for key, value in fields.items()):
            raise ValueError("Frozen Internal sidecar target is inconsistent")
        internal_records = validate_recipe_records(side["recipes"], approved)
        expected_assets_map[path.name] = {"size": path.stat().st_size, "sha256": digest(path)}
    owner_records = validate_recipe_records(approved.get("owner_candidates"), approved)
    for recipe in [*internal_records, *owner_records]:
        name = recipe["url"].rsplit("/", 1)[1]
        metadata = {"size": recipe["patch_size"], "sha256": recipe["patch_sha256"]}
        if name in expected_assets_map and expected_assets_map[name] != metadata:
            raise ValueError("Frozen recipes disagree about the same named asset")
        expected_assets_map[name] = metadata
    exact_inventory(record, expected_assets_map)
    pack = get_asset(gh, assets, root, "game.pck", deltas.MAX_PCK)
    validate_pack(pack, private["pck"])
    if "apk" in private:
        validate_pack(get_asset(gh, assets, root, "launcher.apk", MAX_APK), private["apk"])
    return assets, approved, private, envelope


def owner_plan(gh, args, root, internal_key, owner_key, attestation_key):
    """Read-only exact frozen release, Owner predecessor and reconstruction proof."""
    old_oid, old_blob, previous = read_current(gh, "owner", owner_key)
    if previous and args.sequence < previous["sequence"]:
        raise ValueError("Owner sequence cannot decrease")
    repair = previous and args.sequence == previous["sequence"]
    frozen, approved, private, envelope = selected_frozen(gh, args, root, internal_key, attestation_key)
    data = build_data(private, envelope, args, previous)
    if previous is None:
        first = approved.get("embedded_baseline")
        if not first or not private["register_embedded_baseline"]:
            raise ValueError("Initial Owner promotion requires the registered exact APK")
        args.temp_apk = root / "launcher.apk"
        independent = initial_registration(args, private, data, previous, owner_key, internal_key)
        if independent != first:
            raise ValueError("Frozen initial APK baseline disagrees with audited registration")
    else:
        first = previous.get("embedded_baseline")
        if approved.get("embedded_baseline") and approved["embedded_baseline"] != first:
            raise ValueError("The initial Owner APK is already bound")
    if first:
        data["embedded_baseline"] = first
    trusted = protocol.trusted_owner_bases(previous, data)
    data["owner_history"] = protocol.retained_owner_history(previous, data, first)
    attempted = approved.get("owner_sources")
    if (not isinstance(attempted, list) or len(attempted) > deltas.MAX_BASES
            or len(set(attempted)) != len(attempted)
            or any(not isinstance(sha, str) or not HASH.fullmatch(sha) for sha in attempted)):
        raise ValueError("Invalid frozen Owner preparation record")
    if previous and not repair and previous["runtime"] == data["runtime"] and previous["sha256"] != data["sha256"]:
        if previous["sha256"] not in attempted:
            raise ValueError("Owner moved after draft preparation: prepare a new sequence")
    side = protocol.owner_recipe(approved, data, trusted)
    accepted = {entry["sha256"]: entry for entry in trusted}
    sources = root / "owner-verified"
    sources.mkdir()
    for recipe in side["recipes"]:
        source_hash = recipe["base_sha256"]
        if source_hash not in attempted:
            raise ValueError("Frozen recipe lacks exact base provenance")
        source, path = prior_archive(gh, sources, accepted[source_hash], internal_key, "owner")
        name = recipe["url"].rsplit("/", 1)[1]
        patch = get_asset(gh, frozen, root, name, deltas.MAX_PATCH)
        validate_pack(patch, {"size": recipe["patch_size"], "sha256": recipe["patch_sha256"]})
        rebuilt = sources / "reconstructed.pck"
        protocol.decode_for_owner(args.xdelta, path, patch, rebuilt, data["size"])
        validate_pack(rebuilt, data)
        validate_pack(path, source)
        rebuilt.unlink()
    gh.binding(data, required=True)
    return old_oid, old_blob, previous, repair, data, side


def owner_action(gh, args, root, internal_key, owner_key, attestation_key):
    old_oid, old_blob, previous, repair, data, side = owner_plan(
        gh, args, root, internal_key, owner_key, attestation_key)
    if repair and previous != data:
        raise ValueError("Published Owner sequence has different authenticated data")
    if args.check_only:
        print("OWNER_CHECK_ONLY exact immutable build/base/roundtrips verified; no publication")
        return
    signed = sign(data, owner_key)
    side_blob = sign(side, owner_key) if side["recipes"] else None
    if repair and signed != old_blob:
        raise ValueError("Published Owner sequence signature/envelope differs")
    if not repair:
        gh.cas("owner", old_oid, signed, args.sequence)
    publish_sidecar(gh, args, side_blob, signed, owner_key)
    print(f"OWNER_{'CONFIRMED' if repair else 'PUBLISHED'} sequence={args.sequence} pck_sha256={data['sha256']}")


def parser():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("channel", choices=("internal", "owner"))
    cli.add_argument("--approved-tag", required=True)
    cli.add_argument("--approved-sha", required=True)
    cli.add_argument("--approved-pck-sha256", required=True)
    cli.add_argument("--approved-attestation-sha256", required=True)
    cli.add_argument("--sequence", required=True, type=int)
    cli.add_argument("--min-launcher", required=True, type=int)
    cli.add_argument("--version", required=True)
    cli.add_argument("--changelog", required=True)
    cli.add_argument("--register-embedded-baseline", action="store_true")
    cli.add_argument("--delta-base-tag", action="append", default=[])
    cli.add_argument("--xdelta", default="xdelta3")
    cli.add_argument("--apksigner", default=os.environ.get("BITA_APKSIGNER", "apksigner"))
    cli.add_argument("--apk-cert-sha256", default=os.environ.get("BITA_ANDROID_CERT_SHA256", ""))
    modes = cli.add_mutually_exclusive_group()
    modes.add_argument("--check-only", action="store_true")
    modes.add_argument("--metadata-only", action="store_true")
    return cli


def main(argv=None, gh=None):
    cli = parser()
    args = cli.parse_args(argv)
    check_metadata(args)
    if args.channel == "owner" and (args.register_embedded_baseline or args.delta_base_tag):
        cli.error("Owner uses only frozen Internal metadata; registration and extra bases are Internal only")
    for tag in args.delta_base_tag:
        if not protocol.TAG.fullmatch(tag):
            cli.error("Internal base tags must be exact release tags")
    internal_key, owner_key, attestation_key = require_three_distinct_keys()
    gh = gh if gh is not None else GitHub()
    gh.binding_protected()
    if args.metadata_only:
        print("METADATA_ONLY tuple/trust/ruleset verified; release bytes not checked")
        return
    if not args.check_only:
        if os.environ.get("BITA_IMMUTABLE_RELEASES_APPROVED") != "true":
            raise ValueError("Validate immutable release enforcement before protected publication")
        sign({"preflight": True}, internal_key if args.channel == "internal" else owner_key)
    with tempfile.TemporaryDirectory(prefix="bita-publication-") as work:
        action = internal_action if args.channel == "internal" else owner_action
        action(gh, args, Path(work), internal_key, owner_key, attestation_key)


if __name__ == "__main__":
    main()
