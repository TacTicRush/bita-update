#!/usr/bin/env python3
"""Gate the reviewed catalog workflow without trusting user-supplied shell commands."""
import argparse
import base64
import binascii
import hashlib
import json
import os
import re
import subprocess
from pathlib import Path

REPO = "TacTicRush/bita-update"
MAIN = "refs/heads/main"
CHANNELS = {"internal", "owner"}
DIGEST = re.compile(r"[a-f0-9]{64}", re.ASCII)
SHA = re.compile(r"[a-f0-9]{40}", re.ASCII)
APP = re.compile(r"[A-Za-z0-9._-]{8,100}", re.ASCII)
TAG = re.compile(r"u1-[a-zA-Z0-9._-]{1,115}", re.ASCII)
DECIMAL = re.compile(r"[1-9][0-9]{0,15}", re.ASCII)
MAX_SEQUENCE = 9007199254740991
MAX_LAUNCHER = 2147483647


class Denied(ValueError):
    """Invalid signed release context or missing independent GitHub review."""


def must(ok, message):
    if not ok:
        raise Denied(message)


def trusted_pins(env):
    pins = {}
    for kind in ("build_attestation", "internal", "owner"):
        encoded = env.get(f"BITA_{kind.upper()}_PUBLIC_DER_B64", "")
        try:
            raw = base64.b64decode(encoded, validate=True)
        except (binascii.Error, ValueError):
            raise Denied("invalid public trust pin") from None
        must(256 <= len(raw) <= 2048 and base64.b64encode(raw).decode("ascii") == encoded,
             "missing/noncanonical public trust pin")
        pins[kind + "_der_sha256"] = hashlib.sha256(raw).hexdigest()
    must(len(set(pins.values())) == 3, "the trust roots for builder/Internal/Owner must differ")
    cert = env.get("BITA_ANDROID_CERT_SHA256", "")
    must(DIGEST.fullmatch(cert), "Android certificate SHA-256 pin missing")
    pins["android_cert_sha256"] = cert
    return pins


def require_context(env):
    must(env.get("GITHUB_REPOSITORY", "").lower() == REPO.lower(), "wrong catalog")
    must(env.get("GITHUB_EVENT_NAME") == "workflow_dispatch", "release dispatch required")
    must(env.get("GITHUB_REF") == MAIN and env.get("GITHUB_REF_PROTECTED") == "true", "protected main required")
    # GET approvals is run-scoped, not attempt-scoped. Require a fresh dispatch rather
    # than carrying a previous attempt's approval into a retry.
    must(env.get("GITHUB_RUN_ATTEMPT") == "1", "reruns cannot publish: dispatch afresh")
    must(SHA.fullmatch(env.get("GITHUB_SHA", "")), "invalid dispatch SHA")
    must(env.get("GITHUB_WORKFLOW_REF", "").lower() == f"{REPO}/.github/workflows/catalog-release.yml@{MAIN}".lower()
         and env.get("GITHUB_WORKFLOW_SHA") == env.get("GITHUB_SHA"), "unapproved release workflow identity")
    must(SHA.fullmatch(env.get("BITA_RELEASE_TOOLS_SHA", "")), "reviewed tooling SHA missing")
    must(DECIMAL.fullmatch(env.get("GITHUB_RUN_ID", "")), "invalid GitHub run id")
    must(DECIMAL.fullmatch(env.get("GITHUB_ACTOR_ID", "")), "missing dispatch actor")
    must(bool(env.get("GITHUB_ACTOR")) and bool(env.get("GITHUB_TRIGGERING_ACTOR")), "missing actor identity")
    must(DECIMAL.fullmatch(env.get("BITA_RELEASE_REVIEWER_ID", "")), "missing independent reviewer pin")
    must(env.get("BITA_IMMUTABLE_RELEASES_APPROVED") == "true", "immutable setup unconfirmed")
    app_internal, app_owner = (env.get("BITA_INTERNAL_APP_CLIENT_ID", ""), env.get("BITA_OWNER_APP_CLIENT_ID", ""))
    must(APP.fullmatch(app_internal) and APP.fullmatch(app_owner) and app_internal != app_owner,
         "two distinct GitHub App Client IDs are mandatory")
    trusted_pins(env)


def read_tuple(env):
    channel = env.get("REL_CHANNEL", "")
    tag = env.get("REL_TAG", "")
    source = env.get("REL_SOURCE_SHA", "")
    pck = env.get("REL_PCK_SHA256", "")
    attestation = env.get("REL_ATTESTATION_SHA256", "")
    sequence = env.get("REL_SEQUENCE", "")
    min_launcher = env.get("REL_MIN_LAUNCHER", "")
    version = env.get("REL_VERSION", "")
    log = env.get("REL_CHANGELOG", "")
    embedded = env.get("REL_REGISTER_EMBEDDED", "")
    must(channel in CHANNELS, "unsupported channel")
    must(TAG.fullmatch(tag), "invalid release tag")
    must(SHA.fullmatch(source) and DIGEST.fullmatch(pck) and DIGEST.fullmatch(attestation),
         "exact source SHA, PCK digest and attestation digest are mandatory")
    must(DECIMAL.fullmatch(sequence) and int(sequence) <= MAX_SEQUENCE, "invalid sequence")
    must(DECIMAL.fullmatch(min_launcher) and int(min_launcher) <= MAX_LAUNCHER, "invalid launcher floor")
    must(0 < len(version.encode("utf-8")) <= 120 and version.strip() == version and version.isprintable(), "invalid version")
    must(0 < len(log.encode("utf-8")) <= 4096 and any(c.isalnum() for c in log)
         and all(c.isprintable() or c in "\n\r\t" for c in log), "invalid changelog")
    must(embedded in {"true", "false"} and (channel == "internal" or embedded == "false"), "embedded A flag is for Internal only")
    return dict(channel=channel, tag=tag, source_sha=source, pck_sha256=pck,
                attestation_sha256=attestation, sequence=int(sequence), version=version,
                min_launcher=int(min_launcher), changelog=log,
                register_embedded_baseline=embedded == "true")


def challenge(env, data):
    canonical = dict(metadata=data, repo=REPO, run_id=env["GITHUB_RUN_ID"],
                     dispatch_sha=env["GITHUB_SHA"], tools_sha=env["BITA_RELEASE_TOOLS_SHA"],
                     reviewer_id=env["BITA_RELEASE_REVIEWER_ID"],
                     app_client_id=env[f"BITA_{data['channel'].upper()}_APP_CLIENT_ID"],
                     public_trust_pins=trusted_pins(env))
    wire = json.dumps(canonical, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return "BITA-APPROVE " + hashlib.sha256(wire).hexdigest()


def github_json(endpoint):
    p = subprocess.run(["gh", "api", "-H", "X-GitHub-Api-Version: 2026-03-10", endpoint],
                       capture_output=True, check=True, timeout=30)
    return json.loads(p.stdout)


def api(path):
    # Fixed origin and fixed catalog prefix; caller never supplies shell or an API base URL.
    return github_json(f"repos/{REPO}" + ("/" + path if path else ""))


def verify_app_scope(env, get=github_json):
    must(bool(env.get("GH_TOKEN")), "no scoped installation credential")
    installs = get("installation/repositories")
    accessible = installs.get("repositories", [])
    must(installs.get("total_count") == 1 and len(accessible) == 1
         and accessible[0].get("full_name", "").lower() == REPO.lower() and accessible[0].get("private") is False,
         "publisher installation token is not restricted to the public catalog")


def verify_protections(env, get=api):
    actor = int(env["GITHUB_ACTOR_ID"])
    reviewer = int(env["BITA_RELEASE_REVIEWER_ID"])
    repo = get("")
    must(repo.get("private") is False and repo.get("default_branch") == "main",
         "catalog visibility/default branch is not the reviewed setup")
    owner = repo.get("owner", {}).get("id")
    must(isinstance(owner, int) and reviewer not in {actor, owner}, "reviewer is the owner or dispatcher")
    rules = get("rules/branches/main")
    kinds = {r.get("type") for r in rules}
    must({"pull_request", "non_fast_forward", "deletion"} <= kinds, "catalog main Ruleset incomplete")
    must(any(r.get("type") == "pull_request"
             and r.get("parameters", {}).get("required_approving_review_count", 0) >= 1
             and r.get("parameters", {}).get("dismiss_stale_reviews_on_push") is True
             and r.get("parameters", {}).get("require_last_push_approval") is True for r in rules),
         "catalog main lacks an effective independent PR review rule")
    for channel in sorted(CHANNELS):
        name = f"bita-{channel}"
        item = get(f"environments/{name}")
        must(item.get("name") == name and isinstance(item.get("id"), int), "missing protected environment")
        # GitHub's environment REST representation may not include the UI checkbox.
        # When present, fail closed on true. A real exact approval proof below is mandatory
        # regardless, so not even a bypassed job can reach the mutation step.
        must(item.get("can_admins_bypass") in {None, False}, "admin bypass is enabled")
        must(item.get("deployment_branch_policy") == {"protected_branches": False, "custom_branch_policies": True},
             "environment branch allow-list missing")
        policies = get(f"environments/{name}/deployment-branch-policies")
        p = policies.get("branch_policies", [])
        must(policies.get("total_count") == 1 and len(p) == 1
             and p[0].get("name") == "main" and p[0].get("type") == "branch",
             "environment must accept only branch main (not a tag/wildcard)")
        approvals = [r for r in item.get("protection_rules", []) if r.get("type") == "required_reviewers"]
        must(len(approvals) == 1 and approvals[0].get("prevent_self_review") is True,
             "required reviewer or prevent-self-review missing")
        configured = approvals[0].get("reviewers", [])
        must(len(configured) == 1 and configured[0].get("type") == "User",
             "exactly one named human reviewer required in each environment")
        user = configured[0].get("reviewer", {})
        login = user.get("login", "")
        must(user.get("id") == reviewer and bool(login) and user.get("type") != "Bot"
             and login.casefold() not in {env["GITHUB_ACTOR"].casefold(), env["GITHUB_TRIGGERING_ACTOR"].casefold()},
             "configured reviewer is not the pinned independent identity")


def verify_approval(env, data, get=api):
    target = f"bita-{data['channel']}"
    target_id = get(f"environments/{target}")["id"]
    proofs = get(f"actions/runs/{env['GITHUB_RUN_ID']}/approvals")
    exact = challenge(env, data)
    reviewer_id = int(env["BITA_RELEASE_REVIEWER_ID"])
    target_proofs = [p for p in proofs if any(e.get("id") == target_id and e.get("name") == target
                                              for e in p.get("environments", []))]
    must(not any(p.get("state") == "rejected" for p in target_proofs), "an earlier approval decision rejected this exact environment")
    must(any(p.get("state") == "approved" and p.get("user", {}).get("id") == reviewer_id
             and p.get("comment") == exact for p in target_proofs),
         "no exact independent approval proof for this environment and tuple")


def invoke(env, data, check_only):
    must(env.get("BITA_RELEASE_ENABLED") == "true", "production publication has not been enabled")
    must(bool(env.get("GH_TOKEN")), "catalog publisher credential missing")
    must(bool(env.get("BITA_MANIFEST_KEY_PEM")) is (not check_only), "signing key isolation failed")
    xdelta = Path(env["RUNNER_TEMP"]) / "bita-xdelta/encoder/xdelta3"
    args = ["python3", "tools/catalog_publish.py", data["channel"], "--approved-tag", data["tag"],
            "--approved-sha", data["source_sha"], "--approved-pck-sha256", data["pck_sha256"],
            "--approved-attestation-sha256", data["attestation_sha256"],
            "--sequence", str(data["sequence"]), "--version", data["version"],
            "--min-launcher", str(data["min_launcher"]), "--changelog", data["changelog"],
            "--xdelta", str(xdelta)]
    if data["register_embedded_baseline"]:
        args.append("--register-embedded-baseline")
    if check_only:
        args.append("--check-only")
    subprocess.run(args, check=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=["preflight", "verify-approval", "verify-app-scope", "invoke"])
    parser.add_argument("--check-only", action="store_true")
    args = parser.parse_args()
    env = os.environ
    require_context(env)
    data = read_tuple(env)
    if args.command == "invoke":
        invoke(env, data, args.check_only)
    elif args.command == "verify-app-scope":
        verify_app_scope(env)
        print("Installation token has access only to the public update catalog.")
    else:
        verify_protections(env)
        if args.command == "verify-approval":
            verify_approval(env, data)
            print("Independent reviewer and exact release approval verified.")
        else:
            # Tuple values are data, not Markdown executable text. Escape metacharacters
            # in the displayed JSON without changing the hashed canonical tuple.
            review = challenge(env, data)
            rendered = json.dumps(data | {"public_trust_pins": trusted_pins(env)}, ensure_ascii=True, indent=2).replace("`", "\\u0060")
            summary = ("## BITA release review\n\n"
                       "Check the selected draft/frozen release and signed attestation/receipt "
                       "before approving. Paste exactly the following comment, without backticks:\n\n"
                       f"`{review}`\n\n```json\n{rendered}\n```\n")
            with open(env["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as dest:
                dest.write(summary)
            print("Catalog protection prerequisites verified. Inspect the job summary.")


if __name__ == "__main__":
    try:
        main()
    except (Denied, KeyError, TypeError, json.JSONDecodeError,
            subprocess.CalledProcessError, subprocess.TimeoutExpired) as exc:
        # Keep user controlled data, catalog response bodies and credentials out of workflow logs.
        raise SystemExit(str(exc) if isinstance(exc, Denied) else
                         "BITA release policy or verification failed (no fallback to publication).") from None
