#!/usr/bin/env python3
"""Emit reviewable GitHub setup payloads or read the public catalog's current policy. Never mutates GitHub."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
import urllib.error
import urllib.request

REPO = "TacTicRush/bita-update"
OWNER = 86121875
ENVIRONMENTS = ("bita-internal", "bita-owner")


def ruleset(name, target, ref, rules, bypass=()):
    return {"name": name, "target": target, "enforcement": "active",
            "conditions": {"ref_name": {"include": [ref], "exclude": []}},
            "bypass_actors": list(bypass), "rules": list(rules)}


def desired(reviewer, internal_app, owner_app):
    if reviewer <= 0 or reviewer == OWNER:
        raise ValueError("reviewer must be a real independent user, not the repository owner")
    if min(internal_app, owner_app) <= 0 or internal_app == owner_app:
        raise ValueError("two distinct release GitHub App IDs required")
    no_rewrite = ruleset("BITA main: no rewrite or deletion", "branch", "refs/heads/main",
                         [{"type": "non_fast_forward"}, {"type": "deletion"}])
    builds = ruleset("BITA BUILD_ID: immutable binding", "tag", "refs/tags/bita-build/*",
                     [{"type": "update"}, {"type": "deletion"}])
    reviews = ruleset("BITA main: reviewed changes", "branch", "refs/heads/main", [{
        "type": "pull_request",
        "parameters": {"required_approving_review_count": 1, "dismiss_stale_reviews_on_push": True,
                       "require_last_push_approval": True, "require_code_owner_review": False,
                       "required_review_thread_resolution": True, "allowed_merge_methods": ["squash", "merge"]},
    }], [{"actor_id": n, "actor_type": "Integration", "bypass_mode": "always"} for n in (internal_app, owner_app)])
    environment = {"reviewers": [{"type": "User", "id": reviewer}], "prevent_self_review": True,
                   "deployment_branch_policy": {"protected_branches": False, "custom_branch_policies": True}}
    return {"main-no-rewrite.json": no_rewrite, "build-id.json": builds, "main-review.json": reviews,
            "environment.json": environment, "environment-branch.json": {"name": "main", "type": "branch"}}


def read_api(path):
    if not path.startswith("/"):
        raise ValueError("expected absolute API path")
    url = f"https://api.github.com/repos/{REPO}{path}"
    request = urllib.request.Request(url, headers={"Accept": "application/vnd.github+json",
                                    "X-GitHub-Api-Version": "2026-03-10", "User-Agent": "bita-public-policy-read"})
    # No cookies or authentication, no workflow or repo mutation.
    with urllib.request.urlopen(request, timeout=15) as response:
        if response.geturl().split("/")[2] != "api.github.com":
            raise ValueError("unexpected GitHub API redirect")
        return json.load(response)


def github_cli_read(path):
    if not path.startswith("/"):
        raise ValueError("expected absolute API path")
    try:
        data = subprocess.run(["gh", "api", "--method", "GET", "repos/" + REPO + path,
                               "-H", "X-GitHub-Api-Version: 2026-03-10"],
                              capture_output=True, check=True, timeout=25).stdout
    except subprocess.SubprocessError as exc:
        raise OSError("GitHub CLI cannot read this setting") from exc
    return json.loads(data)


def snapshot(reader, reviewer=None):
    observed = {}
    errors = {}

    def fetch(path):
        try:
            return reader(path)
        except (ValueError, KeyError, OSError) as exc:
            errors[path] = str(exc)
            return None

    branch = fetch("/branches/main")
    observed["main_branch_protected"] = branch is not None and branch.get("protected") is True
    listed = fetch("/rulesets?per_page=100")
    observed["build_id_tag_ruleset"] = False
    observed["main_no_rewrite_or_delete"] = False
    observed["main_review_requires_approver"] = False
    for brief in (listed or []):
        if brief.get("enforcement") != "active":
            continue
        r = fetch("/rulesets/" + str(brief["id"]))
        if r is None:
            continue
        ref = r.get("conditions", {}).get("ref_name", {})
        types = {x.get("type") for x in r.get("rules", [])}
        includes = ref.get("include", [])
        if ("refs/tags/bita-build/*" in includes and r.get("target") == "tag"
                and not ref.get("exclude") and r.get("bypass_actors") == [] and {"update", "deletion"} <= types):
            observed["build_id_tag_ruleset"] = True
        if "refs/heads/main" in includes and r.get("target") == "branch" and not ref.get("exclude"):
            if {"non_fast_forward", "deletion"} <= types and r.get("bypass_actors") == []:
                observed["main_no_rewrite_or_delete"] = True
            if (r.get("bypass_actors") is not None and all(x.get("actor_type") == "Integration"
                    for x in r.get("bypass_actors", [])) and any(
                    x.get("type") == "pull_request" and x.get("parameters", {}).get("required_approving_review_count", 0) >= 1
                    for x in r.get("rules", []))):
                observed["main_review_requires_approver"] = True
    for env in ENVIRONMENTS:
        cfg = fetch("/environments/" + env)
        br = fetch("/environments/" + env + "/deployment-branch-policies")
        rules = [] if cfg is None else cfg.get("protection_rules", [])
        reviewers = [row for rule in rules if rule.get("type") == "required_reviewers"
                      and rule.get("prevent_self_review") is True for row in rule.get("reviewers", [])]
        ids = [row.get("reviewer", {}).get("id") for row in reviewers if row.get("type") == "User"]
        observed[env] = {
            "independent_exact_reviewer": reviewer is not None and reviewer != OWNER and len(reviewers) == 1 and ids == [reviewer],
            "main_only": cfg is not None and cfg.get("deployment_branch_policy") == {
                "protected_branches": False, "custom_branch_policies": True} and br is not None
                and br.get("total_count") == 1 and [(x.get("name"), x.get("type")) for x in br.get("branch_policies", [])] == [("main","branch")],
            "admin_bypass_reports_true": cfg is not None and cfg.get("can_admins_bypass") is True,
            "admin_bypass_ui_check_required": True,
        }
    immutable = fetch("/releases?per_page=10")
    observed["frozen_release_readback_examples"] = [r["tag_name"] for r in (immutable or []) if r.get("immutable") is True]
    observed["immutable_configuration_ui_check_required"] = True
    return {"repository": REPO, "read_only": True, "observed": observed, "unreadable": errors,
            "note": "Check admin-bypass switch, exact App permissions and immutable setting in UI. This snapshot never authorizes publishing."}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    plan = sub.add_parser("plan")
    for item in ("reviewer-id", "internal-app-id", "owner-app-id"):
        plan.add_argument("--" + item, type=int, required=True)
    plan.add_argument("--out", type=Path, required=True)
    verify = sub.add_parser("inspect")
    verify.add_argument("--reviewer-id", type=int)
    verify.add_argument("--via-gh", action="store_true", help="use your already authenticated gh CLI, GET only")
    args = parser.parse_args()
    if args.action == "inspect":
        print(json.dumps(snapshot(github_cli_read if args.via_gh else read_api, args.reviewer_id), indent=2))
        return 0
    try:
        locally = desired(args.reviewer_id,args.internal_app_id,args.owner_app_id)
        args.out.mkdir(mode=0o700, exist_ok=False)
        for name, body in locally.items():
            (args.out/name).write_text(json.dumps(body, indent=2) + "\n")
        print("Wrote local templates only. No settings, refs or secrets changed.")
    except (OSError,ValueError) as exc:
        print(f"Setup plan refused: {exc}",file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
