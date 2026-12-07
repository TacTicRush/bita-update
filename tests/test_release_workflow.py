"""Offline negative controls for the GitHub Actions release preflight."""
import copy
import base64
import unittest
from unittest.mock import patch

from tools.release_workflow import gate


def fake_der(c):
    return base64.b64encode(b"0" + c * 421).decode("ascii")


def fixture():
    env = {
        "GITHUB_REPOSITORY": gate.REPO, "GITHUB_EVENT_NAME": "workflow_dispatch",
        "GITHUB_REF": gate.MAIN, "GITHUB_REF_PROTECTED": "true", "GITHUB_RUN_ATTEMPT": "1",
        "GITHUB_SHA": "a" * 40, "BITA_RELEASE_TOOLS_SHA": "b" * 40,
        "GITHUB_WORKFLOW_SHA": "a" * 40,
        "GITHUB_WORKFLOW_REF": f"{gate.REPO}/.github/workflows/catalog-release.yml@{gate.MAIN}",
        "GITHUB_RUN_ID": "909", "GITHUB_ACTOR_ID": "723", "GITHUB_ACTOR": "initiator",
        "GITHUB_TRIGGERING_ACTOR": "initiator", "BITA_RELEASE_REVIEWER_ID": "812",
        "BITA_IMMUTABLE_RELEASES_APPROVED": "true",
        "BITA_BUILD_ATTESTATION_PUBLIC_DER_B64": fake_der(b"b"),
        "BITA_INTERNAL_PUBLIC_DER_B64": fake_der(b"i"),
        "BITA_OWNER_PUBLIC_DER_B64": fake_der(b"o"), "BITA_ANDROID_CERT_SHA256": "e" * 64,
        "BITA_INTERNAL_APP_CLIENT_ID": "Iv23_internal", "BITA_OWNER_APP_CLIENT_ID": "Iv23_owner",
        "REL_CHANNEL": "owner", "REL_TAG": "u1-1-a", "REL_SOURCE_SHA": "a" * 40,
        "REL_ATTESTATION_SHA256": "b" * 64, "REL_PCK_SHA256": "c" * 64, "REL_SEQUENCE": "1", "REL_VERSION": "0.699-U1-D",
        "REL_MIN_LAUNCHER": "2", "REL_CHANGELOG": "First publication\nOffline fixture.",
        "REL_REGISTER_EMBEDDED": "false", "RUNNER_TEMP": "/tmp/fake-runner",
    }
    api = {
        "": {"private": False, "default_branch": "main", "owner": {"id": 100}},
        "rules/branches/main": [
            {"type": "pull_request", "parameters": {
                "required_approving_review_count": 1, "dismiss_stale_reviews_on_push": True,
                "require_last_push_approval": True}},
            {"type": "non_fast_forward"}, {"type": "deletion"},
        ],
    }
    for i, channel in enumerate(("internal", "owner"), start=1):
        name = f"bita-{channel}"
        api[f"environments/{name}"] = {
            "id": i, "name": name, "can_admins_bypass": False,
            "deployment_branch_policy": {"protected_branches": False, "custom_branch_policies": True},
            "protection_rules": [{"type": "required_reviewers", "prevent_self_review": True,
                                  "reviewers": [{"type": "User", "reviewer": {
                                      "id": 812, "login": "reviewer", "type": "User"}}]}],
        }
        api[f"environments/{name}/deployment-branch-policies"] = {
            "total_count": 1, "branch_policies": [{"name": "main", "type": "branch"}]
        }
    api["actions/runs/909/approvals"] = [
        {"state": "approved", "user": {"id": 812},
         "comment": gate.challenge(env, gate.read_tuple(env)),
         "environments": [{"id": 2, "name": "bita-owner"}]},
    ]
    return env, api


class WorkflowGateTests(unittest.TestCase):
    def setUp(self):
        self.env, self.api = fixture()

    def test_exact_policies_and_approval(self):
        gate.require_context(self.env)
        gate.verify_protections(self.env, self.api.__getitem__)
        gate.verify_approval(self.env, gate.read_tuple(self.env), self.api.__getitem__)

    def test_other_repository_branch_event_and_retry_denied(self):
        for key, value in [("GITHUB_REPOSITORY", "user/fork"), ("GITHUB_REF_PROTECTED", "false"),
                           ("GITHUB_REF", "refs/heads/test"), ("GITHUB_RUN_ATTEMPT", "2"),
                           ("GITHUB_EVENT_NAME", "pull_request_target"),
                           ("GITHUB_WORKFLOW_REF", "other-workflow-ref"),
                           ("GITHUB_WORKFLOW_SHA", "b" * 40),
                           ("BITA_IMMUTABLE_RELEASES_APPROVED", "false"),
                           ("BITA_RELEASE_TOOLS_SHA", "main"),
                           ("BITA_OWNER_APP_CLIENT_ID", self.env["BITA_INTERNAL_APP_CLIENT_ID"])]:
            with self.subTest(key=key), self.assertRaises(gate.Denied):
                gate.require_context(self.env | {key: value})

    def test_special_tag_and_noncanonical_ordinal_denied(self):
        for key, value in [("REL_TAG", "u1-x/y"), ("REL_SEQUENCE", "002"),
                           ("REL_ATTESTATION_SHA256", "moving-ref"), ("REL_PCK_SHA256", "moving-ref"), ("REL_REGISTER_EMBEDDED", "true"),
                           ("REL_MIN_LAUNCHER", "99999999999")]:
            with self.subTest(key=key), self.assertRaises(gate.Denied):
                gate.read_tuple(self.env | {key: value})

    def test_incomplete_effective_branch_protections_denied(self):
        self.api["rules/branches/main"].pop()
        with self.assertRaises(gate.Denied):
            gate.verify_protections(self.env, self.api.__getitem__)

    def test_wrong_rule_or_wildcard_denied(self):
        self.api["environments/bita-owner/deployment-branch-policies"]["branch_policies"][0]["name"] = "*"
        with self.assertRaises(gate.Denied):
            gate.verify_protections(self.env, self.api.__getitem__)

    def test_same_name_tag_is_not_branch_protection(self):
        self.api["environments/bita-owner/deployment-branch-policies"]["branch_policies"][0]["type"] = "tag"
        with self.assertRaises(gate.Denied):
            gate.verify_protections(self.env, self.api.__getitem__)

    def test_admin_bypass_enabled_denied(self):
        self.api["environments/bita-owner"]["can_admins_bypass"] = True
        with self.assertRaises(gate.Denied):
            gate.verify_protections(self.env, self.api.__getitem__)

    def test_reviewer_must_not_own_catalog_dispatch_or_retry(self):
        for key, value in [("BITA_RELEASE_REVIEWER_ID", "100"), ("BITA_RELEASE_REVIEWER_ID", "723"),
                           ("GITHUB_TRIGGERING_ACTOR", "Reviewer")]:
            with self.subTest(key=key, val=value), self.assertRaises(gate.Denied):
                gate.verify_protections(self.env | {key: value}, self.api.__getitem__)

    def test_nonreviewed_admin_skip_denied_even_if_ui_toggle_is_not_returned(self):
        for channel in ("internal", "owner"):
            self.api[f"environments/bita-{channel}"].pop("can_admins_bypass")
        gate.verify_protections(self.env, self.api.__getitem__)  # actual REST shape
        self.api["actions/runs/909/approvals"] = []
        with self.assertRaises(gate.Denied):
            gate.verify_approval(self.env, gate.read_tuple(self.env), self.api.__getitem__)

    def test_generic_approval_comment_or_wrong_identity_or_environment_denied(self):
        path = "actions/runs/909/approvals"
        for changes in ({"comment": "yes"}, {"user": {"id": 1}},
                        {"environments": [{"id": 1, "name": "bita-internal"}]},
                        {"state": "pending"}):
            with self.subTest(changes=changes):
                api = copy.deepcopy(self.api)
                api[path][0].update(changes)
                with self.assertRaises(gate.Denied):
                    gate.verify_approval(self.env, gate.read_tuple(self.env), api.__getitem__)

    def test_tuple_digest_changes_on_any_approved_fact_or_execution_pin(self):
        data = gate.read_tuple(self.env)
        expected = gate.challenge(self.env, data)
        for key, value in [("REL_CHANGELOG", "different"), ("REL_PCK_SHA256", "d" * 64),
                           ("REL_SOURCE_SHA", "d" * 40), ("REL_TAG", "u1-1-b"),
                           ("REL_MIN_LAUNCHER", "3"), ("GITHUB_SHA", "d" * 40),
                           ("REL_ATTESTATION_SHA256", "d" * 64), ("BITA_OWNER_APP_CLIENT_ID", "Iv23_other"),
                           ("BITA_RELEASE_TOOLS_SHA", "d" * 40), ("GITHUB_RUN_ID", "910"),
                           ("BITA_ANDROID_CERT_SHA256", "d" * 64),
                           ("BITA_INTERNAL_PUBLIC_DER_B64", fake_der(b"j")),
                           ("BITA_OWNER_PUBLIC_DER_B64", fake_der(b"j")),
                           ("BITA_BUILD_ATTESTATION_PUBLIC_DER_B64", fake_der(b"j"))]:
            with self.subTest(key=key):
                altered = self.env | {key: value}
                self.assertNotEqual(expected, gate.challenge(altered, gate.read_tuple(altered)))

    def test_installation_permissions_are_catalog_only(self):
        only_catalog = {"total_count": 1, "repositories": [{"full_name": gate.REPO, "private": False}]}
        token_env = self.env | {"GH_TOKEN": "fixture-app-token"}
        gate.verify_app_scope(token_env, lambda path: only_catalog)
        with self.assertRaises(gate.Denied):
            gate.verify_app_scope(token_env, lambda path: {"total_count": 2, "repositories":
                only_catalog["repositories"] + [{"full_name": "example/private", "private": True}]})
        with self.assertRaises(gate.Denied):
            gate.verify_app_scope(self.env, lambda path: only_catalog)

    def test_missing_duplicate_or_malformed_public_trust_pins_denied(self):
        for changed in ({"BITA_ANDROID_CERT_SHA256": ""}, {"BITA_OWNER_PUBLIC_DER_B64": "!!!"},
                        {"BITA_INTERNAL_PUBLIC_DER_B64": self.env["BITA_BUILD_ATTESTATION_PUBLIC_DER_B64"]}):
            with self.subTest(changed=changed), self.assertRaises(gate.Denied):
                gate.require_context(self.env | changed)

    def test_check_only_cannot_receive_signing_key_and_requires_explicit_activation(self):
        base = self.env | {"BITA_RELEASE_ENABLED": "true", "GH_TOKEN": "fixture"}
        with patch.object(gate.subprocess, "run") as call:
            for env, check in [(base | {"BITA_MANIFEST_KEY_PEM": "fixture"}, True),
                               (base, False), (base | {"BITA_RELEASE_ENABLED": "false"}, True)]:
                with self.assertRaises(gate.Denied):
                    gate.invoke(env, gate.read_tuple(env), check)
            call.assert_not_called()

    def test_user_change_log_is_passed_as_single_data_argument(self):
        env = self.env | {"BITA_RELEASE_ENABLED": "true", "GH_TOKEN": "fixture",
                          "REL_CHANGELOG": "Text $(not-a-shell-command); with punctuation"}
        with patch.object(gate.subprocess, "run") as call:
            gate.invoke(env, gate.read_tuple(env), True)
            args = call.call_args.args[0]
            self.assertEqual(call.call_args.kwargs, {"check": True})
            self.assertEqual(args[args.index("--changelog") + 1], env["REL_CHANGELOG"])
            self.assertEqual(args[args.index("--approved-attestation-sha256") + 1], env["REL_ATTESTATION_SHA256"])
            self.assertEqual(args[-1], "--check-only")


if __name__ == "__main__":
    unittest.main()
