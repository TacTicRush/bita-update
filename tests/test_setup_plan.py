import sys
import unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"tools"))
import setup_plan as sp


class TestSetup(unittest.TestCase):
    def test_exact_five_local_templates_and_protected_names(self):
        plan = sp.desired(10,20,30)
        self.assertEqual(len(plan),5)
        self.assertEqual(plan["build-id.json"]["conditions"]["ref_name"]["include"], ["refs/tags/bita-build/*"])
        self.assertEqual(plan["build-id.json"]["bypass_actors"], [])
        self.assertEqual(plan["main-no-rewrite.json"]["bypass_actors"], [])
        self.assertEqual(plan["environment.json"]["reviewers"], [{"type":"User","id":10}])
        self.assertIs(plan["environment.json"]["prevent_self_review"],True)
        self.assertNotIn("can_admins_bypass",plan["environment.json"])  # switch must be verified via UI
        self.assertEqual(plan["environment-branch.json"], {"name":"main","type":"branch"})

    def test_reject_owner_as_independent(self):
        with self.assertRaises(ValueError):
            sp.desired(sp.OWNER,20,30)

    def test_reject_same_publishing_identity(self):
        with self.assertRaises(ValueError):
            sp.desired(10,20,20)

    def test_empty_or_unavailable_cannot_be_marked_verified(self):
        def reject(path):
            raise OSError("not reported")
        result = sp.snapshot(reject,10)
        state=result["observed"]
        self.assertFalse(state["build_id_tag_ruleset"])
        self.assertFalse(state["bita-owner"]["independent_exact_reviewer"])
        self.assertTrue(state["bita-owner"]["admin_bypass_ui_check_required"])
        self.assertTrue(result["unreadable"])

    def test_reports_two_protected_review_surfaces(self):
        route = {"/branches/main": {"protected":True},
                 "/rulesets?per_page=100": [{"enforcement":"active","id":1},{"enforcement":"active","id":2},{"enforcement":"active","id":3}],
                 "/releases?per_page=10":[{"tag_name":"sample","immutable":True}]}
        settings=sp.desired(10,20,30)
        for i,k in enumerate(("main-no-rewrite.json","build-id.json","main-review.json"),1):
            route["/rulesets/"+str(i)] = settings[k]
        env = {"protection_rules":[{"type":"required_reviewers","prevent_self_review":True,
                                    "reviewers":[{"type":"User","reviewer":{"id":10}}]}],
               "deployment_branch_policy":{"custom_branch_policies":True,"protected_branches":False}}
        for name in sp.ENVIRONMENTS:
            route["/environments/"+name]=env
            route["/environments/"+name+"/deployment-branch-policies"] = {
                "total_count":1,"branch_policies":[{"name":"main","type":"branch"}]}
        result=sp.snapshot(route.__getitem__,10)["observed"]
        self.assertTrue(result["main_no_rewrite_or_delete"])
        self.assertTrue(result["main_review_requires_approver"])
        self.assertTrue(result["build_id_tag_ruleset"])
        self.assertTrue(result["bita-owner"]["independent_exact_reviewer"])
        self.assertTrue(result["bita-owner"]["main_only"])
        self.assertTrue(result["bita-owner"]["admin_bypass_ui_check_required"])
        self.assertEqual(result["frozen_release_readback_examples"],["sample"])


if __name__ == "__main__":
    unittest.main()
