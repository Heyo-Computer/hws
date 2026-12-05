"""Operator contract: private heyo stages candidates before production promotion.

Run with Python 3 and PyYAML. These checks never contact or change a server.
"""
from pathlib import Path
import unittest

import yaml


ROOT = Path(__file__).resolve().parent
REPO = "https://github.com/Heyo-Computer/heyo.git"


def load(name):
    # BaseLoader preserves workflow keys such as `on` (YAML 1.1 treats it as bool).
    return yaml.load((ROOT / name).read_text(), Loader=yaml.BaseLoader)


def workflow(value):
    return yaml.load(value, Loader=yaml.BaseLoader)


class StagingFirstPolicy(unittest.TestCase):
    def setUp(self):
        self.submission = load("us2-production.yml")[REPO]
        self.config = load("us2-heyo-environments.yml")
        self.environments = self.config["CI_RELEASE_ENVIRONMENTS"]

    def test_submission_only_publishes_validated_candidates(self):
        self.assertEqual(self.submission["submission_mode"], "publish_candidates")
        plan = workflow(self.submission["workflow"])
        self.assertEqual(plan["on"], "release")
        self.assertEqual(set(plan["jobs"]), {"merge"})
        steps = plan["jobs"]["merge"]["steps"]
        self.assertEqual([s["uses"] for s in steps], ["ci/merge-release"])
        self.assertEqual(steps[0]["with"]["manifests"], "[]")
        self.assertNotIn("service_deployments", self.submission)

    def test_stage_uses_retained_artifacts_in_region_order(self):
        builds = self.config["CI_RELEASE_BUILDS"][REPO]
        stage = self.environments["stage"]
        self.assertEqual(stage["mode"], "automatic")
        self.assertEqual(builds["components"], {
            "auth": {"workflow": ".ci/workflows/auth.yml", "job": "build", "artifact": "auth"},
            "heyvm": {"workflow": ".ci/workflows/mvm-ctrl.yml", "job": "build", "artifact": "heyvm"},
        })
        self.assertEqual(stage["network"], builds["network"])
        self.assertEqual(set(stage["services"]), set(builds["components"]))
        expected = {"auth": ["us3", "eu1"],
                    "heyvm": ["heyvm-us3", "heyvmd-us3", "heyvm-eu1", "heyvmd-eu1"]}
        for service, order in expected.items():
            with self.subTest(service=service):
                policy = stage["services"][service]
                self.assertEqual(policy["repository"], REPO)
                self.assertNotIn("mode", policy)
                self.assertEqual(policy["workflow_id"], builds["workflow_id"])
                plan = workflow(policy["workflow"])
                self.assertEqual(plan["on"], "promotion")
                self.assertEqual(list(plan["jobs"]), order)
                for i, name in enumerate(order):
                    job = plan["jobs"][name]
                    self.assertEqual(job.get("needs", []), order[i-1:i] if i else [])
                    self.assertNotIn("if", job)
                    for step in job["steps"]:
                        self.assertNotIn("run", step)
                        self.assertNotIn("if", step)
                        self.assertNotIn("continue-on-error", step)
                        selection = step["with"]
                        target = ("auth-" + name if service == "auth"
                                  else name.removeprefix("heyvm-"))
                        self.assertEqual(selection["target"], target)
                        if step["uses"] == "ci/host-heyvm-maintenance":
                            self.assertEqual(selection["archive-id"],
                                             "${{ steps.publish.outputs.archive-id }}")
                        else:
                            for key in ("workflow", "artifact"):
                                self.assertEqual(selection[key], builds["components"][service][key])
                if service == "heyvm":
                    self.assertEqual(policy["placements"], {
                        "heyvm-us3": "eu1", "heyvmd-us3": "eu1",
                        "heyvm-eu1": "us3", "heyvmd-eu1": "us3"})
                else:
                    targets = policy["service_targets"]
                    self.assertEqual({v["url"] for v in targets.values()}, {
                        "https://admin.us3.heyo.work", "https://admin.eu1.heyo.work"})

    def test_production_requires_explicit_promotion_of_staged_auth(self):
        production = self.environments["production"]
        self.assertEqual(production["mode"], "manual")
        self.assertEqual(production["requires"], ["stage"])
        self.assertEqual(set(production["services"]), {"auth"})
        auth = production["services"]["auth"]
        self.assertNotIn("mode", auth)
        self.assertNotIn("requires", auth)
        self.assertEqual(auth["repository"], REPO)
        plan = workflow(auth["workflow"])
        self.assertEqual(plan["on"], "promotion")
        steps = plan["jobs"]["auth"]["steps"]
        self.assertEqual([s["uses"] for s in steps], ["ci/rollout-service"])
        selection = self.config["CI_RELEASE_BUILDS"][REPO]["components"]["auth"]
        for key in ("workflow", "artifact"):
            self.assertEqual(steps[0]["with"][key], selection[key])
        target = auth["service_targets"][steps[0]["with"]["target"]]
        self.assertEqual(target["url"], "https://admin.us5.heyo.work")
        self.assertEqual(target["deployment"], "heyo-auth")


if __name__ == "__main__":
    unittest.main()
