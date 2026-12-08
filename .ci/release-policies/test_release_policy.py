"""Release contract checks. No service access or configuration changes."""
from pathlib import Path
import json
import unittest

import yaml


ROOT = Path(__file__).resolve().parent
PRIVATE = "https://github.com/Heyo-Computer/heyo.git"
PUBLIC = "https://github.com/Heyo-Computer/heyo-public.git"


def load(text):
    return yaml.load(text, Loader=yaml.BaseLoader)


class StagingFirstPolicy(unittest.TestCase):
    def setUp(self):
        self.submissions = load((ROOT / "production-submission.yml").read_text())
        self.config = load((ROOT / "regional-environments.yml").read_text())
        self.environments = self.config["CI_RELEASE_ENVIRONMENTS"]

    def test_ci_ingress_discovers_the_application_instead_of_a_host(self):
        deploy = ROOT.parent.parent / "ci" / "deploy"
        spec = json.loads((deploy / "ci.json").read_text())
        self.assertEqual(spec["discovery"]["service_id"], "ci")
        self.assertTrue(spec["discovery"]["source"]["url"].endswith(
            "/orchestration/services/ci/discovery"))
        self.assertNotIn("region", spec["discovery"])
        self.assertNotIn("upstreams", spec)
        self.assertNotIn("update", spec)
        self.assertNotIn("placement", spec)
        self.assertNotIn("cookie_domain", spec["auth"])
        config = (deploy / "supervisor" / "ci.conf").read_text()
        for name in ["CI_PUBLIC_URL", "CI_DATABASE_URL", "CI_NATS_URL", "CI_ADMIN_EMAILS",
                     "CI_ARTIFACT_URL", "CI_ARTIFACT_TOKEN"]:
            self.assertIn(f'{name}="%(ENV_{name})s"', config)
        self.assertIn('CI_ARTIFACT_SINK="artifacts"', config)

    def test_ci_gate_preserves_machine_access_and_forwards_heyo_admin_identity(self):
        spec = json.loads((ROOT.parent.parent / "ci/deploy/ci.json").read_text())
        gate = spec["auth"]
        self.assertTrue({"google", "app-token", "jwt"}.issubset(gate["provider"]))
        self.assertTrue(gate["forward_identity"])
        jwt = gate["jwt"]
        self.assertEqual(jwt["secret"], {
            "secret": "heyo-auth-prod", "key": "JWT_SECRET", "namespace": "default"})
        self.assertEqual(jwt["algorithms"], ["HS256"])
        self.assertEqual((jwt["issuer"], jwt["audience"]), ("auth-service", "heyo-app"))
        self.assertEqual(jwt["require"], {"role": "admin"})
        self.assertEqual((jwt["subject_claim"], jwt["email_claim"]), ("userId", "email"))
        public = {entry["path"] for entry in gate["public_paths"] if entry["scope"] == "public"}
        self.assertTrue({"/api/submit", "/api/native/", "/api/stream/", "/api/runs/"}.issubset(public))
        for path in ["/release-environments", "/release-builds", "/release-promotions"]:
            self.assertFalse(any(path.startswith(prefix) for prefix in public), path)

    def test_submissions_only_publish_candidates(self):
        self.assertEqual(set(self.submissions), {PRIVATE, PUBLIC})
        for repo, policy in self.submissions.items():
            with self.subTest(repository=repo):
                self.assertEqual(policy["submission_mode"], "publish_candidates")
                plan = load(policy["workflow"])
                self.assertEqual(plan["on"], "release")
                self.assertEqual(set(plan["jobs"]), {"merge"})
                steps = plan["jobs"]["merge"]["steps"]
                self.assertEqual([s["uses"] for s in steps], ["ci/merge-release"])
                self.assertEqual(steps[0]["with"]["manifests"], "[]")

    def test_stage_defaults_preserve_combined_runtime_ownership(self):
        stage = self.environments["stage"]
        self.assertEqual(stage["mode"], "automatic")
        self.assertEqual(set(stage["services"]), {
            "orchestrator", "heyosecret", "app-lb", "pg-fc", "ci",
            "auth", "cloud", "retail", "heyvm", "heyvmd"})
        for name, service in stage["services"].items():
            self.assertEqual(service.get("mode", stage["mode"]),
                             "manual" if name == "heyvmd" else "automatic", name)
        runtime = stage["services"]["heyvm"]
        jobs = load(runtime["workflow"])["jobs"]
        self.assertEqual(list(jobs), ["heyvm-us3", "heyvmd-us3", "heyvm-eu1", "heyvmd-eu1"])
        self.assertEqual(runtime["placements"], {
            "heyvm-us3": "eu1", "heyvmd-us3": "eu1",
            "heyvm-eu1": "us3", "heyvmd-eu1": "us3"})

    def test_promotions_consume_retained_artifacts_and_require_verification(self):
        verified_actions = {
            "ci/rollout-service", "ci/rollout-site", "ci/rollout-pooler",
            "ci/rollout-host-app-lb", "ci/rollout-host-heyvmd",
            "ci/host-heyvm-maintenance", "ci/deploy-controller"}
        for environment, policy in self.environments.items():
            self.assertEqual(policy["require_verification"], "true")
            for name, service in policy["services"].items():
                with self.subTest(environment=environment, service=name):
                    build = self.config["CI_RELEASE_BUILDS"][service["repository"]]
                    selection = build["components"][name]
                    self.assertEqual(service["workflow_id"], build["workflow_id"])
                    plan = load(service["workflow"])
                    self.assertEqual(plan["on"], "promotion")
                    previous = []
                    for job_name, job in plan["jobs"].items():
                        self.assertEqual(job.get("needs", []), previous)
                        previous = [job_name]
                        self.assertNotIn("if", job)
                        self.assertNotIn("continue-on-error", job)
                        self.assertIn(job["steps"][-1]["uses"], verified_actions)
                        for step in job["steps"]:
                            self.assertNotIn("if", step)
                            self.assertNotIn("run", step)
                            self.assertNotIn("continue-on-error", step)
                            self.assertIn(step["uses"], verified_actions | {"ci/promote-service-archive"})
                            if step["uses"] != "ci/host-heyvm-maintenance":
                                for key in ("workflow", "artifact"):
                                    self.assertEqual(step["with"][key], selection[key])

    def test_production_requires_manual_promotion_of_the_staged_bundle(self):
        for environment in self.environments.values():
            for service in ("auth", "cloud"):
                self.assertEqual(environment["services"][service]["serialization_group"],
                                 "auth-cloud-db")
        production = self.environments["production"]
        self.assertEqual(production["mode"], "manual")
        self.assertEqual(production["requires"], ["stage"])
        self.assertEqual(set(production["services"]), {"auth", "cloud", "app-lb"})
        for name, service in production["services"].items():
            self.assertNotIn("mode", service)
            self.assertNotIn("requires", service)
            self.assertEqual(service["repository"], self.environments["stage"]["services"][name]["repository"])
        jobs = load(production["services"]["app-lb"]["workflow"])["jobs"]
        self.assertEqual(list(jobs), ["us4", "us5", "us1"])
        for region, job in jobs.items():
            self.assertEqual(job["steps"][0]["with"]["target"], "app-lb-" + region)


if __name__ == "__main__":
    unittest.main()
