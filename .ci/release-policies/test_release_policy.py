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

    def test_runner_observation_is_owned_only_by_staging_ci(self):
        configured = {(env, name): service["runner_observation"]
                      for env, policy in self.environments.items()
                      for name, service in policy["services"].items()
                      if "runner_observation" in service}
        runners = {"us3": "hd-V_3Ast-rz6_CsYvb", "eu1": "hd-g52t-Sb5jFy0YWSt"}
        self.assertEqual(configured, {("stage", "ci"): {
            "targets": {runner: [f"ci-runner-{region}", f"https://admin.{region}.heyo.work/staging-obs/ingest"]
                        for region, runner in runners.items()},
            "secret": "staging-app-obs", "key": "ingest-token"}})

    def test_obs_catalog_covers_managed_staging_service_targets(self):
        catalog = json.loads((ROOT.parent.parent / "app-obs/service-targets.json").read_text())
        mapped = {(t['service.name'], t['region'], t['namespace'], t['deployment'])
                  for t in catalog if t['deployment.environment.name'] == 'staging'}
        for name, service in self.environments['stage']['services'].items():
            targets = service.get('service_targets', {})
            if not targets:
                continue
            for region, job in load(service['workflow'])['jobs'].items():
                for step in job['steps']:
                    if step.get('uses') == 'ci/rollout-service':
                        t = targets[step['with']['target']]
                        self.assertIn((name, region, t['namespace'], t['deployment']), mapped)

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
        self.assertTrue({"/api/submit", "/api/native/", "/api/stream/", "/api/runs/", "/api/lifecycle"}.issubset(public))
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

    def test_prepared_staging_bindings_cover_each_target_without_activation(self):
        bindings = load((ROOT / "staging-verification.yml").read_text())
        self.assertEqual(set(bindings), {"auth", "app-lb", "cloud"})
        for name, binding in bindings.items():
            service = self.environments["stage"]["services"][name]
            jobs = load(service["workflow"])["jobs"]
            self.assertEqual(set(binding["verification"]), set(jobs))
            self.assertNotIn("verification", service)
            for region, suite in binding["verification"].items():
                probes = suite["probes"]
                self.assertEqual(len({p["name"] for p in probes}), len(probes))
                revision = [p for p in probes if "revision_header" in p]
                self.assertEqual(len(revision), 1)
                self.assertEqual(revision[0]["status"], "200")
                self.assertTrue(all(f".{region}.heyo.work/" in p["url"] for p in probes))
                if name == "cloud":
                    runtime = suite["runtime"]
                    self.assertEqual(runtime["url"], f"https://cloud.{region}.heyo.work")
                    self.assertEqual(runtime["region"], {"us3": "US", "eu1": "EU"}[region])
                    self.assertEqual(runtime["shared_pool"], "true")
                    self.assertNotIn("daemon_id", runtime)
                    self.assertEqual(runtime["image"], "base-6d9c1960")
                    continue
                identity = next(p for p in probes if "/data/user/id" in p.get("json", {}))
                self.assertEqual(identity["json"]["/success"], "true")
                self.assertEqual(identity["token_secret"], "CI_PROBE_OWNER")
                self.assertEqual(identity["token_exchange_url"],
                    f"https://cloud.{region}.heyo.work/__auth/api/api-keys/exchange")

    def test_stage_defaults_preserve_combined_runtime_ownership(self):
        stage = self.environments["stage"]
        self.assertEqual(stage["mode"], "automatic")
        self.assertEqual(stage.get("requires", []), [])
        suite = stage["services"]["ci"]["verification"]["application"]
        self.assertNotIn("runtime", suite)
        self.assertEqual(len(suite["probes"]), 4)
        for region in ("us3", "eu1"):
            revision = next(p for p in suite["probes"] if p["name"] == f"{region}-revision")
            self.assertEqual(revision["url"], f"https://ci.{region}.heyo.work/healthz")
            self.assertEqual(revision["revision_header"], "x-ci-revision")
            functional = next(p for p in suite["probes"] if p["name"] == f"{region}-lifecycle")
            self.assertEqual(functional["json"], {
                "/applicationId": "ci", "/deploymentId": f"ci-{region}", "/admissionsOpen": "true"})
        self.assertEqual(set(stage["services"]), {
            "orchestrator", "heyosecret", "app-lb", "app-obs", "pg-fc", "ci",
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
            "ci/rollout-service", "ci/rollout-site", "ci/rollout-pooler", "ci/rollout-stateful-service",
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



class UsFleetProduction(unittest.TestCase):
    """ci.us2's live policy (us2-production.yml)."""

    def setUp(self):
        config = load((ROOT / "us2-production.yml").read_text())
        self.app_lb = config["CI_RELEASE_ENVIRONMENTS"]["production"]["services"]["app-lb"]

    def test_app_lb_hosts_are_verified_with_what_the_release_token_may_read(self):
        # Regression: each host's managed-deployment probe read heyo-auth.
        # APP_LB_US_FLEET_TOKEN is scoped to the app-lb-admin-* deployments it
        # rolls out, so every probe answered 403 and the first host's release
        # failed after a successful rollout. Each host reads its own.
        jobs = load(self.app_lb["workflow"])["jobs"]
        verification = self.app_lb["verification"]
        self.assertEqual(set(verification), set(jobs))
        for host in jobs:
            with self.subTest(host=host):
                probes = {p["name"]: p for p in verification[host]["probes"]}
                probe = probes["managed-deployment"]
                deployment = "app-lb-admin-" + host
                self.assertEqual(probe["token_secret"], "APP_LB_US_FLEET_TOKEN")
                self.assertEqual(probe["url"],
                                 f"https://admin.{host}.heyo.work/deployments/{deployment}")
                self.assertEqual(probe["json"], {"/spec/id": deployment})
                self.assertEqual(probes["revision"]["url"],
                                 f"https://admin.{host}.heyo.work/healthz")

if __name__ == "__main__":
    unittest.main()
