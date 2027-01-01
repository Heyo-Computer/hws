"""Exercise the read-only diagnostic against controlled API responses."""
import contextlib
import io
import json
import pathlib
import textwrap
import unittest
import urllib.error
from unittest.mock import patch
from urllib.parse import urlsplit


class PreflightTests(unittest.TestCase):
    def test_region_coverage_and_observer_adoption(self):
        workflow = pathlib.Path(__file__).resolve().parents[2] / ".ci/diagnostics/regional-rollout-preflight.yml"
        source = textwrap.dedent(workflow.read_text().split("python3 - <<'PY'\n", 1)[1])
        source = source.rsplit("\nPY", 1)[0]
        for case in ["healthy", "host-as-region", "missing-eu", "draining-eu", "stale-observer", "missing-route"]:
            with self.subTest(case=case):
                endpoints = [
                    {"region": "us3" if case == "host-as-region" else "US", "url": "http://192.0.2.1:2224", "healthStatus": "healthy", "draining": False},
                    {"region": "eu1", "url": "http://192.0.2.2:2229", "healthStatus": "healthy", "draining": case == "draining-eu"},
                ]
                if case == "missing-eu":
                    endpoints.pop()
                snapshot = {"serviceId": "regional-rollout-smoke", "version": 7, "endpoints": endpoints}

                def respond(request, timeout):
                    self.assertEqual(request.get_method(), "GET")
                    path = urlsplit(request.full_url).path
                    if path.endswith("/preflight-nonexistent"):
                        raise urllib.error.HTTPError(request.full_url, 404, "not found", {},
                                                     io.BytesIO(b'{"error":"Regional rollout not found"}'))
                    if path in ["/deployments/orchestrator-us3", "/deployments/orchestrator-eu1"]:
                        result = {"spec": {"vm": {}}}
                    elif path == "/orchestration/services/regional-rollout-smoke":
                        result = {"route": {"host": "smoke.example"}, "ingressBackendUrl": "http://192.0.2.3:8080"}
                    elif path.endswith("/discovery"):
                        result = snapshot
                    elif path == "/deployments":
                        result = [] if case == "missing-route" else [{"spec": {"id": "smoke", "discovery": {"service_id": "regional-rollout-smoke"}}}]
                    elif path == "/deployments/smoke/discovery-status":
                        result = {"serviceId": "regional-rollout-smoke", "version": 6 if case == "stale-observer" else 7,
                                  "upstreams": [{"peer": urlsplit(e["url"]).netloc, "draining": False} for e in endpoints if not e["draining"]]}
                    else:
                        self.fail("Unexpected API request: " + request.full_url)
                    return io.BytesIO(json.dumps(result).encode())

                with patch.dict("os.environ", {"US3_TOKEN": "test", "EU1_TOKEN": "test", "ORCHESTRATOR_TOKEN": "test"}), \
                     patch("urllib.request.urlopen", side_effect=respond), contextlib.redirect_stdout(io.StringIO()) as output:
                    if case == "healthy":
                        exec(compile(source, str(workflow), "exec"), {})
                        self.assertIn("Live ingress prerequisites verified", output.getvalue())
                    else:
                        with self.assertRaises(SystemExit) as error:
                            exec(compile(source, str(workflow), "exec"), {})
                        expected = {"stale-observer": "not adopted", "missing-route": "no app-lb deployment"}.get(case, "do not cover both regions")
                        self.assertIn(expected, str(error.exception))


if __name__ == "__main__":
    unittest.main()
