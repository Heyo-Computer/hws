"""Exercise the probe CLI with scripted HTTP responses and a virtual clock."""

import importlib
import io
import json
import os
import unittest
from unittest.mock import Mock, patch

probe = importlib.import_module("log-probe")


def response(status, body=None):
    reply = Mock(status=status)
    reply.read.return_value = json.dumps(body).encode()
    return reply


accepted = response(202, {"accepted": 1})
empty = response(200, {"rows": []})


class ProbeTests(unittest.TestCase):
    def invoke(self, replies, *options, success=False):
        now = 0
        self.delays = []

        def sleep(delay):
            nonlocal now
            self.delays.append(delay)
            now += delay

        out, err = io.StringIO(), io.StringIO()
        with patch.dict(os.environ, APP_OBS_INGEST_TOKEN="private-write", APP_OBS_API_TOKEN="private-read"), \
                patch.object(probe.http.client, "HTTPConnection") as connection, \
                patch.object(probe, "time") as clock, \
                patch("sys.stdout", out), patch("sys.stderr", err):
            clock.monotonic.side_effect = lambda: now
            clock.sleep.side_effect = sleep
            conn = connection.return_value
            conn.getresponse.side_effect = replies
            code = probe.main(["http://localhost", *options])
        self.assertEqual(code, 0 if success else 1)
        self.assertEqual((err if success else out).getvalue(), "")
        output = (out if success else err).getvalue()
        self.assertNotIn("private-", output)
        report = json.loads(output)
        self.assertEqual(report["status"], "found" if success else "failed")
        methods = [call.args[0] for call in conn.request.call_args_list]
        self.assertEqual(methods, ["POST"] + ["GET"] * report["search_attempts"])
        return report

    def test_search_recovers_with_capped_exponential_backoff(self):
        row = dict(trace_id="trace", span_id="span", request_id="hmonitor-id", message="hmonitor-id")
        with patch.object(probe.secrets, "token_hex", side_effect=["trace", "span", "id"]):
            report = self.invoke([accepted, empty, response(503), TimeoutError(), response(429),
                                  response(200, {"rows": [row]})],
                                 "--initial-backoff", "0.5", "--max-backoff", "1.5", success=True)
        self.assertEqual(self.delays, [0.5, 1, 1.5, 1.5])
        self.assertTrue(report["accepted"] and report["searchable"])
        self.assertEqual(report["search_attempts"], 5)

    def test_deadline_clips_final_sleep(self):
        report = self.invoke([accepted, empty, response(502), empty], "--timeout", "5")
        self.assertEqual(self.delays, [1, 2, 2])
        self.assertEqual(report["reason"], "deadline_exceeded")
        self.assertEqual(report["latency_ms"], 5000)
        self.assertTrue(report["accepted"])
        self.assertIs(report["searchable"], False)

    def test_auth_and_permanent_failures_stop_immediately(self):
        for status in (401, 403, 400, 302):
            with self.subTest(status=status):
                report = self.invoke([accepted, response(status)])
                self.assertEqual(report["http_status"], status)
                self.assertEqual(report["search_attempts"], 1)
                self.assertEqual(self.delays, [])

    def test_ambiguous_write_is_not_replayed_or_exposed(self):
        for failure in (TimeoutError("private-write"), response(503), response(401)):
            report = self.invoke([failure])
            self.assertEqual(report["stage"], "ingest")
            self.assertIsNone(report["searchable"])
            self.assertEqual(report["search_attempts"], 0)

    def test_invalid_search_results_are_not_empty_results(self):
        for rows, reason in ((None, "invalid_response"), ([{"message": "private-read"}], "correlation_mismatch")):
            report = self.invoke([accepted, response(200, {"rows": rows})])
            self.assertEqual(report["reason"], reason)
            self.assertEqual(self.delays, [])


if __name__ == "__main__":
    unittest.main()
