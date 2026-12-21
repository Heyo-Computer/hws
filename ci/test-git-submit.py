#!/usr/bin/env python3
"""Executed regression tests for the public git-submit shell client."""

import base64
import hashlib
import hmac
import http.server
import json
import os
import pathlib
import signal
import subprocess
import tempfile
import threading
import unittest


CLIENT = pathlib.Path(__file__).parent / "bin" / "git-submit"
TOKEN = "repo-token-must-not-leak"
SECRET = "shared-secret-must-not-leak"


class SubmitHandler(http.server.BaseHTTPRequestHandler):
    requests = []
    response = b'{"runs":["test-run"],"url":"http://example/"}'
    reads = []
    progress = {}

    def do_GET(self):
        self.reads.append((self.path, dict(self.headers)))
        run_id = self.path.rsplit('/', 1)[-1]
        states = self.progress.get(run_id, ['success'])
        state = states.pop(0) if len(states) > 1 else states[0]
        if isinstance(state, int):
            self.send_error(state)
            return
        body = json.dumps({
            'run': {'id': run_id, 'workflow': {'name': run_id}, 'status': state,
                    'finished': state in ('success', 'failure', 'cancelled')},
            'jobs': [{'key': 'deploy', 'display': 'Deploy', 'status': state,
                      'steps': [{'idx': 0, 'name': 'Cutover', 'status': state}]}],
        }).encode()
        self.send_response(200)
        self.send_header('content-length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        body = self.rfile.read(int(self.headers["content-length"]))
        headers = {name.lower(): value for name, value in self.headers.items()}
        self.requests.append((self.path, headers, body))
        response = self.response
        self.send_response(200)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(response)))
        self.end_headers()
        self.wfile.write(response)

    def log_message(self, *_args):
        pass


class GitSubmitTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        root = pathlib.Path(self.temp.name)
        self.repo = root / "repo"
        self.origin = root / "origin.git"
        subprocess.run(["git", "init", "--bare", "-q", self.origin], check=True)
        subprocess.run(["git", "init", "-q", "-b", "main", self.repo], check=True)
        self.git("config", "user.name", "Test User")
        self.git("config", "user.email", "test@example.invalid")
        (self.repo / "file.txt").write_text("main\n")
        self.git("add", "file.txt")
        self.git("commit", "-qm", "main")
        self.main_sha = self.git("rev-parse", "HEAD").stdout.strip()
        self.git("remote", "add", "origin", str(self.origin))
        self.git("push", "-q", "-u", "origin", "main")
        self.git("remote", "set-head", "origin", "main")
        self.git("switch", "-qc", "feature")
        (self.repo / "file.txt").write_text("feature\n")
        self.git("commit", "-qam", "feature")
        self.feature_sha = self.git("rev-parse", "HEAD").stdout.strip()
        self.git("switch", "-qc", "pr-source", "main")
        (self.repo / "file.txt").write_text("pull request\n")
        self.git("commit", "-qam", "pull request")
        self.pr_sha = self.git("rev-parse", "HEAD").stdout.strip()
        self.git("push", "-q", "origin", "HEAD:refs/pull/59/head")
        self.git("switch", "-q", "feature")
        SubmitHandler.requests = []
        SubmitHandler.response = b'{"runs":["test-run"],"url":"http://example/"}'
        SubmitHandler.reads = []
        SubmitHandler.progress = {}
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), SubmitHandler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.base = f"http://127.0.0.1:{self.server.server_port}"

    def tearDown(self):
        self.server.shutdown()
        self.thread.join()
        self.server.server_close()
        self.temp.cleanup()

    def git(self, *args):
        return subprocess.run(["git", *args], cwd=self.repo, check=True, text=True,
                              capture_output=True)

    def run_client(self, *args, env=None, check=True):
        clean_env = os.environ.copy()
        for key in ("CI_ENDPOINT", "CICD_ENDPOINT", "CI_TOKEN", "CI_WEBHOOK_SECRET"):
            clean_env.pop(key, None)
        clean_env.update(env or {})
        result = subprocess.run([CLIENT, *args], cwd=self.repo, env=clean_env,
                                text=True, capture_output=True)
        if check and result.returncode:
            self.fail(f"git-submit failed:\n{result.stdout}\n{result.stderr}")
        self.assertNotIn(TOKEN, result.stdout + result.stderr)
        self.assertNotIn(SECRET, result.stdout + result.stderr)
        return result

    def test_no_runs_is_not_success_and_does_not_retry_submission(self):
        self.git("config", "ci.endpoint", self.base)
        self.git("config", "ci.token", TOKEN)
        for response in [b'{"runs":[],"warnings":["Auth was excluded"]}',
                         b'<html>Wrong service</html>']:
            with self.subTest(response=response):
                SubmitHandler.requests = []
                SubmitHandler.response = response
                result = self.run_client(check=False)
                self.assertNotEqual(result.returncode, 0)
                self.assertNotIn("submitted ", result.stdout)
                self.assertEqual(len(SubmitHandler.requests), 1)

    def test_payload_metadata_base_endpoint_and_repository_token(self):
        self.git("config", "ci.endpoint", self.base)
        self.git("config", "ci.token", TOKEN)
        self.run_client()
        path, headers, raw = SubmitHandler.requests.pop()
        payload = json.loads(raw)
        self.assertEqual(path, "/api/submit")
        self.assertEqual(headers["authorization"], f"Bearer {TOKEN}")
        self.assertEqual(payload["after"], self.feature_sha)
        self.assertEqual(payload["ref"], "refs/heads/feature")
        self.assertEqual(payload["repository"]["defaultBranch"], "main")
        self.assertEqual(payload["repository"]["releaseBaseSha"], self.main_sha)
        self.assertNotIn(TOKEN, raw.decode())

    def test_change_filters_cover_all_commits_being_released(self):
        self.git("config", "ci.endpoint", self.base)
        self.git("config", "ci.token", TOKEN)
        (self.repo / "second.txt").write_text("another component\n")
        self.git("add", "second.txt")
        self.git("commit", "-qm", "second component")
        self.run_client()
        payload = json.loads(SubmitHandler.requests[-1][2])
        self.assertEqual(payload["before"], self.main_sha)
        descriptor = json.loads(base64.b64decode(payload["source"]["contentBase64"]))
        self.assertEqual(set(descriptor["changes"]["paths"]), {"file.txt", "second.txt"})

    def test_legacy_endpoint_git_push_and_shared_hmac(self):
        self.run_client(env={"CICD_ENDPOINT": self.base + "/git/push",
                             "CI_WEBHOOK_SECRET": SECRET})
        path, headers, raw = SubmitHandler.requests.pop()
        self.assertEqual(path, "/api/submit")
        expected = "sha256=" + hmac.new(SECRET.encode(), raw, hashlib.sha256).hexdigest()
        self.assertEqual(headers["x-heyo-signature-256"], expected)
        path, headers = SubmitHandler.reads[0]
        expected = "sha256=" + hmac.new(SECRET.encode(), path.encode(), hashlib.sha256).hexdigest()
        self.assertEqual(headers["X-Heyo-Signature-256"], expected)

    def test_progress_waits_for_release_after_validation_and_retries_reads_only(self):
        SubmitHandler.response = b'{"runs":["validation"],"submission":"release","url":"http://example/"}'
        SubmitHandler.progress = {'release': [503, 'running', 'success']}
        result = self.run_client(env={"CI_ENDPOINT": self.base, "CI_TOKEN": TOKEN})
        self.assertIn('validation: success', result.stdout)
        self.assertIn('release: running', result.stdout)
        self.assertIn('release / Deploy / Cutover: running', result.stdout)
        self.assertIn('release: success', result.stdout)
        self.assertIn('Pipeline succeeded', result.stdout)
        self.assertEqual(len(SubmitHandler.requests), 1)
        self.assertEqual([path for path, _ in SubmitHandler.reads].count('/api/runs/release'), 3)
        self.assertTrue(all(h['Authorization'] == f'Bearer {TOKEN}' for _, h in SubmitHandler.reads))

    def test_failed_or_cancelled_pipeline_returns_failure(self):
        for status in ('failure', 'cancelled'):
            with self.subTest(status=status):
                SubmitHandler.progress = {'test-run': [status]}
                result = self.run_client(env={"CI_ENDPOINT": self.base, "CI_TOKEN": TOKEN}, check=False)
                self.assertEqual(result.returncode, 1)
                self.assertIn('Pipeline did not succeed', result.stdout)

    def test_unreadable_progress_is_unknown_not_success_or_a_resubmit(self):
        SubmitHandler.progress = {'test-run': [401]}
        result = self.run_client(env={"CI_ENDPOINT": self.base, "CI_TOKEN": TOKEN}, check=False)
        self.assertEqual(result.returncode, 2)
        self.assertIn('Outcome unknown', result.stdout)
        self.assertEqual(len(SubmitHandler.requests), 1)

    def test_no_wait_returns_without_reading_pipeline(self):
        result = self.run_client('--no-wait', env={"CI_ENDPOINT": self.base, "CI_TOKEN": TOKEN})
        self.assertIn('submitted ', result.stdout)
        self.assertEqual(SubmitHandler.reads, [])

    def test_follow_existing_runs_without_fetching_or_submitting(self):
        self.git('remote', 'remove', 'origin')
        (self.repo / 'file.txt').write_text('uncommitted work\n')
        SubmitHandler.progress = {'release': ['failure']}
        result = self.run_client('--follow', 'validation', '--follow', 'release',
                                 env={'CI_ENDPOINT': self.base, 'CI_TOKEN': TOKEN}, check=False)
        self.assertEqual(result.returncode, 1)
        self.assertIn('validation: success', result.stdout)
        self.assertIn('release: failure', result.stdout)
        self.assertEqual(SubmitHandler.requests, [])
        self.assertEqual([path for path, _ in SubmitHandler.reads],
                         ['/api/runs/validation', '/api/runs/release'])
        self.assertEqual((self.repo / 'file.txt').read_text(), 'uncommitted work\n')
        for option in ['pr59', '--dirty', '--no-wait', '--dry-run', '--submit-empty']:
            with self.subTest(option=option):
                result = self.run_client('--follow', 'release', option, check=False)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('cannot be combined', result.stderr)
        self.assertEqual(SubmitHandler.requests, [])

    def test_progress_streams_before_completion_and_interrupt_does_not_cancel(self):
        SubmitHandler.progress = {'test-run': ['running']}
        env = os.environ.copy()
        env.update(CI_ENDPOINT=self.base, CICD_ENDPOINT=self.base, CI_TOKEN=TOKEN)
        with subprocess.Popen([CLIENT], cwd=self.repo, env=env, text=True,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              start_new_session=True) as process:
            try:
                with self.assertRaises(subprocess.TimeoutExpired) as waiting:
                    process.communicate(timeout=5)
                self.assertIn(b'test-run / Deploy / Cutover: running', waiting.exception.output)
                os.killpg(process.pid, signal.SIGINT)
                stdout, stderr = process.communicate(timeout=5)
                self.assertEqual(process.returncode, 130)
                self.assertIn('Accepted runs continue on CI', stdout)
                self.assertNotIn(TOKEN, stdout + stderr)
                self.assertEqual(len(SubmitHandler.requests), 1)
            finally:
                if process.poll() is None:
                    os.killpg(process.pid, signal.SIGKILL)
                    process.communicate()

    def test_full_api_submit_spelling(self):
        self.run_client(env={"CI_ENDPOINT": self.base + "/api/submit", "CI_TOKEN": TOKEN})
        self.assertEqual(SubmitHandler.requests.pop()[0], "/api/submit")

    def test_canonical_environment_keeps_precedence_over_canonical_git_config(self):
        self.git("config", "ci.endpoint", "http://127.0.0.1:1/wrong")
        self.run_client(env={"CI_ENDPOINT": self.base, "CI_TOKEN": TOKEN})
        self.assertEqual(SubmitHandler.requests.pop()[0], "/api/submit")

    def test_conflicting_aliases_are_rejected_without_post(self):
        result = self.run_client(env={"CI_ENDPOINT": self.base,
                                      "CICD_ENDPOINT": self.base + "/other",
                                      "CI_TOKEN": TOKEN}, check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("conflicting endpoint settings", result.stderr)
        self.assertEqual(SubmitHandler.requests, [])

    def test_dry_run_never_posts_or_discloses_credentials(self):
        # Exceed a pipe buffer: a `head -20` consumer makes git ls-tree die
        # with SIGPIPE under pipefail, although small repositories pass.
        for i in range(1500):
            (self.repo / (f"entry-{i:04d}-" + "x" * 100)).write_text("data\n")
        self.git("add", ".")
        self.git("commit", "-qm", "large tree")
        result = self.run_client("--dry-run", env={"CI_ENDPOINT": self.base + "/git/push",
                                                    "CI_TOKEN": TOKEN})
        self.assertIn(self.base + "/api/submit", result.stdout)
        self.assertEqual(SubmitHandler.requests, [])
        self.assertIn("source     git-patch", result.stdout)

    def test_pr_selector_submits_remote_pr_head_without_checkout_or_remote_write(self):
        head_before = self.git("rev-parse", "HEAD").stdout.strip()
        status_before = self.git("status", "--porcelain=v1").stdout
        remote_before = self.git("ls-remote", "origin").stdout
        trace = pathlib.Path(self.temp.name) / "packets.log"
        result = self.run_client("pr59", "--submit-empty",
                                 env={"CI_ENDPOINT": self.base, "CI_TOKEN": TOKEN,
                                      "GIT_TRACE_PACKET": str(trace)})
        self.assertNotIn(f"want {self.pr_sha}", trace.read_text(),
                         "an available PR commit must not be downloaded again")
        self.assertIn("Fetching PR #59", result.stderr)
        self.assertIn("Sending submission to CI", result.stderr)
        _path, _headers, raw = SubmitHandler.requests.pop()
        payload = json.loads(raw)
        self.assertEqual(payload["after"], self.pr_sha)
        self.assertEqual(payload["before"], self.main_sha)
        self.assertEqual(payload["ref"], "refs/heads/pull/59")
        self.assertEqual(self.git("rev-parse", "HEAD").stdout.strip(), head_before)
        self.assertEqual(self.git("status", "--porcelain=v1").stdout, status_before)
        self.assertEqual(self.git("ls-remote", "origin").stdout, remote_before)
        self.assertEqual(self.git("for-each-ref", "refs/git-submit").stdout, "")

        descriptor = json.loads(base64.b64decode(payload["source"]["contentBase64"]))
        self.assertEqual(payload["source"]["format"], "git-patch")
        self.assertEqual(descriptor["targetTree"], self.git("rev-parse", f"{self.pr_sha}^{{tree}}").stdout.strip())

    def test_stale_submission_merges_before_post_but_exact_revisions_are_preserved(self):
        tree = self.git("rev-parse", f"{self.main_sha}^{{tree}}").stdout.strip()
        advanced = subprocess.run(
            ["git", "--git-dir", str(self.origin), "-c", "user.name=Test",
             "-c", "user.email=test@example.invalid", "commit-tree", tree,
             "-p", self.main_sha, "-m", "concurrent trunk update"],
            check=True, text=True, capture_output=True).stdout.strip()
        subprocess.run(["git", "--git-dir", str(self.origin), "update-ref",
                        "refs/heads/main", advanced], check=True)
        env = {"CI_ENDPOINT": self.base, "CI_TOKEN": TOKEN}
        for selector in [("--dry-run",), ("pr59",), ("--ref", self.feature_sha), ("--dirty",)]:
            with self.subTest(selector=selector):
                result = self.run_client(*selector, env=env, check=False)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("No CI jobs were started", result.stderr)
                self.assertIn(advanced, result.stderr)
                self.assertEqual(SubmitHandler.requests, [])
        self.run_client("--only", "build", env=env)
        self.assertEqual(len(SubmitHandler.requests), 1)
        self.run_client(env=env)
        self.assertEqual(len(SubmitHandler.requests), 2)
        merged = self.git("rev-parse", "HEAD").stdout.strip()
        self.git("merge-base", "--is-ancestor", advanced, merged)
        self.git("merge-base", "--is-ancestor", self.feature_sha, merged)
        self.assertIn(merged, self.git("ls-remote", "origin", "refs/heads/feature").stdout)
        payload = json.loads(SubmitHandler.requests[-1][2])
        self.assertEqual(payload['after'], merged)
        self.assertEqual(payload['repository']['releaseBaseSha'], advanced)

    def test_queue_preserves_a_stale_published_revision(self):
        self.git("push", "-q", "origin", "feature")
        self.git("switch", "main")
        (self.repo / "concurrent.txt").write_text("new trunk content\n")
        self.git("add", ".")
        self.git("commit", "-qm", "advance trunk")
        advanced = self.git("rev-parse", "HEAD").stdout.strip()
        self.git("push", "-q", "origin", "main")
        self.git("switch", "feature")
        before = self.git("ls-remote", "origin").stdout
        self.run_client("--queue", "--ref", self.feature_sha,
                        env={"CI_ENDPOINT": self.base, "CI_TOKEN": TOKEN})
        payload = json.loads(SubmitHandler.requests[-1][2])
        descriptor = json.loads(base64.b64decode(payload['source']['contentBase64']))
        self.assertTrue(payload['queue'])
        self.assertEqual(payload['source']['format'], 'git-patch-queued')
        self.assertEqual(payload['after'], self.feature_sha)
        self.assertEqual(payload['repository']['releaseBaseSha'], advanced)
        self.assertEqual(descriptor['baseRevision'], self.feature_sha)
        self.assertEqual(descriptor['patchBase64'], '')
        self.assertEqual(self.git("rev-parse", "HEAD").stdout.strip(), self.feature_sha)
        self.assertEqual(self.git("ls-remote", "origin").stdout, before)
        for flags in [("--dirty",), ("--only", "build"), ("--workflow", "build")]:
            result = self.run_client("--queue", *flags,
                env={"CI_ENDPOINT": self.base, "CI_TOKEN": TOKEN}, check=False)
            self.assertNotEqual(result.returncode, 0)
        self.assertEqual(len(SubmitHandler.requests), 1)

    def test_conflicting_trunk_stops_before_push_or_ci(self):
        self.git("switch", "main")
        (self.repo / "file.txt").write_text("conflicting trunk\n")
        self.git("commit", "-qam", "conflict")
        self.git("push", "-q", "origin", "main")
        self.git("switch", "feature")
        self.git("push", "-q", "origin", "feature")
        remote_before = self.git("ls-remote", "origin").stdout
        result = self.run_client(env={"CI_ENDPOINT": self.base, "CI_TOKEN": TOKEN}, check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("merge needs resolution", result.stderr)
        self.assertEqual(SubmitHandler.requests, [])
        self.assertEqual(self.git("ls-remote", "origin").stdout, remote_before)
        self.assertEqual(self.git("rev-parse", "HEAD").stdout.strip(), self.feature_sha)
        self.assertTrue(self.git("diff", "--name-only", "--diff-filter=U").stdout.strip())

    def test_stale_pr_merges_only_the_verified_clean_branch(self):
        self.git("switch", "main")
        (self.repo / "new.txt").write_text("new trunk content\n")
        self.git("add", "new.txt")
        self.git("commit", "-qm", "advance trunk")
        self.git("push", "-q", "origin", "main")
        self.git("switch", "pr-source")
        self.git("push", "-q", "origin", "pr-source")
        tools = pathlib.Path(self.temp.name) / "tools"
        tools.mkdir()
        gh = tools / "gh"
        gh.write_text('#!/bin/sh\nprintf \'%s\\n\' \'{"headRefName":"pr-source","isCrossRepository":false,"baseRefName":"main"}\'\n')
        gh.chmod(0o755)
        env = {"CI_ENDPOINT": self.base, "CI_TOKEN": TOKEN,
               "PATH": str(tools) + os.pathsep + os.environ['PATH']}
        (self.repo / "untracked.txt").write_text("preserve me")
        result = self.run_client("pr59", env=env, check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(SubmitHandler.requests, [])
        self.assertEqual(self.git("rev-parse", "HEAD").stdout.strip(), self.pr_sha)
        (self.repo / "untracked.txt").unlink()
        self.run_client("pr59", env=env)
        merged = self.git("rev-parse", "HEAD").stdout.strip()
        self.assertEqual((self.repo / "new.txt").read_text(), "new trunk content\n")
        self.assertEqual((self.repo / "file.txt").read_text(), "pull request\n")
        self.assertIn(merged, self.git("ls-remote", "origin", "refs/heads/pr-source").stdout)
        payload = json.loads(SubmitHandler.requests[-1][2])
        self.assertEqual(payload['after'], merged)
        self.assertEqual(payload['ref'], 'refs/heads/pull/59')

    def test_pr_selector_fetches_a_remote_head_missing_locally(self):
        # Advance only the remote PR, leaving a stale PR commit in the checkout.
        tree = self.git("rev-parse", f"{self.pr_sha}^{{tree}}").stdout.strip()
        new_sha = subprocess.run(
            ["git", "--git-dir", str(self.origin), "-c", "user.name=Test",
             "-c", "user.email=test@example.invalid", "commit-tree", tree,
             "-p", self.pr_sha, "-m", "remote-only update"],
            check=True, text=True, capture_output=True).stdout.strip()
        subprocess.run(["git", "--git-dir", str(self.origin), "update-ref",
                        "refs/pull/59/head", new_sha], check=True)
        self.assertNotEqual(subprocess.run(
            ["git", "cat-file", "-e", new_sha], cwd=self.repo,
            capture_output=True).returncode, 0)
        self.run_client("pr59", env={"CI_ENDPOINT": self.base, "CI_TOKEN": TOKEN})
        payload = json.loads(SubmitHandler.requests.pop()[2])
        self.assertEqual(payload["after"], new_sha)
        self.assertEqual(self.git("rev-parse", "HEAD").stdout.strip(), self.feature_sha)

    def test_linked_worktree_bundles_use_the_shared_object_store(self):
        linked = pathlib.Path(self.temp.name) / "linked worktree"
        self.git("worktree", "add", "-q", "-b", "linked", str(linked), "feature")
        self.repo = linked
        for selector, sha, contents in [((), self.feature_sha, "feature\n"),
                                         (("pr59",), self.pr_sha, "pull request\n")]:
            with self.subTest(selector=selector):
                self.run_client(*selector, env={"CI_ENDPOINT": self.base, "CI_TOKEN": TOKEN})
                payload = json.loads(SubmitHandler.requests.pop()[2])
                descriptor = json.loads(base64.b64decode(payload["source"]["contentBase64"]))
                self.assertEqual(payload["source"]["format"], "git-patch")
                self.assertEqual(descriptor["targetTree"], self.git("rev-parse", f"{sha}^{{tree}}").stdout.strip())
                self.assertEqual(self.git("rev-parse", "HEAD").stdout.strip(), self.feature_sha)
                self.assertEqual(self.git("status", "--porcelain").stdout, "")
                self.assertEqual(self.git("for-each-ref", "refs/git-submit").stdout, "")

    def test_since_declares_every_path_changed_since_an_ancestor(self):
        # Trunk with two commits: one touches auth/, the next only docs/. A plain
        # --submit-empty from main declares just the last commit's paths.
        self.git("switch", "-q", "main")
        (self.repo / "auth").mkdir()
        (self.repo / "auth" / "login.ts").write_text("v2\n")
        self.git("add", ".")
        self.git("commit", "-qm", "auth change")
        (self.repo / "docs.md").write_text("docs\n")
        self.git("add", ".")
        self.git("commit", "-qm", "docs change")
        self.git("push", "-q", "origin", "main")
        head = self.git("rev-parse", "HEAD").stdout.strip()
        env = {"CI_ENDPOINT": self.base, "CI_TOKEN": TOKEN}

        def changes(*args):
            self.run_client("--submit-empty", *args, env=env)
            payload = json.loads(SubmitHandler.requests.pop()[2])
            descriptor = json.loads(base64.b64decode(payload["source"]["contentBase64"]))
            self.assertEqual(payload["after"], head)
            self.assertEqual(descriptor["baseRevision"], head)
            return payload, descriptor["changes"]

        _payload, plain = changes()
        self.assertEqual(plain, {"kind": "known", "paths": ["docs.md"]})
        payload, since = changes("--since", self.main_sha)
        self.assertEqual(since, {"kind": "known", "paths": ["auth/login.ts", "docs.md"]})
        self.assertEqual(payload["before"], self.main_sha)

    def test_since_refuses_a_non_ancestor_or_unknown_revision(self):
        env = {"CI_ENDPOINT": self.base, "CI_TOKEN": TOKEN}
        for rev, message in [(self.pr_sha, "not an ancestor"), ("does-not-exist", "not a commit")]:
            with self.subTest(rev=rev):
                result = self.run_client("--since", rev, env=env, check=False)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(message, result.stderr)
                self.assertEqual(SubmitHandler.requests, [])
        result = self.run_client("--since", env=env, check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("--since needs a revision", result.stderr)

    def test_pr_selector_rejects_malformed_and_conflicting_selectors(self):
        for args in (("pr0",), ("prx",), ("pr59x",), ("pr59", "--ref", "HEAD"),
                     ("pr59", "--dirty"), ("pr59", "pr60")):
            with self.subTest(args=args):
                result = self.run_client(*args, env={"CI_ENDPOINT": self.base,
                                                     "CI_TOKEN": TOKEN}, check=False)
                self.assertNotEqual(result.returncode, 0)
        self.assertEqual(SubmitHandler.requests, [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
