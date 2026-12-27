"""Run the NATS cluster configuration as three local containers.

    python3 nats/test_cluster.py -v

Needs Docker and openssl. mint.sh makes throwaway keys, install.sh renders each
node's config, and the files are mounted at the paths production uses. Nothing
outside this machine is contacted, apart from pulling the two images.
"""
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import time
import unittest

HERE = Path(__file__).resolve().parent
VERSION = re.search(r"^VERSION=(\S+)", (HERE / "install.sh").read_text(), re.M)[1]
SERVER = f"nats:{VERSION}-alpine"
BOX = re.search(r"^NSC_IMAGE=(\S+)", (HERE / "mint.sh").read_text(), re.M)[1]
RUN = f"natsfleet{os.getpid()}"
NAME = "queue.example.com"
SUBNET = f"172.31.{100 + os.getpid() % 100}"
NODES = {"a": f"{SUBNET}.11", "b": f"{SUBNET}.12", "c": f"{SUBNET}.13"}
CLUSTER = f"""# test
name test
host {NAME}   # a comment
monitor 8223
{"".join(f"node {n} {a}{chr(10)}" for n, a in NODES.items())}
account APPS 6G
account WORK 9G
user app APPS
user owner WORK
user reporter WORK pub=events.usage.>,$JS.API.STREAM.INFO.EVENTS sub=_INBOX.>
"""


def sh(*args, check=True, **kw):
    done = subprocess.run([str(a) for a in args], text=True, capture_output=True, timeout=60, **kw)
    if check and done.returncode:
        raise AssertionError(f"{args}: {done.stdout}{done.stderr}")
    return done


def until(what, probe, seconds=30):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if value := probe():
            return value
        time.sleep(0.3)
    raise AssertionError(f"timed out waiting for {what}")


class Cluster(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp(prefix="nats-fleet-test-"))
        cls.addClassCleanup(shutil.rmtree, cls.tmp)
        cluster = cls.tmp / "cluster"
        cluster.write_text(CLUSTER)
        cls.minted = cls.tmp / "minted"
        sh(HERE / "mint.sh", cluster, cls.minted)

        # Stands in for Let's Encrypt and app-lb's certificate directory.
        cls.ca = cls.tmp / "public-ca"
        cls.ca.mkdir()
        sh("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
           "-keyout", cls.ca / "ca.key", "-out", cls.ca / "ca.crt", "-subj", "/CN=test CA")
        cls.issue("first")

        cls.addClassCleanup(cls.stop)
        sh("docker", "network", "create", "--subnet", f"{SUBNET}.0/24", RUN)
        for node in NODES:
            etc = cls.minted / "hosts" / node
            shutil.copy(HERE / "nats-server.conf", etc)
            sh(HERE / "install.sh", "render", node, etc / "cluster", etc)
            cls.copy_cert(node, "first")
            (cls.tmp / f"store-{node}").mkdir()
            sh("docker", "run", "-d", "--name", f"{RUN}-{node}", "--network", RUN, "--ip", NODES[node],
               "--network-alias", NAME, "--user", f"{os.getuid()}:{os.getgid()}",
               "-v", f"{etc}:/etc/nats-fleet:ro", "-v", f"{cls.tmp}/store-{node}:/var/lib/nats-fleet",
               SERVER, "nats-server", "--config", "/etc/nats-fleet/nats-server.conf")
        sh("docker", "run", "-d", "--name", f"{RUN}-box", "--network", RUN,
           "--user", f"{os.getuid()}:{os.getgid()}", "-e", "HOME=/tmp",
           "-v", f"{cls.minted}/creds:/creds:ro", "-v", f"{cls.minted}/hosts:/hosts:ro",
           "-v", f"{cls.ca}:/ca:ro", BOX, "sleep", "600")
        cls.wait_for_quorum()

    @classmethod
    def stop(cls):
        for name in [*NODES, "box"]:
            sh("docker", "rm", "-f", f"{RUN}-{name}", check=False)
        sh("docker", "network", "rm", RUN, check=False)

    @classmethod
    def issue(cls, name):
        """A certificate pair laid out as app-lb writes them."""
        out = cls.ca / name
        out.mkdir()
        sh("openssl", "req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
           "-keyout", out / f"{NAME}.key.pem", "-out", out / "csr", "-subj", f"/CN={NAME}")
        (out / "ext").write_text(f"subjectAltName=DNS:{NAME}\n")
        sh("openssl", "x509", "-req", "-in", out / "csr", "-CA", cls.ca / "ca.crt", "-CAkey", cls.ca / "ca.key",
           "-CAcreateserial", "-days", "2", "-extfile", out / "ext", "-out", out / f"{NAME}.crt.pem")

    @classmethod
    def copy_cert(cls, node, name, check=True):
        return sh(HERE / "copy-cert.sh", check=check, env={
            **os.environ, "NATS_FLEET_CERTS": str(cls.ca / name),
            "NATS_FLEET_CLUSTER": str(cls.minted / "hosts" / node / "cluster"),
            "NATS_FLEET_TLS_DIR": str(cls.minted / "hosts" / node / "tls"),
            "NATS_FLEET_GROUP": str(os.getgid())})

    @classmethod
    def nats(cls, role, *args, server=NAME, check=True, timeout="5s"):
        creds = ["--creds", f"/creds/{role}.creds"] if role else []
        return sh("docker", "exec", f"{RUN}-box", "nats", "--server", f"tls://{server}:4222",
                  "--tlsca", "/ca/ca.crt", "--timeout", timeout, *creds, *args, check=check)

    @classmethod
    def monitor(cls, node, path):
        got = sh("docker", "exec", f"{RUN}-{node}", "wget", "-qO-", f"http://127.0.0.1:8223/{path}", check=False)
        return json.loads(got.stdout) if got.returncode == 0 and got.stdout else {}

    @classmethod
    def wait_for_quorum(cls):
        def ready():
            for node in NODES:
                meta = cls.monitor(node, "jsz").get("meta_cluster", {})
                peers = cls.monitor(node, "jsz?raft=true").get("meta_cluster", {}).get("replicas", [])
                if not meta.get("leader") or meta.get("cluster_size") != 3:
                    return False
                if meta["leader"] == node and (len(peers) != 2 or not all(p.get("current") for p in peers)):
                    return False
            return True
        until("three nodes to agree on a leader", ready)

    def stream(self, role, name, subjects):
        self.nats(role, "stream", "add", name, "--subjects", subjects, "--replicas", "3", "--defaults")
        self.addCleanup(self.nats, role, "stream", "rm", "-f", name)

    def info(self, role, name):
        return json.loads(self.nats(role, "stream", "info", name, "--json").stdout)

    def test_a_stream_survives_losing_any_node_and_the_node_catches_up(self):
        self.stream("app", "JOBS", "jobs.new")
        sent = 0
        for node in NODES:
            with self.subTest(stopped=node):
                sh("docker", "stop", "-t", "20", "-s", "KILL", f"{RUN}-{node}")
                # A publish during the election may be refused; it must succeed
                # soon after, with an acknowledgement.
                until("a publish with two nodes", lambda: self.nats(
                    "app", "req", "jobs.new", "x", check=False, timeout="2s").stdout.count('"seq"'))
                sent += 1
                sh("docker", "start", f"{RUN}-{node}")
                self.wait_for_quorum()
                until(f"{node} to catch up", lambda: all(
                    r.get("current") for r in self.info("app", "JOBS")["cluster"]["replicas"]))
        self.assertGreaterEqual(self.info("app", "JOBS")["state"]["messages"], sent)

    def test_roles_cannot_see_each_others_streams(self):
        self.stream("owner", "EVENTS", "events.>")
        self.assertIn("EVENTS", self.nats("owner", "stream", "ls", "--names").stdout)
        self.assertNotIn("EVENTS", self.nats("app", "stream", "ls", "--names").stdout)

    def test_a_limited_user_is_held_to_its_subjects(self):
        self.stream("owner", "EVENTS", "events.>")
        for subject in ("events.usage.started", "events.usage.stopped"):
            self.assertIn('"seq"', self.nats("reporter", "req", subject, "x").stdout)
        before = self.info("owner", "EVENTS")["state"]["messages"]
        for subject in ("events.cmd.create", "events.other"):
            denied = self.nats("reporter", "req", subject, "x", check=False, timeout="1s")
            self.assertNotIn('"seq"', denied.stdout)
        self.nats("owner", "stream", "get", "EVENTS", "1")
        for args in (("stream", "rm", "-f"), ("stream", "purge", "-f"), ("stream", "get")):
            extra = ("1",) if args[-1] == "get" else ()
            self.assertNotEqual(0, self.nats(
                "reporter", *args, "EVENTS", *extra, check=False, timeout="1s").returncode, args)
        self.assertEqual(before, self.info("owner", "EVENTS")["state"]["messages"])

    def test_an_accounts_disk_limit_counts_every_copy(self):
        add = ("stream", "add", "BIG", "--subjects", "big", "--replicas", "3", "--defaults", "--max-bytes")
        self.assertNotEqual(0, self.nats("app", *add, "3GB", check=False).returncode)
        self.nats("app", *add, "1GB")
        self.nats("app", "stream", "rm", "-f", "BIG")

    def test_a_client_without_credentials_is_refused(self):
        got = self.nats(None, "pub", "jobs.new", "x", check=False)
        self.assertNotEqual(0, got.returncode)
        self.assertRegex(got.stderr + got.stdout, "(?i)authorization")

    def test_a_route_needs_a_certificate_from_the_route_ca(self):
        address = f"{NODES['a']}:6222"
        rogue = self.tmp / "rogue"
        shutil.copytree(self.minted / "hosts" / "b", rogue)
        shutil.copy(self.ca / "first" / f"{NAME}.crt.pem", rogue / "tls" / "route.crt")
        shutil.copy(self.ca / "first" / f"{NAME}.key.pem", rogue / "tls" / "route.key")
        (rogue / "node.conf").write_text('server_name: "rogue"\nhost: "0.0.0.0"\n')
        (rogue / "cluster-node.conf").write_text(f'name: "test"\nhost: "0.0.0.0"\nroutes: ["tls://{address}"]\n')
        name = f"{RUN}-rogue"
        self.addCleanup(sh, "docker", "rm", "-f", name, check=False)
        sh("docker", "run", "-d", "--name", name, "--network", RUN, "--user", f"{os.getuid()}:{os.getgid()}",
           "--tmpfs", "/var/lib/nats-fleet:mode=1777", "-v", f"{rogue}:/etc/nats-fleet:ro",
           SERVER, "nats-server", "--config", "/etc/nats-fleet/nats-server.conf")
        until("a to refuse it", lambda: "TLS route handshake error" in sh("docker", "logs", f"{RUN}-a").stderr)
        time.sleep(2)
        names = {r["remote_name"] for r in self.monitor("a", "routez").get("routes", [])}
        self.assertEqual({"b", "c"}, names)

    def test_a_renewed_certificate_is_served_after_a_reload(self):
        self.issue("second")
        # A pair caught half-written is refused and the old one kept.
        half = self.ca / "half"
        half.mkdir()
        shutil.copy(self.ca / "second" / f"{NAME}.crt.pem", half)
        shutil.copy(self.ca / "first" / f"{NAME}.key.pem", half)
        kept = (self.minted / "hosts/a/tls/client.crt").read_text()
        self.assertNotEqual(0, self.copy_cert("a", "half", check=False).returncode)
        self.assertEqual(kept, (self.minted / "hosts/a/tls/client.crt").read_text())

        start = self.monitor("a", "varz")["start"]
        before = self.monitor("a", "varz")["tls_cert_not_after"]
        self.assertTrue(before)
        self.copy_cert("a", "second")
        sh("docker", "kill", "-s", "HUP", f"{RUN}-a")
        until("the new certificate", lambda: self.monitor("a", "varz")["tls_cert_not_after"] != before)
        self.assertEqual(start, self.monitor("a", "varz")["start"], "a reload, not a restart")
        self.nats("app", "account", "info")


if __name__ == "__main__":
    unittest.main()
