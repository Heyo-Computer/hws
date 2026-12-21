"""Run with python3 -m unittest discover -s app-lb/testdata -p test_compact_rollout_images.py."""

import copy
import importlib.util
import os
from pathlib import Path
import shutil
import sys
import tempfile
import unittest

spec = importlib.util.spec_from_file_location(
    "compact_rollout_images", Path(__file__).resolve().parents[1] / "deploy/compact_rollout_images.py"
)
cleanup = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cleanup)


def rollout(identity, previous, current, deadline):
    return {
        "operation_id": identity, "status": "succeeded",
        "readiness_verified": True, "previous_stopped": True,
        "spec": {"vm": {"image": previous}},
        "prepared": {"vm": {"image": current}},
        "deadline_ms": deadline,
    }


class SelectionTests(unittest.TestCase):
    def setUp(self):
        self.deployments = [{
            "spec": {"id": "app", "vm": {"image": "current"}},
            "state": {"rollouts": [
                rollout("old", "ancient", "previous", 900),
                rollout("latest", "previous", "current", 100),
            ]},
        }]
        self.inventory = {"complete": True, "images": [
            {"name": name, "present": True, "pinned": False,
             "references": [{"kind": "rollout", "deployment": "app", "operation": op}]}
            for name, op in [("ancient", "old"), ("previous", "latest"), ("current", "latest")]
        ]}

    def test_current_and_predecessor_follow_admission_order_not_deadline(self):
        self.assertEqual(cleanup.candidates(self.inventory, self.deployments), ["ancient"])

    def test_incomplete_inventory_refused(self):
        self.inventory["complete"] = False
        with self.assertRaisesRegex(ValueError, "incomplete"):
            cleanup.candidates(self.inventory, self.deployments)

    def test_extra_references_pins_and_missing_operations_prevent_compaction(self):
        for change in [
            {"pinned": True}, {"present": False}, {"references": []},
            {"references": [{"kind": "sandbox"}]},
            {"references": [{"kind": "rollout", "deployment": "app", "operation": "missing"}]},
            {"references": [{"kind": "rollout", "deployment": "app", "operation": "latest"}]},
        ]:
            with self.subTest(change=change):
                inventory = copy.deepcopy(self.inventory)
                inventory["images"][0].update(change)
                self.assertEqual(cleanup.candidates(inventory, self.deployments), [])

    def test_unresolved_operations_and_retirement_block_entire_deployment(self):
        for change in [
            {"status": "pending"}, {"readiness_verified": False},
            {"previous_stopped": False}, {"status": "failed", "failure_settled": False},
            {"retained_source_ids": ["vm-a", "vm-b"], "stopped": ["vm-a"]},
        ]:
            with self.subTest(change=change):
                deployments = copy.deepcopy(self.deployments)
                deployments[0]["state"]["rollouts"][0].update(change)
                self.assertEqual(cleanup.candidates(self.inventory, deployments), [])
        self.deployments[0]["state"]["retirement"] = {"status": "pending"}
        self.assertEqual(cleanup.candidates(self.inventory, self.deployments), [])

    def test_settled_failure_is_eligible_but_unmatched_current_is_not(self):
        self.deployments[0]["state"]["rollouts"][0].update({
            "status": "failed", "failure_settled": True,
            "retained_source_ids": ["vm-a"], "stopped": ["vm-a"],
        })
        self.assertEqual(cleanup.candidates(self.inventory, self.deployments), ["ancient"])
        self.deployments[0]["spec"]["vm"]["image"] = "unexpected"
        self.assertEqual(cleanup.candidates(self.inventory, self.deployments), [])


@unittest.skipUnless(sys.platform == "linux" and all(shutil.which(tool) for tool in ("lsof", "ionice", "fallocate")),
                     "requires Linux, lsof, ionice and fallocate")
class CompactionTests(unittest.TestCase):
    def test_sparse_compaction_preserves_exact_contents_and_is_repeatable(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "image.ext4"
            contents = b"a" * 8192 + b"\0" * (4 * 1024 * 1024) + b"b" * 4096
            path.write_bytes(contents)
            before = path.stat()
            result = cleanup.compact(path)
            after = path.stat()
            self.assertEqual(path.read_bytes(), contents)
            self.assertEqual((before.st_ino, before.st_size), (after.st_ino, after.st_size))
            self.assertGreater(result["freed_bytes"], 3 * 1024 * 1024)
            self.assertEqual(cleanup.compact(path)["freed_bytes"], 0)

    def test_open_symlink_and_shared_inode_are_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "image.ext4"
            path.write_bytes(b"content")
            with path.open("rb"):
                with self.assertRaises(ValueError):
                    cleanup.compact(path)
            link = Path(directory) / "link.ext4"
            link.symlink_to(path)
            with self.assertRaises((OSError, ValueError)):
                cleanup.compact(link)
            link.unlink()
            os.link(path, link)
            with self.assertRaisesRegex(ValueError, "single-link"):
                cleanup.compact(path)
            self.assertEqual(path.read_bytes(), b"content")


if __name__ == "__main__":
    unittest.main()
