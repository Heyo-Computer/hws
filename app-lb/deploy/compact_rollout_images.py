#!/usr/bin/env python3
"""Reclaim zero-filled blocks, without deleting retained rollout images.

Run on the Linux app-lb host. The default is a dry run. Credentials stay in
memory and come from the named service's existing environment. No daemon or
deployment is stopped, and no rollout receipt or retention setting is changed.
"""

import argparse
import base64
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import urllib.parse
import urllib.request


def image_name(spec):
    return (spec.get("vm") or {}).get("image")


def settled(op):
    if set(op.get("retained_source_ids", [])) - set(op.get("stopped", [])):
        return False
    return (
        op.get("status") == "succeeded"
        and op.get("readiness_verified") is True
        and op.get("previous_stopped") is True
    ) or (op.get("status") == "failed" and op.get("failure_settled") is True)


def candidates(inventory, deployments):
    """Return only images held exclusively by settled historical rollouts."""
    if inventory.get("complete") is not True:
        raise ValueError("image inventory is incomplete")
    operations, keep, blocked = {}, set(), set()
    for deployment in deployments:
        spec, state = deployment["spec"], deployment["state"]
        name = spec["id"]
        history = state.get("rollouts", [])
        keep.add(image_name(spec))
        successful = [op for op in history if op.get("status") == "succeeded" and settled(op)]
        if successful:
            # Admission appends operations. Do not sort by deadlines, which
            # vary with boot timeouts and are not completion timestamps.
            latest = successful[-1]
            previous, current = image_name(latest["spec"]), image_name(latest.get("prepared") or {})
            keep.update([previous, current])
            if not previous or not current or current != image_name(spec):
                blocked.add(name)
        else:
            blocked.add(name)
        if state.get("retirement") or any(not settled(op) for op in history):
            blocked.add(name)
        for op in history:
            key = (name, op["operation_id"])
            if key in operations:
                raise ValueError("duplicate rollout identity")
            operations[key] = op

    result = []
    for image in inventory["images"]:
        name, refs = image["name"], image.get("references", [])
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", name):
            continue
        if image.get("present") is not True or image.get("pinned") is not False or name in keep or not refs:
            continue
        if any(ref.get("kind") != "rollout" or ref["deployment"] in blocked for ref in refs):
            continue
        ops = [operations.get((ref["deployment"], ref["operation"])) for ref in refs]
        if all(op and name in (image_name(op["spec"]), image_name(op.get("prepared") or {})) for op in ops):
            result.append(name)
    return sorted(set(result))


def checksum(fd):
    os.lseek(fd, 0, os.SEEK_SET)
    digest = hashlib.sha256()
    while data := os.read(fd, 1024 * 1024):
        digest.update(data)
    return digest.hexdigest()


def compact(path):
    """Keep the inode, length and exact bytes; return measured freed blocks."""
    opened = subprocess.run(["lsof", "-t", str(path)], capture_output=True, text=True)
    if opened.returncode != 1 or opened.stdout or opened.stderr:
        raise ValueError(f"{path.name}: open image or incomplete open-file check")
    fd = os.open(path, os.O_RDWR | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
            raise ValueError("image must be a regular, single-link file")
        digest = checksum(fd)
        if os.fstat(fd).st_mtime_ns != before.st_mtime_ns:
            raise ValueError("image changed during its initial checksum")
        # --dig-holes only deallocates existing zero blocks. Never substitute
        # --punch-hole or --zero-range: those can destroy nonzero contents.
        subprocess.run(
            ["ionice", "-c3", "nice", "-n", "15", "fallocate", "--dig-holes", f"/proc/self/fd/{fd}"],
            pass_fds=(fd,), check=True,
        )
        after = os.fstat(fd)
        linked = path.stat(follow_symlinks=False)
        if (before.st_dev, before.st_ino, before.st_size) != (linked.st_dev, linked.st_ino, linked.st_size):
            raise ValueError("image identity changed during compaction")
        if checksum(fd) != digest:
            raise ValueError("image checksum changed; stop and investigate immediately")
        return {"image": path.stem, "freed_bytes": (before.st_blocks - after.st_blocks) * 512, "sha256": digest}
    finally:
        os.close(fd)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--service", required=True, help="owning systemd app-lb service")
    parser.add_argument("--admin-url", required=True, help="numeric loopback admin URL, e.g. http://127.0.0.1:9091")
    parser.add_argument("--apply", action="store_true", help="compact eligible images; otherwise only list them")
    args = parser.parse_args()
    url = urllib.parse.urlsplit(args.admin_url)
    if (url.scheme not in ("http", "https") or not ipaddress.ip_address(url.hostname).is_loopback
            or url.username or url.password or url.path not in ("", "/") or url.query or url.fragment):
        parser.error("admin URL must be a numeric loopback origin without credentials")
    if not re.fullmatch(r"[A-Za-z0-9_.@-]+\.service", args.service):
        parser.error("provide a systemd .service name")
    pid = subprocess.check_output(["systemctl", "show", args.service, "-p", "MainPID", "--value"], text=True).strip()
    if not pid.isdigit() or int(pid) <= 0:
        raise ValueError("service is not running")
    env = dict(item.split("=", 1) for item in Path(f"/proc/{pid}/environ").read_bytes().decode().split("\0") if "=" in item)
    state = Path(env["APP_LB_STATE_PATH"])
    if not state.is_absolute() or not state.with_suffix(".d").is_dir():
        raise ValueError("an absolute per-deployment state directory is required")
    auth = base64.b64encode((env["APP_LB_DASHBOARD_USER"] + ":" + env["APP_LB_DASHBOARD_PASSWORD"]).encode()).decode()

    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *args, **kwargs):
            return None

    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())

    def get(path):
        request = urllib.request.Request(args.admin_url.rstrip("/") + path, headers={"Authorization": "Basic " + auth})
        with opener.open(request, timeout=45) as response:
            return json.load(response)

    def scan():
        # Re-read both authorities before every file, not just before the pass.
        inventory = get("/images")
        deployments = [json.loads(file.read_text()) for file in state.with_suffix(".d").glob("*.json")]
        return candidates(inventory, deployments)

    disks = get("/disks")
    if disks.get("complete") is not True:
        raise ValueError("disk inventory is incomplete")
    root = Path(disks["data_dir"]) / "images" / "firecracker"
    if not root.is_absolute() or root.resolve() != root or not root.is_dir():
        raise ValueError("image directory must be an existing absolute path without symlinks")
    names = scan()
    print(json.dumps({"dry_run": not args.apply, "candidates": names}), flush=True)
    freed = 0
    if args.apply:
        for name in names:
            if name not in scan():
                print(json.dumps({"image": name, "skipped": "references changed"}), flush=True)
                continue
            outcome = compact(root / (name + ".ext4"))
            freed += outcome["freed_bytes"]
            print(json.dumps(outcome), flush=True)
    print(json.dumps({"complete": True, "dry_run": not args.apply, "freed_bytes": freed}), flush=True)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        print(f"Stopped: {error}", file=sys.stderr)
        sys.exit(1)
