"""Retained releases on enrolled Linux supervisor hosts. See host-release.md."""
import argparse
import contextlib
import fcntl
import gzip
import hashlib
import http.client
import io
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import tarfile
import tempfile
import uuid
from urllib.parse import urlsplit


ROOT = Path('/opt/heyo-host-release')
LIMIT = 256 * 1024 * 1024


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def checked_id(value, size=64):
    require(re.fullmatch('[0-9a-f]{%d}' % size, value), 'invalid digest or revision')
    return value


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(',', ':')).encode()


def bundle(file, digest, revision, service):
    checked_id(revision, 40)
    with file.open('rb') as stream:
        blob = stream.read(LIMIT + 1)
    require(len(blob) <= LIMIT and sha(blob) == checked_id(digest), 'archive digest/size mismatch')
    with gzip.GzipFile(fileobj=io.BytesIO(blob)) as compressed:
        raw = compressed.read(LIMIT + 1)
    require(len(raw) <= LIMIT, 'oversized expanded archive')
    files = {}
    with tarfile.open(fileobj=io.BytesIO(raw), mode='r:') as archive:
        for item in archive:
            require(item.offset_data + item.size <= LIMIT and len(archive.members) <= 4096,
                    'oversized archive')
            require(item.isdir() or item.isreg(), 'links and special entries not accepted')
            require(not item.name.startswith('/') and '..' not in Path(item.name).parts, 'unsafe name')
            key = str(Path(item.name))
            if key in ('dist/' + service, 'dist/REVISION', 'dist/SHA256SUMS'):
                require(key not in files and item.isreg(), 'duplicate or invalid release member')
                files[key] = archive.extractfile(item).read()
    binary = files['dist/' + service]
    require(files['dist/REVISION'] == (revision + '\n').encode(), 'wrong retained revision')
    require(binary.startswith(b'\x7fELF'), 'expected Linux executable')
    lines = files['dist/SHA256SUMS'].decode().splitlines()
    matches = [line.split() for line in lines if line.split()[-1:] in ([service], ['./' + service])]
    require(len(matches) == 1 and len(matches[0]) == 2 and matches[0][0] == sha(binary), 'binary checksum mismatch')
    return binary


def targets(file):
    obj = json.loads(file.read_text()) if file else {}
    require(isinstance(obj, dict), 'expected runner mapping')
    for runner, binding in obj.items():
        require(runner.strip() and isinstance(binding, list) and len(binding) == 2 and
                all(isinstance(v, str) and v.strip() for v in binding), 'invalid runner binding')
        url = urlsplit(binding[1])
        require(url.scheme == 'https' and url.hostname and not (url.username or url.password or
                url.query or url.fragment), 'expected HTTPS ingest URL without credentials')
    return obj


def syncdir(path):
    fd = os.open(path, os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def write(path, data, mode):
    with path.open('xb') as f:
        f.write(data)
        f.flush()
        os.fchmod(f.fileno(), mode)
        os.fsync(f.fileno())


def stage(base, service, meta, binary):
    slot = base / sha(canonical(meta))
    if not slot.exists():
        with tempfile.TemporaryDirectory(dir=base) as tmp:
            d = Path(tmp) / 'slot'
            d.mkdir(mode=0o755)
            write(d / service, binary, 0o555)
            write(d / 'manifest', canonical(meta), 0o444)
            syncdir(d)
            d.rename(slot)
            syncdir(base)
    manifest(slot, service)
    return slot.name


def manifest(slot, service):
    data = (slot / 'manifest').read_bytes()
    meta = json.loads(data)
    require(sha(data) == slot.name and meta['service'] == service and
            sha((slot / service).read_bytes()) == meta['binary'], 'slot integrity failure')
    return meta


def request(origin, path, boot=None, token=None, post=False, local=False):
    u = urlsplit(origin)
    require(not (u.username or u.password or u.query or u.fragment), 'invalid enrolled origin')
    if local:
        require(u.scheme == 'http' and u.hostname == '127.0.0.1' and not u.path, 'expected local listener')
    else:
        require(u.scheme == 'https' and u.hostname, 'expected authenticated HTTPS admin gate')
    headers = {'x-ci-target-boot': boot} if boot else {}
    if token:
        headers['Authorization'] = 'Bearer ' + token
    conn = (http.client.HTTPConnection if local else http.client.HTTPSConnection)(u.hostname, u.port, timeout=10)
    try:
        conn.request('POST' if post else 'GET', u.path.rstrip('/') + path, headers=headers)
        res = conn.getresponse()
        require(res.status == (204 if post else 200), f'{path}: HTTP {res.status}; inspect before retry')
        return dict((k.lower(), v) for k, v in res.getheaders()), res.read(65536)
    finally:
        conn.close()


def fence(config, boot, op, needs_reporting=False):
    token = Path(config['admin_token_file']).read_text().strip()
    require(token, 'missing admin credential')
    def status():
        return json.loads(request(config['admin_origin'], '/maintenance', boot, token)[1])
    state = status()
    require(state['bootId'] == boot and state.get('hostRetirementEnabled') is True and
            state['operationId'] in (None, op), 'wrong boot, unenrolled CI, or competing drain')
    require(not needs_reporting or state.get('runnerObservationCredentialConfigured') is True,
            'bind the collector credential in the enrolled service environment first')
    if not state['safeToReplace']:
        for action in ('pause', 'quiesce', 'retire-host'):
            request(config['admin_origin'], f'/maintenance/{op}/{action}', boot, token, post=True)
    state = status()
    require(state['operationId'] == op and state['bootId'] == boot and state['safeToReplace'] is True
            and state['admissionClosed'] is True and state['blockers'] == [], 'CI replacement not fenced')


def activate(base, service, old, new, op, boot, config):
    require(old != new, 'identical slots')
    before, after = base / checked_id(old), base / checked_id(new)
    manifest(before, service)
    meta = manifest(after, service)
    current = base / 'current'
    ptr = os.readlink(current)
    pid = int(subprocess.check_output(['/usr/bin/supervisorctl', 'pid', service], timeout=10))
    require(pid > 1, 'no running supervisor process; manual recovery required')
    exe = Path(f'/proc/{pid}/exe')
    record = base / ('op-' + op)
    intent = canonical([old, new, boot])
    latest = base / 'operation'
    if record.exists():
        require(record.read_bytes() == intent and os.readlink(latest) == record.name,
                'operation ID reused or superseded')
    else:
        require(ptr == old and exe.samefile(before / service), 'expected source slot not active')
        if service == 'ci':
            require(boot, 'CI requires expected source boot UUID')
            request(config['local_origin'], '/healthz', boot, local=True)
        if latest.exists():
            _, prior_target, _ = json.loads(latest.read_bytes())
            require(ptr == prior_target, 'another transition owns this source')
        write(record, intent, 0o600)
        with tempfile.TemporaryDirectory(dir=base) as tmp:
            link = Path(tmp) / 'operation'
            link.symlink_to(record.name)
            os.replace(link, latest)
        syncdir(base)
    require(ptr in (old, new), 'unrelated active slot')
    done = base / ('done-' + op)
    require(not done.exists() or ptr == new, 'operation superseded')
    with contextlib.ExitStack() as stack:
        fd = os.pidfd_open(pid)
        stack.callback(os.close, fd)
        if ptr == new and exe.samefile(after / service):
            headers, _ = request(config['local_origin'], '/healthz', local=True)
            header = 'x-ci-revision' if service == 'ci' else 'x-heyo-revision'
            require(headers.get(header) == meta['revision'], 'replacement revision not serving')
            if service == 'ci':
                token = Path(config['admin_token_file']).read_text().strip()
                state = json.loads(request(config['admin_origin'], '/maintenance', token=token)[1])
                require(state['bootId'] != boot and state['admissionClosed'] is False and
                        state.get('hostRetirementEnabled') is True, 'replacement not ready for admission')
                request(config['local_origin'], '/healthz', state['bootId'], local=True)
            if not done.exists():
                write(done, b'healthy\n', 0o600)
                syncdir(base)
            return 'healthy; no restart'
        require(not done.exists() and exe.samefile(before / service), 'unexpected running executable')
        if service == 'ci':
            require(boot, 'CI requires expected source boot UUID')
            request(config['local_origin'], '/healthz', boot, local=True)
            fence(config, boot, op, bool(meta['targets']))
        if ptr == old:
            with tempfile.TemporaryDirectory(dir=base) as tmp:
                link = Path(tmp) / 'next'
                link.symlink_to(new)
                os.replace(link, current)
                syncdir(base)
        # A retry may signal the same draining PID, never its successor.
        signal.pidfd_send_signal(fd, signal.SIGTERM)
        return 'transition pending; rerun identical apply to verify'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='cmd', required=True)
    for cmd in ('inspect', 'stage', 'exec', 'apply'):
        p = commands.add_parser(cmd)
        p.add_argument('service', choices=['app-obs', 'ci'])
        if cmd in ('inspect', 'stage'):
            p.add_argument('archive', type=Path)
            p.add_argument('digest')
            p.add_argument('revision')
            p.add_argument('--targets', type=Path)
        if cmd == 'apply':
            p.add_argument('previous')
            p.add_argument('desired')
            p.add_argument('operation', type=uuid.UUID)
            p.add_argument('--boot', type=uuid.UUID)
    a = parser.parse_args()
    base = ROOT / a.service
    if a.cmd == 'exec':
        slot = base / checked_id(os.readlink(base / 'current'))
        meta = manifest(slot, a.service)
        os.environ['HEYO_REVISION' if a.service == 'ci' else 'APP_OBS_REVISION'] = meta['revision']
        if a.service == 'ci':
            require(not meta['targets'] or os.environ.get('CI_RUNNER_OBS_TOKEN'), 'missing collector credential')
            os.environ['CI_RUNNER_OBS_TARGETS'] = canonical(meta['targets']).decode()
            os.environ['CI_HOST_RELEASE_ENABLED'] = '1'
        os.execv(slot / a.service, [a.service])
    if a.cmd in ('inspect', 'stage'):
        require(bool(a.targets) == (a.service == 'ci'), 'supply an explicit --targets map for CI only')
        binary = bundle(a.archive, a.digest, a.revision, a.service)
        meta = dict(service=a.service, revision=a.revision, archive=a.digest, binary=sha(binary), targets=targets(a.targets))
        if a.cmd == 'inspect':
            print(sha(canonical(meta)))
            return
    require(os.geteuid() == 0 and os.uname().sysname == 'Linux', 'enrolled Linux host root required')
    for directory in (ROOT, base, *ROOT.parents):
        st = directory.lstat()
        require(directory.resolve() == directory and st.st_uid == 0 and not st.st_mode & 0o022,
                'untrusted release directory')
    with (base / 'lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if a.cmd == 'stage':
            print(stage(base, a.service, meta, binary))
        else:
            result = activate(base, a.service, a.previous, a.desired, str(a.operation),
                              str(a.boot) if a.boot else None, json.loads((base / 'host.json').read_text()))
            print(result)
            if result.startswith('transition pending'):
                raise SystemExit(75)


if __name__ == '__main__':
    main()
