"""Offline host contracts. Linux additionally signals a disposable test child."""
import io
import os
from pathlib import Path
import subprocess
import tarfile
import tempfile
import unittest
from unittest.mock import patch

import host_release as h


class HostRelease(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.binary = b'\x7fELFfixture'
        self.rev = 'a' * 40

    def archive(self, service, sums, duplicate=False):
        path = self.base / 'artifact'
        with tarfile.open(path, 'w:gz') as a:
            files = [(service, self.binary), ('REVISION', (self.rev + '\n').encode()), ('SHA256SUMS', sums.encode())]
            for key, data in files + files[:int(duplicate)]:
                i = tarfile.TarInfo('dist/' + key)
                i.size = len(data)
                a.addfile(i, io.BytesIO(data))
        return path, h.sha(path.read_bytes())

    def test_verify_catalog_digest_revision_and_both_real_checksum_layouts(self):
        for service, prefix in [('ci', ''), ('app-obs', './')]:
            sums = f'{h.sha(self.binary)}  {prefix}{service}\n'
            args = self.archive(service, sums)
            self.assertEqual(h.bundle(*args, self.rev, service), self.binary)
            for path, digest, revision in [(args[0], '0' * 64, self.rev), (*args, 'b' * 40),
                    (*self.archive(service, sums, True), self.rev), (*self.archive(service, ''), self.rev)]:
                with self.assertRaises(ValueError):
                    h.bundle(path, digest, revision, service)

    def mock(self, obj, name, **kwargs):
        p = patch.object(obj, name, create=True, **kwargs)
        self.addCleanup(p.stop)
        return p.start()

    def slots(self, service):
        def slot(rev):
            return h.stage(self.base, service, dict(service=service, binary=h.sha(self.binary),
                           revision=rev, targets={}), self.binary)
        old, new = slot('0' * 40), slot(self.rev)
        (self.base / 'current').symlink_to(old)
        self.running = old
        self.mock(h.subprocess, 'check_output', return_value=b'123')
        self.mock(os, 'pidfd_open', side_effect=lambda _: os.open(os.devnull, os.O_RDONLY))
        self.mock(Path, 'samefile', side_effect=lambda binary: binary.parent.name == self.running)
        self.signal = self.mock(h.signal, 'pidfd_send_signal')
        self.http = self.mock(h, 'request', return_value=({'x-heyo-revision': self.rev}, b''))
        return old, new

    def test_retry_and_rollback_never_restart_the_successor(self):
        old, new = self.slots('app-obs')
        args = [self.base, 'app-obs', old, new, 'forward', None, {'local_origin': 'unused'}]
        h.activate(*args)
        self.assertEqual(os.readlink(self.base / 'current'), new)
        self.running = new
        for _ in range(2):
            self.assertIn('healthy', h.activate(*args))
        self.signal.assert_called_once()
        h.activate(*args[:2], new, old, 'rollback', *args[5:])
        self.assertEqual(os.readlink(self.base / 'current'), old)
        with self.assertRaisesRegex(ValueError, 'superseded'):
            h.activate(*args)
        self.assertEqual(self.signal.call_count, 2)

    @unittest.skipUnless(hasattr(os, 'pidfd_open'), 'Linux process identity test')
    def test_signal_is_delivered_only_to_the_previous_executable(self):
        binary = Path('/bin/sleep').read_bytes()
        def slot(rev):
            return h.stage(self.base, 'app-obs', dict(binary=h.sha(binary), revision=rev,
                           service='app-obs', targets={}), binary)
        old, new = slot('0' * 40), slot(self.rev)
        current = self.base / 'current'
        current.symlink_to(old)
        def start():
            child = subprocess.Popen([current / 'app-obs', '60'])
            self.addCleanup(child.wait)
            self.addCleanup(child.terminate)
            return child
        child = start()
        supervisor = self.mock(h.subprocess, 'check_output', return_value=str(child.pid).encode())
        self.mock(h, 'request', return_value=({'x-heyo-revision': self.rev}, b''))
        args = [self.base, 'app-obs', old, new, 'forward', None, {'local_origin': 'unused'}]
        self.assertIn('pending', h.activate(*args))
        self.assertEqual(child.wait(timeout=3), -h.signal.SIGTERM)
        successor = start()
        supervisor.return_value = str(successor.pid).encode()
        self.assertIn('healthy', h.activate(*args))
        self.assertIn('healthy', h.activate(*args))
        self.assertIsNone(successor.poll())

    def test_ci_busy_or_old_api_cannot_switch_or_signal(self):
        old, new = self.slots('ci')
        token = self.base / 'admin'
        token.write_text('fixture')
        cfg = dict(local_origin='local', admin_origin='gate', admin_token_file=str(token))
        for enrolled in (False, True):
            calls = []
            def req(origin, path, *args, **kw):
                calls.append(path)
                if path.endswith('quiesce'):
                    raise ValueError('busy')
                status = dict(bootId='boot', operationId=None, safeToReplace=False, hostRetirementEnabled=enrolled)
                return {}, h.canonical(status)
            self.http.side_effect = req
            with self.assertRaises(ValueError):
                h.activate(self.base, 'ci', old, new, 'op', 'boot', cfg)
            self.assertEqual(calls, ['/healthz', '/maintenance', '/maintenance/op/pause', '/maintenance/op/quiesce']
                             if enrolled else ['/healthz', '/healthz', '/maintenance'])
            self.assertEqual(os.readlink(self.base / 'current'), old)
            self.signal.assert_not_called()

    def test_reporting_map_is_part_of_slot_identity_and_never_contains_bearers(self):
        mapping = self.base / 'runners.json'
        mapping.write_bytes(h.canonical({'r': ['runner-prod', 'https://obs.example/ingest']}))
        meta = dict(service='ci', binary=h.sha(self.binary), revision=self.rev, targets=h.targets(mapping))
        on = h.stage(self.base, 'ci', meta, self.binary)
        off = h.stage(self.base, 'ci', dict(meta, targets={}), self.binary)
        self.assertNotEqual(on, off)
        self.assertEqual(h.stage(self.base, 'ci', meta, self.binary), on)
        mapping.write_bytes(h.canonical({'r': ['runner-prod', 'https://invalid:secret@obs.example/ingest']}))
        with self.assertRaises(ValueError):
            h.targets(mapping)

    def test_retirement_requires_matching_final_receipt(self):
        token = self.base / 'admin'
        token.write_text('fixture')
        cfg = dict(admin_token_file=str(token), admin_origin='gate')
        initial = dict(bootId='boot', operationId=None, hostRetirementEnabled=True, safeToReplace=False)
        final = dict(initial, operationId='op', admissionClosed=True, safeToReplace=True, blockers=[])
        http = self.mock(h, 'request')
        for valid in (False, True):
            http.side_effect = [({}, h.canonical(initial)), None, None, None,
                                ({}, h.canonical(dict(final, bootId='boot' if valid else 'unrelated')))]
            if valid:
                h.fence(cfg, 'boot', 'op')
            else:
                with self.assertRaises(ValueError):
                    h.fence(cfg, 'boot', 'op')


if __name__ == '__main__':
    unittest.main()
