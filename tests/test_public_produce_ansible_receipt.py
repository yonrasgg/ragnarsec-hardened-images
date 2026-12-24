"""Synthetic supervisor captures only; no Ansible run or remote service implied."""
from datetime import datetime, timezone
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from ansible_receipt_gate import (GENESIS, GIT_TREE_SCHEMA, SIGNATURE_NAMESPACE,
    canonical_bytes, sha256_bytes, verify_receipt, versioned_receipt_path)
from produce_ansible_receipt import InvalidCapture, construct


class ProducerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.repo = self.root / 'repo'
        self.repo.mkdir()
        self.git('init', '-q')
        self.git('config', 'user.name', 'Fixture')
        self.git('config', 'user.email', 'fixture@example.invalid')
        self.git('config', 'commit.gpgsign', 'false')
        (self.repo / 'code').write_text('base\n')
        self.git('add', '.')
        self.git('commit', '-qm', 'base')
        self.base = self.git('rev-parse', 'HEAD').strip()
        (self.repo / 'code').write_text('reviewed\n')
        self.git('commit', '-qam', 'code')
        self.parent = self.git('rev-parse', 'HEAD').strip()
        self.tree = self.git('rev-parse', 'HEAD^{tree}').strip()
        key = self.root / 'fixture-key'
        subprocess.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', str(key)], check=True)
        self.key = key
        pub = key.with_suffix('.pub').read_text()
        self.policy = dict(host_id='fixture-host', actor='fixture-service',
            signer=dict(identity='fixture-host:fixture-service', key_id='fixture-key',
                        mechanism='ed25519', public_key=pub),
            chain=dict(seq=1, prev_receipt_sha256=GENESIS), cwd='/sandbox/code',
            ansible_executable='/usr/bin/ansible-playbook', inputs={})
        self.trust = dict(trusted_runners=[dict(host_id='fixture-host', actor='fixture-service',
            key_id='fixture-key', public_key_sha256=sha256_bytes(pub.encode()))], chain=self.policy['chain'])
        self.bundle = self.root / 'captures'
        self.bundle.mkdir()
        for role in ('playbook', 'inventory', 'variables'):
            raw = ('fixture-' + role + '\n').encode()
            (self.bundle / role).write_bytes(raw)
            self.policy['inputs'][role] = dict(capture=role, execution_path='/sandbox/' + role,
                                              sha256=sha256_bytes(raw))
        rows = []
        for cid, argv in [
            ('C1', ['/usr/bin/ansible-playbook', '--version']),
            ('C2', ['/usr/bin/ansible-playbook', '--syntax-check', '-i', '/sandbox/inventory',
                    '/sandbox/playbook', '-e', '@/sandbox/variables', '-e', 'batch_publish=false']),
        ]:
            start, finish = ('2026-12-02T05:00:00Z', '2026-12-02T05:00:01Z') if cid == 'C1' else (
                '2026-12-02T05:00:01Z', '2026-12-02T05:00:02Z')
            rows.append(dict(id=cid, argv=argv, cwd='/sandbox/code', rc=0,
                             sudo_required=False, owner_gate=False, started_at=start, finished_at=finish))
            (self.bundle / f'command-{cid}.rc').write_text('0\n')
            (self.bundle / f'command-{cid}.stderr').write_text('')
            (self.bundle / f'command-{cid}.stdout').write_text(
                'ansible-playbook [core 2.19.11]\n' if cid == 'C1' else 'fixture syntax pass\n')
        (self.bundle / 'commands.json').write_text(json.dumps(rows))
        (self.bundle / 'run-timeline.tsv').write_text(''.join(
            f"{c['id']}\t{c['started_at']}\t{c['finished_at']}\t0\n" for c in rows))
        (self.bundle / 'revision.stdout').write_text(
            f'host=fixture-host actor=fixture-service base={self.base} code_parent={self.parent} '
            f'full_tree={self.tree} reviewed_tree={self.tree}\n')
        self.kw = dict(manifest_sha256=self.manifest(), code_parent=self.parent, base=self.base,
            run_id='fixture-run', evidence_ref='40-Evidence/Audits/change-validation/fixture-host/fixture-run/SHA256SUMS.captures',
            now=datetime(2026,12,2,5,1,tzinfo=timezone.utc), trust=self.trust)

    def git(self, *args):
        return subprocess.run(['git', '-C', str(self.repo), *args], check=True,
                              capture_output=True, text=True).stdout

    def manifest(self):
        raw = ''.join(f'{sha256_bytes(p.read_bytes())}  {p.name}\n' for p in sorted(self.bundle.iterdir())
                      if p.name != 'SHA256SUMS.captures').encode()
        (self.bundle / 'SHA256SUMS.captures').write_bytes(raw)
        return sha256_bytes(raw)

    def build(self, **overrides):
        return construct(self.repo, self.bundle, self.policy, **dict(self.kw, **overrides))

    def mutate_commands(self, action):
        path = self.bundle / 'commands.json'
        rows = json.loads(path.read_text())
        action(rows)
        path.write_text(json.dumps(rows))
        self.kw['manifest_sha256'] = self.manifest()

    def test_unsigned_payload_roundtrips_through_real_gate_after_fixture_signature(self):
        payload = self.build()
        self.assertNotIn('signature', payload)
        unsigned = self.root / 'unsigned'
        unsigned.write_bytes(canonical_bytes(payload))
        subprocess.run(['ssh-keygen', '-q', '-Y', 'sign', '-f', str(self.key), '-n',
                        SIGNATURE_NAMESPACE, str(unsigned)], check=True, capture_output=True)
        payload['signature'] = unsigned.with_suffix('.sig').read_text()
        path = versioned_receipt_path(self.parent)
        (self.repo / path).parent.mkdir(parents=True)
        (self.repo / path).write_bytes(canonical_bytes(payload))
        self.git('add', path)
        self.git('commit', '-qm', 'fixture receipt')
        entries = []
        for row in self.git('ls-tree', 'HEAD').splitlines():
            meta, name = row.split('\t'); mode, kind, sha = meta.split()
            entries.append(dict(path=name, mode=mode, type=kind, sha=sha))
        decision = verify_receipt(canonical_bytes(payload), head_sha=self.git('rev-parse','HEAD').strip(),
            parent_sha=self.parent, head_tree_sha=self.git('rev-parse','HEAD^{tree}').strip(),
            head_tree_entries=entries, trust=self.trust, now=self.kw['now'],
            receipt_path=path, versioned_addition=True)
        self.assertTrue(decision['ok'], decision)

    def test_rejects_identity_without_delegation(self):
        with self.assertRaisesRegex(InvalidCapture, 'identity-not-delegated'):
            self.build(trust={'trusted_runners': [], 'chain': self.policy['chain']})

    def test_rejects_changed_hash_or_missing_command_capture(self):
        (self.bundle / 'command-C2.stdout').write_text('changed')
        with self.assertRaisesRegex(InvalidCapture, 'capture-hash-mismatch'):
            self.build()
        (self.bundle / 'commands.json').unlink()
        with self.assertRaisesRegex(InvalidCapture, 'capture-missing'):
            self.build(manifest_sha256=self.manifest())

    def test_rejects_unpinned_custody_manifest(self):
        with self.assertRaisesRegex(InvalidCapture, 'custody-manifest-mismatch'):
            self.build(manifest_sha256='f'*64)

    def test_rejects_command_failure_privilege_and_arbitrary_argv(self):
        original = (self.bundle / 'commands.json').read_bytes()
        for mutation in (lambda r:r[1].update(rc=1), lambda r:r[1].update(sudo_required=True),
                         lambda r:r[1].update(argv=['sh','-c','true']), lambda r:r[1].update(cwd='/elsewhere')):
            with self.subTest(mutation=mutation):
                (self.bundle / 'commands.json').write_bytes(original)
                self.mutate_commands(mutation)
                with self.assertRaises(InvalidCapture): self.build()

    def test_rejects_time_mismatch_stale_and_future(self):
        original = (self.bundle / 'commands.json').read_bytes()
        self.mutate_commands(lambda rows:rows[1].update(finished_at='2026-12-02T04:00:00Z'))
        with self.assertRaisesRegex(InvalidCapture, 'timeline-command-mismatch'): self.build()
        (self.bundle / 'commands.json').write_bytes(original)
        self.kw['manifest_sha256'] = self.manifest()
        # Fresh fixture timestamps must also fail against an earlier or stale clock.
        for now in (datetime(2026,12,1,tzinfo=timezone.utc),datetime(2026,12,20,tzinfo=timezone.utc)):
            with self.assertRaisesRegex(InvalidCapture, 'command-time-outside-window'): self.build(now=now)

    def test_rejects_git_binding_and_evd_drift(self):
        for change in ({'base':'a'*40}, {'code_parent':'b'*40}, {'evidence_ref':self.kw['evidence_ref'].replace('fixture-run','other')}):
            with self.subTest(change=change), self.assertRaises(InvalidCapture): self.build(**change)

    def test_rejects_changed_profile_input_even_with_new_capture_manifest(self):
        (self.bundle / 'playbook').write_text('different')
        with self.assertRaisesRegex(InvalidCapture, 'profile-input-mismatch'):
            self.build(manifest_sha256=self.manifest())

    def test_rejects_symlink_capture(self):
        (self.bundle / 'command-C1.stdout').unlink()
        (self.bundle / 'command-C1.stdout').symlink_to(self.root / 'not-evidence')
        with self.assertRaisesRegex(InvalidCapture, 'capture-symlink'): self.build()

    def test_cli_refuses_policy_from_candidate_without_emitting_payload(self):
        policy = self.repo / 'policy.json'
        policy.write_text(json.dumps(self.policy))
        tool = Path(__file__).resolve().parents[1] / 'tools/produce_ansible_receipt.py'
        result = subprocess.run([sys.executable, '-B', str(tool), '--repo', str(self.repo),
            '--bundle', str(self.bundle), '--policy', str(policy),
            '--manifest-sha256', self.kw['manifest_sha256'], '--code-parent', self.parent,
            '--base', self.base, '--run-id', 'fixture-run', '--evidence-ref', self.kw['evidence_ref']],
            capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, '')
        self.assertIn('unsigned-receipt=refused', result.stderr)


if __name__ == '__main__': unittest.main()
