"""Construct an UNSIGNED syntax-v1 receipt from supervisor-custodied captures.

Run this protected code with a protected profile and manifest digest, never PR
code or PR-supplied policy. It neither runs Ansible nor signs, publishes, writes
Git or establishes trust. Files alone cannot prove supervisor isolation. A new
service identity must be delegated in protected TRUST before activation.
"""
import argparse
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import re
import subprocess
import sys

from ansible_receipt_gate import (
    GIT_TREE_SCHEMA, MAX_AGE_SECONDS, TRUST, canonical_bytes,
    canonical_evidence_ref, parse_time, reviewed_tree_sha, sha256_bytes,
)


class InvalidCapture(ValueError):
    pass


def require(ok, reason):
    if not ok:
        raise InvalidCapture(reason)


def read_regular(root, name):
    parts = Path(name).parts
    require(parts and not Path(name).is_absolute() and
            all(re.fullmatch(r'[A-Za-z0-9._-]+', p) and p not in ('.', '..') for p in parts),
            'capture-path-invalid')
    path = root
    for part in parts:
        path = path / part
        require(not path.is_symlink(), 'capture-symlink')
    require(path.is_file() and path.stat().st_size <= 16 * 1024 * 1024, 'capture-file-invalid')
    return path.read_bytes()


def captures(root, expected_hash):
    manifest = read_regular(root, 'SHA256SUMS.captures')
    require(re.fullmatch(r'[a-f0-9]{64}', expected_hash) and
            sha256_bytes(manifest) == expected_hash, 'custody-manifest-mismatch')
    result = {}
    for line in manifest.decode('utf-8').splitlines():
        match = re.fullmatch(r'([a-f0-9]{64})  ([A-Za-z0-9._/-]+)', line)
        require(match is not None, 'manifest-line-invalid')
        digest, name = match.groups()
        require(name not in result and name != 'SHA256SUMS.captures', 'manifest-duplicate')
        raw = read_regular(root, name)
        require(sha256_bytes(raw) == digest, 'capture-hash-mismatch:' + name)
        result[name] = raw
    required = {'revision.stdout', 'run-timeline.tsv', 'commands.json'} | {
        f'command-{cid}.{kind}' for cid in ('C1', 'C2') for kind in ('stdout', 'stderr', 'rc')}
    require(required <= result.keys(), 'capture-missing')
    return result


def git(repo, *args):
    return subprocess.run(['git', '--no-replace-objects', '-C', str(repo), *args],
                          check=True, capture_output=True, timeout=30).stdout


def construct(repo, bundle, policy, *, manifest_sha256, code_parent, base,
              run_id, evidence_ref, now=None, trust=None):
    """Policy is supplied by the protected supervisor, not by the candidate."""
    now = now or datetime.now(timezone.utc)
    trust = TRUST if trust is None else trust
    require(all(re.fullmatch(r'[a-f0-9]{40}', v) for v in (code_parent, base)), 'git-id-invalid')
    require(re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]*', run_id), 'run-id-invalid')
    require(canonical_evidence_ref(evidence_ref, GIT_TREE_SCHEMA) and
            evidence_ref.split('/')[-2] == run_id, 'custody-reference-invalid')
    host, actor, signer = policy['host_id'], policy['actor'], policy['signer']
    require(signer['identity'] == f'{host}:{actor}' and signer['mechanism'] in
            ('ed25519', 'ed25519-durable'), 'signer-invalid')
    require(any(row['host_id'] == host and row['actor'] == actor and
                row['key_id'] == signer['key_id'] and row['public_key_sha256'] ==
                sha256_bytes(signer['public_key'].encode()) for row in trust['trusted_runners']),
            'identity-not-delegated')
    require(policy['chain'] == trust['chain'], 'chain-not-pinned')
    data = captures(Path(bundle), manifest_sha256)
    require(git(repo, 'rev-parse', '--verify', 'HEAD').decode().strip() == code_parent,
            'checkout-not-code-parent')
    require(git(repo, 'show', '-s', '--format=%P', code_parent).decode().strip() == base,
            'code-parent-base-mismatch')
    full_tree = git(repo, 'rev-parse', code_parent + '^{tree}').decode().strip()
    entries = []
    for row in git(repo, 'ls-tree', '-z', code_parent).split(b'\0'):
        if row:
            meta, path = row.split(b'\t', 1)
            mode, kind, sha = meta.decode().split()
            entries.append(dict(path=path.decode(), mode=mode, type=kind, sha=sha))
    reviewed = reviewed_tree_sha(entries, schema=GIT_TREE_SCHEMA)
    expected_revision = (f'host={host} actor={actor} base={base} code_parent={code_parent} '
                         f'full_tree={full_tree} reviewed_tree={reviewed}\n').encode()
    require(data['revision.stdout'] == expected_revision, 'captured-revision-mismatch')
    inputs = policy['inputs']
    require(set(inputs) == {'playbook', 'inventory', 'variables'}, 'profile-inputs-invalid')
    for item in inputs.values():
        require(item['capture'] in data and sha256_bytes(data[item['capture']]) == item['sha256'],
                'profile-input-mismatch')
        require(isinstance(item['execution_path'], str) and
                Path(item['execution_path']).is_absolute(), 'profile-input-path-invalid')
    executable = policy['ansible_executable']
    require(Path(executable).is_absolute() and Path(executable).name == 'ansible-playbook',
            'profile-executable-invalid')
    expected_argv = {
        'C1': [executable, '--version'],
        'C2': [executable, '--syntax-check', '-i', inputs['inventory']['execution_path'],
               inputs['playbook']['execution_path'], '-e', '@' + inputs['variables']['execution_path'],
               '-e', 'batch_publish=false'],
    }
    observed = json.loads(data['commands.json'])
    require(isinstance(observed, list) and len(observed) == 2 and
            all(isinstance(c, dict) for c in observed) and
            [c.get('id') for c in observed] == ['C1', 'C2'], 'command-set-invalid')
    timeline = [line.split('\t') for line in data['run-timeline.tsv'].decode().splitlines()]
    require(len(timeline) == 2, 'timeline-invalid')
    commands, previous = [], None
    for c, row in zip(observed, timeline):
        cid = c['id']
        require(c['argv'] == expected_argv[cid] and c['cwd'] == policy['cwd'] and
                Path(c['cwd']).is_absolute(), 'command-profile-mismatch')
        require(c['sudo_required'] is False and c['owner_gate'] is False, 'command-privileged')
        require(type(c['rc']) is int and c['rc'] == 0 and data[f'command-{cid}.rc'] == b'0\n',
                'command-failed')
        require(row == [cid, c['started_at'], c['finished_at'], '0'], 'timeline-command-mismatch')
        start, finish = parse_time(c['started_at']), parse_time(c['finished_at'])
        require(start is not None and finish is not None and start <= finish,
                'command-time-invalid')
        require(now - start <= timedelta(seconds=MAX_AGE_SECONDS) and
                finish <= now + timedelta(minutes=5) and (previous is None or previous <= start),
                'command-time-outside-window')
        previous = finish
        commands.append({key: c[key] for key in
                         ('id', 'argv', 'cwd', 'rc', 'sudo_required', 'owner_gate', 'started_at', 'finished_at')})
        commands[-1].update({kind + '_sha256': sha256_bytes(data[f'command-{cid}.{kind}'])
                             for kind in ('stdout', 'stderr')})
    version = data['command-C1.stdout'].decode('utf-8')
    require(re.match(r'ansible-playbook \[core [0-9]+\.[0-9]+\.[0-9]+[^\]\n]*\]\n', version),
            'version-capture-invalid')
    summary = [{key: c[key] for key in ('id', 'rc', 'stdout_sha256', 'stderr_sha256')}
               for c in commands]
    return dict(schema=GIT_TREE_SCHEMA, run_id=run_id, host_id=host, actor=actor,
                target_commit_sha=code_parent, target_tree_sha=reviewed,
                playbook_sha=inputs['playbook']['sha256'], inventory_sha=inputs['inventory']['sha256'],
                commands=commands, outputs_sha256=sha256_bytes(canonical_bytes(summary)),
                ansible_version=version, ansible_version_sha256=sha256_bytes(version.encode()),
                observed_at=commands[-1]['finished_at'], completed_at=commands[-1]['finished_at'],
                result='pass', validation_profile='syntax-v1', sudo_required=False, owner_gates=[],
                evidence_refs=[evidence_ref], signer=signer, chain=policy['chain'],
                tree_assertion=dict(method='supervisor-captures-and-git-parent', match=True,
                                    expected=reviewed, observed=reviewed))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('repo', 'bundle', 'policy', 'manifest-sha256', 'code-parent', 'base', 'run-id', 'evidence-ref'):
        parser.add_argument('--' + name, required=True)
    args = parser.parse_args()
    try:
        # Policy and evidence must be supplied outside the untrusted checkout.
        repo = Path(args.repo).resolve()
        for raw in (args.bundle, args.policy):
            path = Path(raw).resolve()
            require(not path.is_relative_to(repo), 'supervisor-input-inside-candidate')
        policy = json.loads(Path(args.policy).read_text())
        payload = construct(repo, args.bundle, policy, manifest_sha256=args.manifest_sha256,
                            code_parent=args.code_parent, base=args.base, run_id=args.run_id,
                            evidence_ref=args.evidence_ref)
        sys.stdout.buffer.write(canonical_bytes(payload))
        return 0
    except (InvalidCapture, KeyError, TypeError, ValueError, OSError, subprocess.SubprocessError) as error:
        print(f'unsigned-receipt=refused ({type(error).__name__})', file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
