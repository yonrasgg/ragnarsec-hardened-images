"""Prepare a mergeable staging draft after exact Ansible and route proof."""
import argparse
import base64
from datetime import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
from urllib.parse import urlencode

from ansible_receipt_gate import (
    GIT_TREE_SCHEMA, SCHEMA, canonical_evidence_ref, git_tree_sha, reviewed_tree_sha, versioned_receipt_path,
)
from jenkins_promotion_route import (
    MANIFEST_DIR, MANIFEST_NAME, SOURCE, RouteUnavailable, verify_manifest_document,
)
from promotion_route import PreflightError, Repository, RouteConflict


REPO = 'yonrasgg/ragnarsec-hardened-images'
REPO_ID = 1426336836
OWNER_ID = 87682163
JENKINS_APP_ID = 5736684
JENKINS_CONTEXT = 'continuous-integration/jenkins/pr-head'
JENKINS_ISSUER = 'ragnarsec-jenkins-ci[bot]'
OPEN_DRAFTS = 'pulls?state=open&base=staging&per_page=100'
RECEIPT_REF = re.compile(r'\breceipt_ref=([^\s]+)\b')
RECEIPT_SCHEMA = re.compile(r'^receipt_schema=(.*)$', re.M)
RECEIPT_SHA = re.compile(r'\breceipt_sha256=([a-f0-9]{64})\b')
TARGET_TREE = re.compile(r'\btarget_tree_sha=([a-f0-9]{40})\b')
HEAD_TREE = re.compile(r'\bhead_tree_sha=([a-f0-9]{40})\b')
TARGET_COMMIT = re.compile(r'\btarget_commit_sha=([a-f0-9]{40})\b')


class Hold(Exception):
    """Incomplete, stale, or unconfirmed; do not create or promote anything."""


class Correct(Exception):
    """A confirmed failure on the exact reviewed inputs."""


class StagingRouteHold(Hold):
    def __init__(self, development, staging, tree, conflicts):
        super().__init__('direct-staging-route-conflicts')
        self.details = dict(development=development, staging=staging, tree=tree,
                            conflict_paths=conflicts, next_action='correct-in-development')



def require(test, reason):
    if not test:
        raise Hold(reason)


def oid(value):
    return isinstance(value, str) and re.fullmatch(r'[a-f0-9]{40}', value) is not None


def local_repo(doc):
    return isinstance(doc, dict) and doc.get('id') == REPO_ID and doc.get('full_name') == REPO


def is_ancestor(get, ancestor, head):
    if ancestor == head:
        return True
    comparison = get(f'compare/{ancestor}...{head}?per_page=1')
    return (comparison.get('status') == 'ahead'
            and (comparison.get('merge_base_commit') or {}).get('sha') == ancestor)


def verify_alignment_merge(get, pr, head_commit):
    """Require the signed alignment manifest and added ancestry for a two-parent entry."""
    head, base = pr['head']['sha'], pr['base']['sha']
    number = pr['number']
    manifest_path = f'{MANIFEST_DIR}/{MANIFEST_NAME.format(pr=number)}'
    try:
        metadata = get(f'contents/{manifest_path}?ref={head}')
    except subprocess.CalledProcessError as exc:
        raise Hold('development-alignment-manifest-unavailable') from exc
    require(metadata.get('type') == 'file' and metadata.get('path') == manifest_path
            and metadata.get('encoding') == 'base64' and oid(metadata.get('sha')),
            'development-alignment-manifest-unavailable')
    try:
        raw = base64.b64decode(''.join(metadata['content'].split()), validate=True)
        manifest = verify_manifest_document(raw, number)
    except (KeyError, TypeError, ValueError, RouteUnavailable) as exc:
        raise Hold('development-alignment-manifest-invalid') from exc

    bases = manifest['bases']
    require(manifest['source_branch'] == pr['head']['ref'] and manifest['parent'] == base
            and bases['development'] == base, 'development-alignment-source-or-base-mismatch')
    reviewed = manifest['reviewed_head']
    reviewed_commit = get(f'git/commits/{reviewed}')
    require(reviewed_commit.get('sha') == reviewed
            and [item.get('sha') for item in reviewed_commit.get('parents', [])] == [base]
            and (reviewed_commit.get('tree') or {}).get('sha') == manifest['reviewed_tree'],
            'development-alignment-reviewed-commit-mismatch')
    parents = [entry.get('sha') for entry in head_commit.get('parents', [])]
    require(len(parents) == 1 and oid(parents[0]), 'development-alignment-receipt-parent-mismatch')
    delta = get(f'compare/{reviewed}...{head}?per_page=1')
    files = delta.get('files')
    require(delta.get('status') == 'ahead'
            and (delta.get('merge_base_commit') or {}).get('sha') == reviewed
            and isinstance(files, list) and len(files) == 2
            and {item.get('filename') for item in files} == {manifest_path, versioned_receipt_path(parents[0])}
            and all(item.get('status') == 'added' for item in files)
            and any(item.get('filename') == manifest_path and item.get('sha') == metadata['sha'] for item in files),
            'development-alignment-head-differs-from-reviewed-tree')

    targets = (bases['main'], bases['staging'])
    require(all(is_ancestor(get, target, head) for target in targets)
            and any(not is_ancestor(get, target, base) for target in targets),
            'development-alignment-adds-no-protected-ancestry')


def development_integration_tree(get, pr, revision, head_commit, reason):
    """Validate the ordinary squash or a signed, owner-merged ancestry alignment."""
    base, head = pr['base'].get('sha'), pr['head'].get('sha')
    integrated = get(f'git/commits/{revision}')
    signature = integrated.get('verification') or {}
    tree = (integrated.get('tree') or {}).get('sha')
    parents = [item.get('sha') for item in integrated.get('parents', [])]
    require(all(oid(value) for value in (base, head, tree)) and base != head
            and integrated.get('sha') == revision and signature.get('verified') is True
            and signature.get('reason') == 'valid' and (head_commit.get('tree') or {}).get('sha') == tree, reason)

    if parents != [base]:
        require(parents == [base, head] and (pr.get('merged_by') or {}).get('id') == OWNER_ID, reason)
        verify_alignment_merge(get, pr, head_commit)
    return tree


def fingerprint(plan):
    return hashlib.sha256(json.dumps(plan, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def before_merge(check, merged_at):
    value = check.get('completed_at')
    if not isinstance(value, str) or not isinstance(merged_at, str):
        return False
    try:
        return datetime.fromisoformat(value) <= datetime.fromisoformat(merged_at)
    except (ValueError, TypeError):
        return False


def verify_jenkins_status(get, head, merged_at):
    statuses = get(f'commits/{head}/statuses?per_page=100')
    require(len(statuses) < 100, 'incomplete-jenkins-status-list')
    status = next((entry for entry in statuses if entry.get('context') == JENKINS_CONTEXT), {})
    require(type(status.get('id')) is int and status['id'] > 0
            and (status.get('creator') or {}).get('login') == JENKINS_ISSUER
            and status.get('state') == 'success'
            and before_merge({'completed_at': status.get('created_at')}, merged_at),
            'jenkins-missing-trusted-pre-merge-success')
    return status['id']


def receipt_binding(check, tree, tree_entries):
    """Read the receipt reference published by the GATE; never infer one.

    The check's external_id is the SHA-256 of the exact receipt bytes. The
    check text must repeat that hash, the canonical EVD reference, the
    full head tree, the reviewed tree (head tree minus the evidence path,
    which a self-referential in-tree receipt cannot bind to) and the reviewed
    parent commit the receipt binds to. Any absence is a Hold, never a draft.
    """
    external_id = check.get('external_id')
    text = (check.get('output') or {}).get('text')
    if not isinstance(external_id, str) or re.fullmatch(r'[a-f0-9]{64}', external_id) is None:
        return None
    if not isinstance(text, str):
        return None
    schemas = RECEIPT_SCHEMA.findall(text)
    if len(schemas) > 1:
        return None
    schema = schemas[0] if schemas else SCHEMA
    if schema not in (SCHEMA, GIT_TREE_SCHEMA):
        return None
    if schema == GIT_TREE_SCHEMA and git_tree_sha(tree_entries, schema=schema) != tree:
        return None
    reviewed = reviewed_tree_sha(tree_entries, schema=schema)
    sha = RECEIPT_SHA.search(text)
    ref = RECEIPT_REF.search(text)
    bound = TARGET_TREE.search(text)
    head = HEAD_TREE.search(text)
    commit = TARGET_COMMIT.search(text)
    if sha is None or ref is None or bound is None or head is None or commit is None:
        return None
    if (sha.group(1) != external_id or head.group(1) != tree
            or bound.group(1) != reviewed):
        return None
    path = ref.group(1)
    if not canonical_evidence_ref(path, schema):
        return None
    return dict(external_id=external_id, receipt_ref=path,
                target_tree_sha=bound.group(1), head_tree_sha=head.group(1),
                target_commit_sha=commit.group(1))


def staging_route(get, development, staging, tree, repository=None):
    repo = Repository('.') if repository is None else repository
    try:
        repo.check_inputs({'development': development, 'staging': staging})
        require(repo.require_oid('rev-parse', f'{development}^{{tree}}') == tree,
                'staging-source-tree-mismatch')
        try:
            repo.merge('development-to-staging', staging, development)
        except RouteConflict as exc:
            raise StagingRouteHold(development, staging, tree,
                                   repo.phases[-1]['conflict_paths']) from exc
        result = repo.phases[-1]
        require(result['source_tree_matches'] and not result['no_op'],
                'ordinary-staging-route-changes-reviewed-tree-or-is-no-op')
        return dict(source='development', head=development, route='ordinary')
    except (PreflightError, OSError, subprocess.SubprocessError) as exc:
        raise Hold('staging-route-verification-unavailable') from exc


def plan_draft(get, number, check_name, app_id, route=staging_route):
    require(type(number) is int and 0 < number < 10**10 and type(app_id) is int and app_id > 0
            and isinstance(check_name, str) and 0 < len(check_name) <= 100,
            'trusted-ansible-binding-not-configured')
    pr = get(f'pulls/{number}')
    src, dest = pr.get('head') or {}, pr.get('base') or {}
    require(pr.get('number') == number and pr.get('merged') is True and pr.get('state') == 'closed'
            and dest.get('ref') == 'development'
            and all(local_repo(side.get('repo')) for side in (src, dest))
            and SOURCE.fullmatch(src.get('ref', '')),
            'not-an-integrated-fix-to-development')
    head = src.get('sha')
    dev = get('git/ref/heads/development')['object']['sha']
    stage = get('git/ref/heads/staging')['object']['sha']
    require(all(oid(x) for x in (head, dev, stage)) and pr.get('merge_commit_sha') == dev,
            'not-the-latest-development-integration')
    head_commit = get(f'git/commits/{head}')
    tree = development_integration_tree(get, pr, dev, head_commit,
                                        'development-integration-not-verified')
    parent = dest['sha']
    # The receipt commit is a child of the reviewed commit; the GATE binds to
    # that single parent. Read it from the API commit, never from the check.
    head_parents = [p.get('sha') for p in (head_commit.get('parents') or [])
                    if isinstance(p, dict)]
    require(len(head_parents) == 1 and oid(head_parents[0]),
            'ansible-head-parent-not-single')
    rules = get('rules/branches/development')
    strict_checks = {(check.get('context'), check.get('integration_id'))
                     for rule in rules if rule.get('type') == 'required_status_checks'
                     and rule['parameters'].get('strict_required_status_checks_policy') is True
                     for check in rule['parameters'].get('required_status_checks', [])}
    require((check_name, app_id) in strict_checks, 'ansible-not-required-by-github')
    require((JENKINS_CONTEXT, JENKINS_APP_ID) in strict_checks, 'jenkins-not-required-by-github')
    jenkins_status = verify_jenkins_status(get, head, pr.get('merged_at'))
    query = urlencode(dict(check_name=check_name, filter='latest', per_page=100))
    checks = get(f'commits/{head}/check-runs?{query}')
    require(checks.get('total_count', 100) < 100, 'incomplete-check-list')
    trusted = [c for c in checks.get('check_runs', [])
               if c.get('name') == check_name and (c.get('app') or {}).get('id') == app_id
               and c.get('head_sha') == head]
    require(len(trusted) == 1, 'missing-or-ambiguous-ansible-check')
    check = trusted[0]
    require(type(check.get('id')) is int and check['id'] > 0 and check.get('status') == 'completed'
            and before_merge(check, pr.get('merged_at'))
            and (check.get('output') or {}).get('summary') == f'pr={number};base={parent};head={head}',
            'ansible-check-not-bound-to-the-integrated-fix')
    if check.get('conclusion') in ('failure', 'timed_out'):
        raise Correct(f'fix/ansible-retry-pr-{number} → development')
    require(check.get('conclusion') == 'success', 'ansible-did-not-succeed')
    # A green alone is no longer enough: the GATE must have bound a real,
    # verified receipt to this exact reviewed tree. Absence holds the draft.
    tree_response = get(f'git/trees/{tree}')
    tree_entries = tree_response.get('tree')
    require(isinstance(tree_entries, list) and tree_response.get('truncated') is not True,
            'ansible-head-tree-unreadable')
    receipt = receipt_binding(check, tree, tree_entries)
    require(receipt is not None, 'ansible-receipt-not-bound')
    require(receipt['target_commit_sha'] == head_parents[0],
            'ansible-receipt-not-bound-to-reviewed-parent')
    require(get(f'git/commits/{stage}')['tree']['sha'] != tree, 'nothing-new-for-staging')
    selection = route(get, dev, stage, tree)
    require(selection.get('source') == 'development' and selection.get('head') == dev,
            'unsupported-staging-source')
    require(get('git/ref/heads/development')['object']['sha'] == dev
            and get('git/ref/heads/staging')['object']['sha'] == stage, 'staging-route-refs-moved')
    require(get(OPEN_DRAFTS) == [], 'staging-pr-already-open')
    return dict(pr=number, head=head, development=dev, staging=stage,
                jenkins_status=jenkins_status, ansible_check=check['id'], ansible_receipt=receipt['external_id'],
                ansible_receipt_ref=receipt['receipt_ref'],
                ansible_receipt_tree=receipt['target_tree_sha'],
                ansible_receipt_head_tree=receipt['head_tree_sha'],
                ansible_receipt_commit=receipt['target_commit_sha'], selection=selection)


def create_once(get, post, number, check_name, app_id, expected, route=staging_route):
    plan = plan_draft(get, number, check_name, app_id, route)
    require(fingerprint(plan) == expected, 'draft-plan-changed')
    selection = plan['selection']
    require(get(f"git/ref/heads/{selection['source']}")['object']['sha'] == selection['head']
            and get('git/ref/heads/staging')['object']['sha'] == plan['staging'],
            'staging-route-refs-moved')
    new = post('pulls', {
        'title': 'Review development for promotion to staging',
        'head': selection['source'],
        'base': 'staging',
        'draft': True,
        'body': (
            f"Development `{plan['development']}` has a verified Ansible validation "
            f"receipt for tree `{plan['ansible_receipt_tree']}` accepted by check "
            f"`{plan['ansible_check']}` (receipt `{plan['ansible_receipt']}`). "
            f"Candidate `{selection['head']}` uses the `{selection['route']}` route.\n\n"
            "Review the current diff and applicable checks. A human marks it ready and "
            "merges with both parents only when the review passes. A confirmed failure "
            "returns through a new `fix/*` branch into `development`. "
            "This draft does not authorize a staging or main merge."
        ),
    })
    src, dest = new.get('head') or {}, new.get('base') or {}
    require(new.get('draft') is True and all(local_repo(s.get('repo')) for s in (src, dest))
            and src.get('ref') == selection['source'] and dest.get('ref') == 'staging'
            and src.get('sha') == selection['head'] and dest.get('sha') == plan['staging'],
            'draft-response-moved-review-required')
    return new['number']


def api(method, path, body=None, *, token=None):
    args = ['gh', 'api', '--hostname', 'github.com', '--method', method, f'repos/{REPO}/{path}']
    if body is not None:
        args.extend(('--input', '-'))
    env = dict(os.environ)
    env.pop('MAIN_DRAFT_TOKEN', None)
    env.pop('STAGING_DRAFT_TOKEN', None)
    if token is not None:
        env['GH_TOKEN'] = token
    return json.loads(subprocess.check_output(args, input=json.dumps(body).encode() if body else None,
                                              timeout=30, env=env))


def run():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--create-plan')
    args = parser.parse_args()
    try:
        require(os.environ.get('GITHUB_REPOSITORY') == REPO, 'wrong-workflow-repository')
        event = json.loads(Path(os.environ['GITHUB_EVENT_PATH']).read_bytes())
        kind = os.environ.get('GITHUB_EVENT_NAME')
        if kind == 'workflow_run':
            # CI-004 corrective: the privileged draft job runs on `workflow_run`
            # from the protected default branch. The PR number is supplied ONLY
            # by the trusted resolver in that workflow (INTEGRATED_PR); none of
            # the untrusted triggering run's outputs are consumed here.
            # plan_draft() below re-validates the entire PR through the
            # read-only API before any draft is planned or created.
            wr = event.get('workflow_run') or {}
            require(wr.get('event') == 'pull_request'
                    and (wr.get('head_repository') or {}).get('id') == REPO_ID,
                    'ignored-event')
            value = os.environ.get('INTEGRATED_PR', '')
            require(isinstance(value, str) and re.fullmatch(r'[1-9][0-9]{0,9}', value),
                    'invalid-pr-number')
            number = int(value)
        else:
            # Owner-triggered path, retained unchanged. The dormant
            # pull_request_target branch was REMOVED: no workflow in this
            # repository uses it after CI-004 and it must never be re-enabled
            # for a credential-minting job.
            require(kind == 'workflow_dispatch' and os.environ.get('GITHUB_REF') == 'refs/heads/main',
                    'ignored-event')
            value = event.get('inputs', {}).get('integrated_pr', '')
            require(isinstance(value, str) and re.fullmatch(r'[1-9][0-9]{0,9}', value),
                    'invalid-pr-number')
            number = int(value)
        raw_app = os.environ.get('ANSIBLE_APP_ID', '')
        require(re.fullmatch(r'[1-9][0-9]{0,9}', raw_app), 'trusted-ansible-binding-not-configured')
        check = os.environ.get('ANSIBLE_CHECK_NAME', '')
        get = lambda path: api('GET', path)
        if args.create_plan is None:
            plan = plan_draft(get, number, check, int(raw_app), staging_route)
            with Path(os.environ['GITHUB_OUTPUT']).open('a', encoding='utf-8') as f:
                f.write(f'plan={fingerprint(plan)}\n')
            print(json.dumps(dict(plan, result='human-staging-draft-preflight')))
        else:
            token = os.environ.get('STAGING_DRAFT_TOKEN')
            require(os.environ.get('CREATE_STAGING_DRAFTS') == 'true' and bool(token)
                    and re.fullmatch(r'[a-f0-9]{64}', args.create_plan), 'draft-creation-disabled')

            def post(path, body):
                return api('POST', path, body, token=token)

            draft = create_once(get, post, number, check, int(raw_app), args.create_plan, staging_route)
            print(json.dumps(dict(result='draft-created-awaiting-human-review', pull_request=draft)))
    except Correct as exc:
        print(json.dumps({'result': 'new-fix-required', 'route': str(exc)}))
        return 1
    except Hold as exc:
        details = exc.details if isinstance(exc, StagingRouteHold) else {}
        print(json.dumps({'result': 'held', 'reason': str(exc), **details}))
        return 2 if args.create_plan is not None else 0
    return 0


if __name__ == '__main__':
    raise SystemExit(run())
