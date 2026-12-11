"""Read authenticated promotion observations; never schedule, emit or merge.

Run from protected policy with a protected configuration file. The only candidate
input is the PR number. Artifact URLs are constructed, never taken from PR text.
The current multibranch artifacts do not attest controller-enforced execution;
therefore even complete observations remain non-authorizing. This is an explicit
trust boundary, not a substitute check for the missing controller attestation.
"""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import ssl
import stat
import tempfile
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, HTTPSHandler, Request, build_opener

import image_ci
import promotion_evidence
from promotion_candidate import REPO, REPO_ID, event_inputs
from jenkins_promotion_route import RouteUnavailable
from select_image import plan as image_plan

OID = re.compile(r'[a-f0-9]{40}')
HASH = re.compile(r'[a-f0-9]{64}')
RECIPE = re.compile(r'(?:[a-zA-Z0-9_-]+|plane/[a-zA-Z0-9_-]+)/Dockerfile')
CONTEXT = 'continuous-integration/jenkins/pr-head'
ISSUER = 'ragnarsec-jenkins-ci[bot]'
LIMIT = 16 * 1024 * 1024


class Hold(Exception):
    """Sanitized reason, never HTTP bodies, headers or credentials."""


def require(value, reason):
    if not value:
        raise Hold(reason)


def private_bytes(path):
    """Use a private regular file belonging to this service identity, no symlink."""
    require(isinstance(path, str) and Path(path).is_absolute(), 'invalid-custody-path')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid()
                and stat.S_IMODE(info.st_mode) in (0o400, 0o600), 'unsafe-custody-file')
        data = stream.read(LIMIT + 1)
        require(len(data) <= LIMIT, 'oversized-custody-file')
        return data


def read_config(path):
    config = json.loads(private_bytes(path))
    keys = {'jenkins_origin', 'jenkins_job', 'jenkins_user', 'jenkins_token_file',
            'github_token_file', 'ca_file', 'policy_sha'}
    require(isinstance(config, dict) and set(config) == keys, 'invalid-protected-config')
    origin = urlsplit(config['jenkins_origin'])
    require(origin.scheme == 'https' and origin.hostname and origin.path in ('', '/')
            and not origin.username and not origin.password and not origin.query
            and not origin.fragment, 'invalid-jenkins-origin')
    require(re.fullmatch(r'[A-Za-z0-9_-]+', config['jenkins_job'])
            and re.fullmatch(r'[A-Za-z0-9_.@-]+', config['jenkins_user'])
            and OID.fullmatch(config['policy_sha']), 'invalid-protected-config')
    require(Path(config['ca_file']).is_absolute(), 'invalid-ca-path')
    config['jenkins_origin'] = config['jenkins_origin'].rstrip('/')
    return config


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class ReadClient:
    """GET only, fixed TLS origin, bounded response and two retry attempts."""
    def __init__(self, origin, authorization, *, ca_file=None):
        parsed = urlsplit(origin)
        require(parsed.scheme == 'https' and parsed.hostname and not parsed.username
                and not parsed.password and not parsed.query and not parsed.fragment
                and parsed.path in ('', '/'), 'invalid-api-origin')
        self.origin = origin.rstrip('/')
        self.authorization = authorization
        self.opener = build_opener(NoRedirect(), HTTPSHandler(
            context=ssl.create_default_context(cafile=ca_file)))

    def raw(self, path):
        require(isinstance(path, str) and path.startswith('/') and not path.startswith('//')
                and '\\' not in path and '..' not in path and '#' not in path
                and not any(ord(c) < 32 for c in path), 'invalid-api-path')
        request = Request(self.origin + path, method='GET', headers={
            'Authorization': self.authorization, 'Accept': 'application/json',
            'X-GitHub-Api-Version': '2022-11-28'})
        for attempt in range(3):
            try:
                with self.opener.open(request, timeout=20) as response:
                    result = response.read(LIMIT + 1)
                require(len(result) <= LIMIT, 'oversized-api-response')
                return result
            except HTTPError as exc:
                exc.close()
                if exc.code not in (429, 502, 503, 504) or attempt == 2:
                    raise Hold('api-http-' + str(exc.code)) from None
            except (URLError, TimeoutError):
                if attempt == 2:
                    raise Hold('api-unavailable') from None
            time.sleep(attempt + 1)

    def get(self, path):
        try:
            return json.loads(self.raw(path))
        except (ValueError, UnicodeError):
            raise Hold('invalid-api-json') from None


def gh_path(path):
    return '/repos/' + REPO + '/' + path


def pages(github, path):
    rows = []
    for page in range(1, 11):
        data = github.get(gh_path(path + ('&' if '?' in path else '?')
                                  + f'per_page=100&page={page}'))
        require(isinstance(data, list), 'invalid-api-list')
        rows.extend(data)
        if len(data) < 100:
            return rows
    raise Hold('incomplete-api-list')


def binding(github, number, policy_sha):
    pr = github.get(gh_path(f'pulls/{number}'))
    source, target, head, base = event_inputs({'pull_request': pr})
    require(pr.get('number') == number and pr.get('state') == 'open'
            and pr.get('merged') is False and target == 'main', 'unsupported-promotion')
    require(base == policy_sha, 'protected-policy-moved')
    for ref, sha in ((source, head), (target, base)):
        require(github.get(gh_path('git/ref/heads/' + ref))['object']['sha'] == sha,
                'source-or-target-moved')
    return dict(repository_id=REPO_ID, pull_request=number, head_sha=head,
                base_sha=base, candidate_sha=head, policy_sha=policy_sha,
                source_repo_id=REPO_ID, source=source, target=target,
                state='open', draft=pr['draft'])


def compute_plan(github, live, explicit=''):
    """Parse candidate recipes as data; execute only installed protected planner."""
    files = pages(github, f"pulls/{live['pull_request']}/files")
    paths = [item['filename'] for item in files]
    paths.extend(item['previous_filename'] for item in files if 'previous_filename' in item)
    tree = github.get(gh_path(f"git/trees/{live['head_sha']}?recursive=1"))
    require(tree.get('truncated') is False, 'incomplete-candidate-tree')
    recipes = [entry for entry in tree['tree'] if RECIPE.fullmatch(entry['path'])]
    require(0 < len(recipes) <= 100 and all(item['type'] == 'blob' and item['mode'] == '100644'
                                         for item in recipes), 'invalid-recipe-catalog')
    with tempfile.TemporaryDirectory(prefix='promotion-catalog-') as directory:
        root = Path(directory)
        for recipe in recipes:
            require(OID.fullmatch(recipe['sha']), 'invalid-recipe-blob')
            blob = github.get(gh_path('git/blobs/' + recipe['sha']))
            require(blob.get('encoding') == 'base64' and blob.get('sha') == recipe['sha'],
                    'invalid-recipe-blob')
            raw = base64.b64decode(blob['content'], validate=False)
            require(hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()
                    == recipe['sha'], 'recipe-blob-hash-mismatch')
            destination = root / recipe['path']
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(raw)
        original = image_ci.ROOT
        try:
            image_ci.ROOT = root
            catalog = image_ci.catalog()
        finally:
            image_ci.ROOT = original
        return image_plan(explicit, paths, catalog)


def latest_status(github, head):
    statuses = pages(github, f'commits/{head}/statuses')
    status = next((item for item in statuses if item.get('context') == CONTEXT), None)
    require(status and status.get('creator', {}).get('login') == ISSUER
            and status.get('creator', {}).get('type') == 'Bot'
            and status.get('state') == 'success', 'latest-jenkins-status-not-success')
    return status


def collect(github, jenkins, number, config):
    require(type(number) is int and number > 0, 'invalid-pr-number')
    live = binding(github, number, config['policy_sha'])
    status = latest_status(github, live['head_sha'])
    job = f"/job/{config['jenkins_job']}/job/PR-{number}/"
    latest = jenkins.get(job + 'api/json?tree=lastBuild[number],queueItem[id]')
    require(not latest.get('queueItem'), 'replacement-build-queued')
    run = (latest.get('lastBuild') or {}).get('number')
    require(type(run) is int and run > 0, 'missing-jenkins-build')
    build_path = job + str(run) + '/'
    build_url = config['jenkins_origin'] + build_path
    require(status.get('target_url') in (build_url, build_url + 'display/redirect'),
            'status-does-not-identify-latest-build')
    build = jenkins.get(build_path + 'api/json')
    require(build.get('number') == run and build.get('building') is False
            and build.get('result') == 'SUCCESS', 'latest-build-not-success')
    actions = build.get('actions', [])
    revisions = {action['lastBuiltRevision']['SHA1'] for action in actions
                 if action.get('lastBuiltRevision')}
    require(revisions == {live['head_sha']}, 'jenkins-checkout-mismatch')
    parameters = [p for action in actions for p in action.get('parameters', [])]
    require(len(parameters) == len({p['name'] for p in parameters}), 'duplicate-build-parameter')
    params = {p['name']: p['value'] for p in parameters}
    artifact_path = build_path + 'artifact/ci-summary/'
    context_raw = jenkins.raw(artifact_path + 'validation-context.json')
    summary_raw = jenkins.raw(artifact_path + 'summary.json')
    context, summary = json.loads(context_raw), json.loads(summary_raw)
    observed_params = context.get('effective_parameters')
    parameter_source = 'jenkins-build-parameters'
    if observed_params is not None:
        require(isinstance(observed_params, dict)
                and set(observed_params) == {'IMAGE', 'PLATFORMS', 'NATIVE_ARM64', 'PUBLISH'},
                'invalid-effective-parameters-context')
        require(isinstance(observed_params['IMAGE'], str)
                and isinstance(observed_params['PLATFORMS'], str)
                and observed_params['NATIVE_ARM64'] is False
                and observed_params['PUBLISH'] is False, 'build-parameters-mismatch')
        require(all(key not in params or params[key] == value
                    for key, value in observed_params.items()), 'effective-parameters-disagree')
        if not parameters:
            # This is an observed, archived build context, not mutable job defaults
            # or an assertion that the controller enforced these inputs.
            params = dict(observed_params)
            parameter_source = 'archived-validation-context'
    require({'PUBLISH', 'NATIVE_ARM64', 'PLATFORMS'}.issubset(params),
            'missing-effective-build-parameters')
    platforms = params.get('PLATFORMS')
    require(params.get('PUBLISH') is False and params.get('NATIVE_ARM64') is False
            and isinstance(platforms, str)
            and sorted(part.strip() for part in platforms.split(','))
                == list(promotion_evidence.PLATFORMS), 'build-parameters-mismatch')
    explicit = params.get('IMAGE', '')
    require(isinstance(explicit, str), 'invalid-image-parameter')
    if observed_params is not None:
        require(explicit == observed_params['IMAGE'], 'effective-parameters-disagree')
    # The effective selection is only an input to the protected planner. It
    # cannot omit changed recipes or their required dependencies.
    selected = compute_plan(github, live, explicit)
    require(context.get('kind') == 'jenkins-plan-inputs'
            and context.get('pull_request') == number and context.get('build_number') == run
            and context.get('head_sha') == live['head_sha']
            and context.get('base_sha') == live['base_sha'] and context.get('target') == 'main'
            and context.get('publish_requested') is False, 'validation-context-mismatch')
    context_images = ([context.get('image')] if context.get('schema_version') == 1
                      else context.get('images') if context.get('schema_version') == 2 else None)
    require(context_images == selected['selected_images'], 'incomplete-image-selection')
    require(summary.get('commit') == live['head_sha'] and summary.get('target') == 'main'
            and sorted(summary.get('images', [])) == sorted(selected['build_order'])
            and sorted(summary.get('platforms', [])) == list(promotion_evidence.PLATFORMS)
            and summary.get('all_sbom_hashes_ok') is True, 'validation-summary-mismatch')
    expected_pairs = {(image, platform) for image in selected['build_order']
                      for platform in promotion_evidence.PLATFORMS}
    rows = summary.get('rows', [])
    pairs = [(row.get('image'), row.get('platform')) for row in rows]
    require(len(pairs) == len(set(pairs)) and set(pairs) == expected_pairs
            and summary.get('receipts') == len(rows), 'incomplete-native-summary')
    require(all(row.get('sbom_hash_ok') is True and isinstance(row.get('sbom_sha256'), str)
                and HASH.fullmatch(row['sbom_sha256']) for row in rows), 'invalid-summary-sbom')
    artifacts = {entry['relativePath'] for entry in build.get('artifacts', [])}
    missing = ['controller-enforced-policy-attestation', 'enforcing-native-scan-attestation',
               'native-agent-and-rootless-attestation']
    hashes = {'validation-context.json': hashlib.sha256(context_raw).hexdigest(),
              'summary.json': hashlib.sha256(summary_raw).hexdigest()}
    original_paths = {'ci-summary/validated.json', 'ci-summary/validation-plan.json',
                      'ci-summary/SHA256SUMS'}
    if not original_paths.issubset(artifacts):
        missing.append('archived-original-receipts-and-sbom')
    else:
        suffix = params.get('IMAGE_TAG_SUFFIX', '')
        require(isinstance(suffix, str) and (not suffix or re.fullmatch(r'[A-Za-z0-9_.-]+', suffix)),
                'invalid-image-tag-suffix')
        tag = f"sha-{live['head_sha']}-{run}" + ('-' + suffix if suffix else '')
        hashes.update(verify_originals(jenkins, artifact_path, selected, context_raw,
                                       summary_raw, artifacts, live, tag))
    # These fields are observations, not an assertion that a candidate-controlled
    # Jenkinsfile executed the protected source/contract/secret checks.
    expected = {key: live[key] for key in ('repository_id', 'pull_request',
                                         *promotion_evidence.REVISION_FIELDS)}
    live_after = binding(github, number, config['policy_sha'])
    require(live_after == live, 'promotion-binding-moved')
    require(jenkins.get(job + 'api/json?tree=lastBuild[number],queueItem[id]') == latest,
            'replacement-build-observed')
    require(latest_status(github, live['head_sha']) == status, 'replacement-status-observed')
    decision = promotion_evidence.evaluate(expected, live_after,
        {name: [name] for name in selected['build_order']}, {}, [])
    return dict(result='observations-collected', exit_code=0, binding=expected,
                decision=decision, ready=False, merge_authorized=False,
                missing_evidence=missing, build_number=run, build_url=build_url,
                status_id=status['id'], parameter_source=parameter_source,
                plan=selected, artifact_sha256=hashes)


def verify_originals(jenkins, prefix, plan, context_raw, summary_raw, artifacts, live, tag):
    """Check archived original bytes; do not infer scan enforcement from them."""
    sums = jenkins.raw(prefix + 'SHA256SUMS').decode('utf-8')
    manifest = {}
    for line in sums.splitlines():
        match = re.fullmatch(r'([a-f0-9]{64})  ([A-Za-z0-9_.-]+)', line)
        require(match is not None and match[2] not in manifest, 'invalid-artifact-manifest')
        manifest[match[2]] = match[1]
    required = {'validation-plan.json', 'validation-context.json', 'summary.json', 'validated.json'}
    require(required.issubset(manifest), 'incomplete-artifact-manifest')
    data = {'validation-context.json': context_raw, 'summary.json': summary_raw}

    def verified(name):
        require(name in manifest and 'ci-summary/' + name in artifacts, 'missing-original-artifact')
        if name not in data:
            data[name] = jenkins.raw(prefix + name)
        require(hashlib.sha256(data[name]).hexdigest() == manifest[name], 'original-artifact-hash-mismatch')
        return data[name]

    for name in required:
        verified(name)
    observed = json.loads(data['validation-plan.json'])
    require(observed.get('schema_version') == 1 and observed.get('kind') == 'image-validation-plan'
            and observed.get('head_sha') == live['head_sha'] and observed.get('base_sha') == live['base_sha']
            and sorted(observed.get('platforms', [])) == list(promotion_evidence.PLATFORMS)
            and all(observed.get(key) == plan[key] for key in ('selected_images', 'build_order', 'build_plan')),
            'archived-plan-mismatch')
    receipts = json.loads(data['validated.json'])
    summary = json.loads(summary_raw)
    require(summary.get('complete_plan') is True and summary.get('tag') == tag
            and summary.get('head_sha') == live['head_sha'] and summary.get('base_sha') == live['base_sha']
            and summary.get('plan_sha256') == manifest['validation-plan.json']
            and summary.get('context_sha256') == manifest['validation-context.json'],
            'summary-original-binding-mismatch')
    expected = {(row['image'], row['platform']): row for row in summary['rows']}
    seen = set()
    for receipt in receipts:
        pair = receipt['name'], receipt['platform']
        require(pair in expected and pair not in seen, 'unexpected-original-receipt')
        seen.add(pair)
        row = expected[pair]
        require(receipt.get('ref') == image_ci.REGISTRY + receipt['name'] + ':' + tag
                + '-' + image_ci.ALLOWED_PLATFORMS[receipt['platform']], 'original-image-ref-mismatch')
        name = receipt['sbom']
        require(isinstance(name, str) and re.fullmatch(r'[A-Za-z0-9_.-]+\.cdx\.json', name),
                'invalid-sbom-artifact-name')
        require(name == row.get('sbom') == receipt['name'] + '.'
                + image_ci.ALLOWED_PLATFORMS[receipt['platform']] + '.cdx.json',
                'noncanonical-original-sbom')
        sbom = verified(name)
        require(hashlib.sha256(sbom).hexdigest() == receipt['sbom_sha256'] == row['sbom_sha256']
                and receipt['id'] == row['image_id'], 'original-sbom-mismatch')
    require(seen == set(expected), 'incomplete-original-receipts')
    return {name: hashlib.sha256(raw).hexdigest() for name, raw in data.items()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('pr', type=int)
    parser.add_argument('--config', required=True, help='private protected service configuration')
    args = parser.parse_args()
    try:
        config = read_config(args.config)
        gh_token = private_bytes(config['github_token_file']).decode().strip()
        token = private_bytes(config['jenkins_token_file']).decode().strip()
        require(gh_token and token and not any(c.isspace() for c in gh_token + token), 'invalid-api-credential')
        authorization = base64.b64encode((config['jenkins_user'] + ':' + token).encode()).decode()
        github = ReadClient('https://api.github.com', 'Bearer ' + gh_token)
        jenkins = ReadClient(config['jenkins_origin'], 'Basic ' + authorization, ca_file=config['ca_file'])
        result = collect(github, jenkins, args.pr, config)
    except (Hold, RouteUnavailable) as exc:
        result = dict(result='hold', reason=str(exc), exit_code=2, ready=False, merge_authorized=False)
    except (OSError, ValueError, TypeError, KeyError):
        result = dict(result='hold', reason='invalid-or-unavailable-input', exit_code=2,
                      ready=False, merge_authorized=False)
    print(json.dumps(result, sort_keys=True))
    return result['exit_code']


if __name__ == '__main__':
    raise SystemExit(main())
