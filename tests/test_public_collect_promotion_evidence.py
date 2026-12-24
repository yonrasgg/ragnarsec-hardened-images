"""Authenticated HTTP response fixtures; no live runtime or merge acceptance."""
import base64
import hashlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
from urllib.error import HTTPError

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import collect_promotion_evidence as collector

HEAD, BASE = 'a' * 40, 'b' * 40
ORIGIN = 'https://jenkins.example.test'
JOB = '/job/images/job/PR-12/'
BUILD = JOB + '4/'
PREFIX = BUILD + 'artifact/ci-summary/'


def encoded(data):
    return json.dumps(data, sort_keys=True).encode()


class FixtureHTTP:
    def __init__(self, data):
        self.data = data
        self.requests = []

    def open(self, request, timeout):
        self.requests.append(request)
        if request.full_url not in self.data:
            raise AssertionError('unexpected HTTP request: ' + request.full_url)
        value = self.data[request.full_url]
        if isinstance(value, list) and value and callable(value[0]):
            value = value.pop(0)()
        return io.BytesIO(value if isinstance(value, bytes) else encoded(value))


class Collector(unittest.TestCase):
    def setUp(self):
        self.config = {'policy_sha': BASE, 'jenkins_job': 'images', 'jenkins_origin': ORIGIN}
        identity = {'id': collector.REPO_ID, 'full_name': collector.REPO}
        self.pr = {'number': 12, 'state': 'open', 'merged': False, 'draft': False,
                   'head': {'sha': HEAD, 'ref': 'staging', 'repo': identity},
                   'base': {'sha': BASE, 'ref': 'main', 'repo': identity}}
        self.status = {'id': 7, 'context': collector.CONTEXT, 'state': 'success',
                       'creator': {'login': collector.ISSUER, 'type': 'Bot'},
                       'target_url': ORIGIN + BUILD}
        raw = b'FROM scratch\n'
        oid = hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()
        self.github_data = {}
        def gh(path, value):
            self.github_data['https://api.github.com' + collector.gh_path(path)] = value
        gh('pulls/12', self.pr)
        gh('git/ref/heads/staging', {'object': {'sha': HEAD}})
        gh('git/ref/heads/main', {'object': {'sha': BASE}})
        gh('pulls/12/files?per_page=100&page=1', [{'filename': 'base-min/Dockerfile'}])
        gh(f'git/trees/{HEAD}?recursive=1', {'truncated': False, 'tree': [
            {'path': 'base-min/Dockerfile', 'type': 'blob', 'mode': '100644', 'sha': oid}]})
        gh('git/blobs/' + oid, {'encoding': 'base64', 'sha': oid,
                               'content': base64.b64encode(raw).decode()})
        gh(f'commits/{HEAD}/statuses?per_page=100&page=1', [self.status])
        self.context = dict(kind='jenkins-plan-inputs', schema_version=1, pull_request=12,
                            head_sha=HEAD, base_sha=BASE, target='main', build_number=4,
                            image='ragnarsec-base-min', publish_requested=False)
        self.summary = dict(commit=HEAD, target='main', images=['ragnarsec-base-min'],
                            platforms=['linux/amd64', 'linux/arm64'], receipts=2,
                            all_sbom_hashes_ok=True, rows=[
                                dict(image='ragnarsec-base-min', platform=p, image_id='sha256:' + 'c' * 64,
                                     sbom='ragnarsec-base-min.' + p.split('/')[1] + '.cdx.json',
                                     sbom_hash_ok=True, sbom_sha256='d' * 64)
                                for p in ('linux/amd64', 'linux/arm64')])
        self.latest = {'lastBuild': {'number': 4}, 'queueItem': None}
        self.build = {'number': 4, 'building': False, 'result': 'SUCCESS', 'artifacts': [],
                      'actions': [{'lastBuiltRevision': {'SHA1': HEAD}}, {'parameters': [
                          {'name': 'PUBLISH', 'value': False},
                          {'name': 'NATIVE_ARM64', 'value': False},
                          {'name': 'PLATFORMS', 'value': 'linux/amd64,linux/arm64'}]}]}
        self.jenkins_data = {ORIGIN + JOB + 'api/json?tree=lastBuild[number],queueItem[id]': self.latest,
                             ORIGIN + BUILD + 'api/json': self.build,
                             ORIGIN + PREFIX + 'validation-context.json': self.context,
                             ORIGIN + PREFIX + 'summary.json': self.summary}
        self.github = collector.ReadClient('https://api.github.com', 'Bearer fixture-gh-token')
        self.github.opener = FixtureHTTP(self.github_data)
        self.jenkins = collector.ReadClient(ORIGIN, 'Basic fixture-jenkins-token')
        self.jenkins.opener = FixtureHTTP(self.jenkins_data)

    def run_collector(self):
        return collector.collect(self.github, self.jenkins, 12, self.config)

    def test_observations_do_not_invent_controller_or_scan_attestation(self):
        result = self.run_collector()
        self.assertEqual(result['exit_code'], 0)
        self.assertEqual(result['result'], 'observations-collected')
        self.assertFalse(result['ready'])
        self.assertFalse(result['merge_authorized'])
        self.assertEqual(result['decision']['reason'], 'unverified-control-checks')
        self.assertIn('controller-enforced-policy-attestation', result['missing_evidence'])
        self.assertIn('archived-original-receipts-and-sbom', result['missing_evidence'])
        self.assertNotIn('fixture-', json.dumps(result))
        for client in (self.github, self.jenkins):
            self.assertTrue(all(request.method == 'GET' for request in client.opener.requests))

    def test_drift_and_cross_repository_inputs_fail_closed(self):
        for mutate, reason in (
            (lambda: self.pr['head']['repo'].update(id=1), 'same-repository'),
            (lambda: self.pr['base'].update(ref='development'), 'unsupported'),
            (lambda: self.context.update(base_sha='c' * 40), 'context-mismatch'),
            (lambda: self.config.update(policy_sha='c' * 40), 'policy-moved'),
        ):
            with self.subTest(reason=reason):
                self.setUp()
                mutate()
                with self.assertRaisesRegex(Exception, reason):
                    self.run_collector()

    def test_status_url_is_never_followed(self):
        for url in ('file:///tmp/success.json', 'https://evil.example/build/4/',
                    ORIGIN + JOB + '3/', 'http://127.0.0.1:8080' + BUILD):
            with self.subTest(url=url):
                self.status['target_url'] = url
                with self.assertRaisesRegex(collector.Hold, 'latest-build'):
                    self.run_collector()
                self.assertFalse(any(r.full_url == url for r in self.jenkins.opener.requests))

    def test_failed_pending_or_queued_replacement_cannot_reuse_success(self):
        for mutate in (lambda: self.build.update(result='FAILURE'),
                       lambda: self.build.update(building=True),
                       lambda: self.latest.update(queueItem={'id': 5}),
                       lambda: self.status.update(state='pending')):
            self.setUp()
            mutate()
            with self.assertRaises(collector.Hold):
                self.run_collector()

    def test_native_summary_missing_platform_or_context_image_is_rejected(self):
        self.summary['rows'].pop()
        with self.assertRaisesRegex(collector.Hold, 'incomplete-native-summary'):
            self.run_collector()
        self.setUp()
        self.context['image'] = 'ragnarsec-other'
        with self.assertRaisesRegex(collector.Hold, 'incomplete-image-selection'):
            self.run_collector()

    def test_publish_true_and_synthetic_checkout_rejected(self):
        self.build['actions'][1]['parameters'][0]['value'] = True
        with self.assertRaisesRegex(collector.Hold, 'parameters-mismatch'):
            self.run_collector()
        self.setUp()
        self.build['actions'][0]['lastBuiltRevision']['SHA1'] = 'c' * 40
        with self.assertRaisesRegex(collector.Hold, 'checkout-mismatch'):
            self.run_collector()

    def test_first_build_cannot_infer_missing_parameters_from_mutable_job_defaults(self):
        self.build['actions'].pop()
        with self.assertRaisesRegex(collector.Hold, 'missing-effective-build-parameters'):
            self.run_collector()

    def test_first_build_uses_archived_effective_parameters_as_observation_only(self):
        self.build['actions'].pop()
        self.context['effective_parameters'] = dict(IMAGE='', PLATFORMS='linux/arm64, linux/amd64',
                                                    NATIVE_ARM64=False, PUBLISH=False)
        self.add_originals()
        result = self.run_collector()
        self.assertEqual(result['parameter_source'], 'archived-validation-context')
        self.assertFalse(result['ready'])
        self.assertIn('controller-enforced-policy-attestation', result['missing_evidence'])

    def test_effective_parameters_must_agree_with_build_action(self):
        self.context['effective_parameters'] = dict(IMAGE='', PLATFORMS='linux/amd64,linux/arm64',
                                                    NATIVE_ARM64=False, PUBLISH=False)
        self.build['actions'][1]['parameters'][1]['value'] = True
        with self.assertRaisesRegex(collector.Hold, 'effective-parameters-disagree'):
            self.run_collector()

    def test_ref_move_during_collection_is_rejected(self):
        key = 'https://api.github.com' + collector.gh_path('git/ref/heads/main')
        self.github_data[key] = [lambda: {'object': {'sha': BASE}},
                                 lambda: {'object': {'sha': 'c' * 40}}]
        with self.assertRaisesRegex(collector.Hold, 'source-or-target-moved'):
            self.run_collector()

    def test_replacement_during_collection_is_rejected(self):
        key = ORIGIN + JOB + 'api/json?tree=lastBuild[number],queueItem[id]'
        self.jenkins_data[key] = [lambda: self.latest,
                                  lambda: {'lastBuild': {'number': 5}, 'queueItem': None}]
        with self.assertRaisesRegex(collector.Hold, 'replacement-build-observed'):
            self.run_collector()

    def test_untrusted_status_issuer_and_duplicate_receipt_are_rejected(self):
        self.status['creator']['login'] = 'another-bot'
        with self.assertRaisesRegex(collector.Hold, 'latest-jenkins-status-not-success'):
            self.run_collector()
        self.setUp()
        self.summary['rows'][1] = dict(self.summary['rows'][0])
        with self.assertRaisesRegex(collector.Hold, 'incomplete-native-summary'):
            self.run_collector()

    def add_originals(self):
        live = collector.binding(self.github, 12, BASE)
        plan = collector.compute_plan(self.github, live)
        archived_plan = dict(plan, head_sha=HEAD, base_sha=BASE, schema_version=1,
                             kind='image-validation-plan', platforms=['linux/amd64', 'linux/arm64'])
        receipts = []
        data = {'validation-plan.json': encoded(archived_plan)}
        for row in self.summary['rows']:
            sbom = encoded({'bomFormat': 'CycloneDX', 'components': [], 'platform': row['platform']})
            row['sbom_sha256'] = hashlib.sha256(sbom).hexdigest()
            data[row['sbom']] = sbom
            receipts.append(dict(name=row['image'], platform=row['platform'], id=row['image_id'],
                                 ref=collector.image_ci.REGISTRY + row['image'] + ':sha-' + HEAD
                                 + '-4-' + row['platform'].split('/')[1],
                                 sbom=row['sbom'], sbom_sha256=row['sbom_sha256']))
        self.summary.update(complete_plan=True, head_sha=HEAD, base_sha=BASE, tag='sha-' + HEAD + '-4',
                            plan_sha256=hashlib.sha256(data['validation-plan.json']).hexdigest(),
                            context_sha256=hashlib.sha256(encoded(self.context)).hexdigest())
        data.update({'validated.json': encoded(receipts), 'summary.json': encoded(self.summary),
                     'validation-context.json': encoded(self.context)})
        data['SHA256SUMS'] = ''.join(hashlib.sha256(raw).hexdigest() + '  ' + name + '\n'
                                     for name, raw in sorted(data.items())).encode()
        self.build['artifacts'] = [{'relativePath': 'ci-summary/' + name} for name in data]
        self.jenkins_data.update({ORIGIN + PREFIX + name: raw for name, raw in data.items()})
        return data

    def test_original_bytes_and_complete_coverage_verified_without_inventing_trust(self):
        data = self.add_originals()
        result = self.run_collector()
        self.assertNotIn('archived-original-receipts-and-sbom', result['missing_evidence'])
        self.assertEqual(result['artifact_sha256']['validated.json'],
                         hashlib.sha256(data['validated.json']).hexdigest())
        self.assertFalse(result['ready'])

    def test_tampered_original_sbom_rejected(self):
        self.add_originals()
        self.jenkins_data[ORIGIN + PREFIX + self.summary['rows'][0]['sbom']] = b'changed'
        with self.assertRaisesRegex(collector.Hold, 'artifact-hash-mismatch'):
            self.run_collector()

    def test_rehashed_wrong_original_ref_still_fails_binding(self):
        data = self.add_originals()
        rows = json.loads(data['validated.json'])
        rows[0]['ref'] = 'ghcr.io/yonrasgg/ragnarsec-base-min:old-amd64'
        data['validated.json'] = encoded(rows)
        data['SHA256SUMS'] = ''.join(hashlib.sha256(raw).hexdigest() + '  ' + name + '\n'
                                     for name, raw in sorted(data.items()) if name != 'SHA256SUMS').encode()
        self.jenkins_data.update({ORIGIN + PREFIX + name: raw for name, raw in data.items()})
        with self.assertRaisesRegex(collector.Hold, 'original-image-ref-mismatch'):
            self.run_collector()

    def test_rehashed_summary_cannot_relabel_original_sbom(self):
        data = self.add_originals()
        self.summary['rows'][0]['sbom'] = 'not-the-original.cdx.json'
        data['summary.json'] = encoded(self.summary)
        data['SHA256SUMS'] = ''.join(hashlib.sha256(raw).hexdigest() + '  ' + name + '\n'
                                     for name, raw in sorted(data.items()) if name != 'SHA256SUMS').encode()
        self.jenkins_data.update({ORIGIN + PREFIX + name: raw for name, raw in data.items()})
        with self.assertRaisesRegex(collector.Hold, 'noncanonical-original-sbom'):
            self.run_collector()

    def test_effective_explicit_image_is_rechecked_by_protected_planner(self):
        self.build['actions'][1]['parameters'].append({'name': 'IMAGE', 'value': 'ragnarsec-base-min'})
        result = self.run_collector()
        self.assertEqual(result['plan']['reason'], 'explicit')
        self.assertFalse(result['ready'])
        self.build['actions'][1]['parameters'][-1]['value'] = 'ragnarsec-unknown'
        with self.assertRaisesRegex(ValueError, 'unknown-image'):
            self.run_collector()


class Transport(unittest.TestCase):
    def test_redirects_and_external_paths_are_rejected(self):
        client = collector.ReadClient('https://example.test', 'Bearer secret')
        with patch.object(client.opener, 'open', side_effect=HTTPError(
                'https://example.test/x', 302, 'secret should not escape', {}, None)):
            with self.assertRaisesRegex(collector.Hold, '^api-http-302$'):
                client.raw('/x')
        for path in ('//evil.test', 'file:///tmp/x', '/../x', '/x\nheader'):
            with self.assertRaisesRegex(collector.Hold, 'invalid-api-path'):
                client.raw(path)

    def test_retry_count_is_bounded_and_error_body_not_exposed(self):
        client = collector.ReadClient('https://example.test', 'Bearer secret')
        with patch.object(client.opener, 'open', side_effect=HTTPError(
                'https://example.test/x', 503, 'secret', {}, None)) as opened, \
                patch.object(collector.time, 'sleep'):
            with self.assertRaisesRegex(collector.Hold, '^api-http-503$'):
                client.raw('/x')
        self.assertEqual(opened.call_count, 3)

    def test_private_custody_rejects_symlinks_and_public_permissions(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / 'token'
            path.write_text('not-a-real-token')
            path.chmod(0o600)
            self.assertEqual(collector.private_bytes(str(path)), b'not-a-real-token')
            path.chmod(0o644)
            with self.assertRaisesRegex(collector.Hold, 'unsafe-custody-file'):
                collector.private_bytes(str(path))
            link = Path(temp) / 'link'
            link.symlink_to(path)
            with self.assertRaises(OSError):
                collector.private_bytes(str(link))


if __name__ == '__main__':
    unittest.main()
