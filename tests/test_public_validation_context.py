"""The promotion collector must be able to identify the actual Jenkins inputs."""
from contextlib import redirect_stderr
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import validation_context as ctx


class ValidationContext(unittest.TestCase):
    def setUp(self):
        self.inputs = dict(pull_request=150, head_sha='a' * 40, base_sha='b' * 40,
                           target='development', image='ragnarsec-base-min',
                           build_number=1, publish_requested=False)

    def test_context_binds_exact_plan_inputs_without_claiming_success(self):
        self.assertEqual(ctx.build_context(**self.inputs), {
            **self.inputs, 'schema_version': 1, 'kind': 'jenkins-plan-inputs',
        })

    def test_rejects_invalid_or_unpinned_inputs(self):
        for key, invalid in (
            ('pull_request', 0), ('pull_request', True), ('head_sha', 'HEAD'),
            ('base_sha', 'origin/main'), ('base_sha', 'b' * 39), ('target', 'unreviewed'),
            ('image', '../base'), ('build_number', False), ('build_number', -1),
            ('publish_requested', 'false'), ('publish_requested', 0),
        ):
            with self.subTest(key=key, invalid=invalid):
                with self.assertRaises(ValueError):
                    ctx.build_context(**dict(self.inputs, **{key: invalid}))

    def test_publish_requested_is_captured_not_hidden(self):
        self.assertIs(ctx.build_context(**dict(self.inputs, publish_requested=True))['publish_requested'],
                      True)

    def test_cli_writes_only_a_new_artifact(self):
        with tempfile.TemporaryDirectory() as tmp:
            artifact = Path(tmp) / 'validation-context.json'
            args = [sys.executable, str(ROOT / 'tools/validation_context.py'), '--write', str(artifact),
                    '--pull-request', '150', '--head-sha', 'a' * 40, '--base-sha', 'b' * 40,
                    '--target', 'development', '--image', 'ragnarsec-base-min', '--build-number', '1',
                    '--publish-requested', 'false']
            first = subprocess.run(args, capture_output=True, text=True, check=True)
            self.assertEqual(first.stdout, '')
            self.assertEqual(json.loads(artifact.read_text()), ctx.build_context(**self.inputs))
            before = artifact.read_bytes()
            args[args.index('--base-sha') + 1] = 'c' * 40
            second = subprocess.run(args, capture_output=True, text=True)
            self.assertNotEqual(second.returncode, 0)
            self.assertEqual(artifact.read_bytes(), before)

    def test_cli_captures_true_and_rejects_an_unpinned_base_before_writing(self):
        with tempfile.TemporaryDirectory() as tmp:
            artifact = Path(tmp) / 'validation-context.json'
            args = ['validation_context.py', '--write', str(artifact), '--pull-request', '150',
                    '--head-sha', 'a' * 40, '--base-sha', 'origin/main', '--target', 'main',
                    '--image', 'ragnarsec-prometheus', '--build-number', '1',
                    '--publish-requested', 'true']
            with patch.object(sys, 'argv', args), redirect_stderr(io.StringIO()) as output:
                with self.assertRaises(SystemExit) as stop:
                    ctx.main()
            self.assertEqual(stop.exception.code, 2)
            self.assertIn('invalid-plan-revision', output.getvalue())
            self.assertFalse(artifact.exists())
            args[args.index('--base-sha') + 1] = 'b' * 40
            with patch.object(sys, 'argv', args):
                ctx.main()
            self.assertIs(json.loads(artifact.read_text())['publish_requested'], True)

    def test_selector_freezes_revisions_and_pipeline_archives_the_input_record(self):
        source = (ROOT / 'Jenkinsfile').read_text()
        plan = (ROOT / 'tools/image_ci.py').read_text()
        self.assertIn('capture_plan_inputs(args.image, os.environ)', plan)
        self.assertIn("archiveArtifacts artifacts: 'ci-summary/validation-context.json'", source)
        post = source.split('\n  post {', 1)[1]
        self.assertLess(post.index("archiveArtifacts artifacts: 'ci-summary/validation-context.json'"),
                        post.index('rm -rf "$CI_ROOT"'))

    def test_replanned_image_and_refs_must_match_before_capture(self):
        with tempfile.TemporaryDirectory() as tmp:
            env = dict(CHANGE_TARGET='development', CHANGE_ID='150', BUILD_NUMBER='1',
                       CI_PUBLISH_REQUESTED='false', CI_ROOT=tmp, IMAGE='')
            artifact = Path(tmp) / 'validation-context.json'
            for revisions, image in (
                (['b'*40, 'a'*40, 'c'*40, 'a'*40], 'ragnarsec-base-min'),
                (['b'*40, 'a'*40, 'b'*40, 'a'*40], 'ragnarsec-other'),
            ):
                with patch.object(ctx, 'resolve_revision', side_effect=revisions), \
                        patch('select_image.changed_paths', return_value=['Jenkinsfile']):
                    with self.assertRaisesRegex(ValueError, 'plan-revision-or-image-changed'):
                        ctx.capture_plan_inputs(image, env)
                self.assertFalse(artifact.exists())
            with patch.object(ctx, 'resolve_revision', side_effect=['b'*40, 'a'*40]*2), \
                    patch('select_image.changed_paths', return_value=['Jenkinsfile']) as paths:
                ctx.capture_plan_inputs('ragnarsec-base-min', env)
                paths.assert_called_once_with('b'*40, 'a'*40)
            self.assertEqual(json.loads(artifact.read_text()), ctx.build_context(**self.inputs))


    def test_complete_plan_context_is_versioned_only_for_multiple_roots(self):
        with tempfile.TemporaryDirectory() as tmp:
            env = dict(CHANGE_TARGET='development', CHANGE_ID='150', BUILD_NUMBER='1',
                       CI_PUBLISH_REQUESTED='false', CI_ROOT=tmp, IMAGE='',
                       PLATFORMS='linux/amd64,linux/arm64', CI_NATIVE_ARM64='false')
            artifact = Path(tmp) / 'validation-context.json'
            plan = dict(head_sha='a'*40, base_sha='b'*40,
                        platforms=['linux/amd64', 'linux/arm64'],
                        selected_images=['ragnarsec-base-min'], reason='fallback-shared-change')
            with patch.object(ctx, 'resolve_revision', side_effect=['b'*40, 'a'*40]):
                ctx.capture_complete_plan(plan, env)
            singleton = json.loads(artifact.read_text())
            effective = singleton.pop('effective_parameters')
            self.assertEqual(singleton, ctx.build_context(**self.inputs))
            self.assertEqual(effective, dict(IMAGE='', PLATFORMS='linux/amd64,linux/arm64',
                                             NATIVE_ARM64=False, PUBLISH=False))
            artifact.unlink()
            plan['selected_images'] = ['ragnarsec-clamav', 'ragnarsec-rabbitmq']
            with patch.object(ctx, 'resolve_revision', side_effect=['b'*40, 'a'*40]):
                ctx.capture_complete_plan(plan, env)
            multi = json.loads(artifact.read_text())
            self.assertEqual(multi['schema_version'], 2)
            self.assertEqual(multi['images'], plan['selected_images'])
            self.assertNotIn('image', multi)
            artifact.unlink()
            with self.assertRaisesRegex(ValueError, 'pr-publication-forbidden'):
                ctx.capture_complete_plan(plan, dict(env, CI_PUBLISH_REQUESTED='true'))
            plan['platforms'] = ['linux/amd64']
            with self.assertRaisesRegex(ValueError, 'both-native-platforms'):
                ctx.capture_complete_plan(plan, env)


    def test_effective_first_build_parameters_require_actual_values_and_types(self):
        with tempfile.TemporaryDirectory() as tmp:
            env = dict(CHANGE_TARGET='development', CHANGE_ID='150', BUILD_NUMBER='1',
                       CI_PUBLISH_REQUESTED='false', CI_ROOT=tmp, IMAGE='',
                       PLATFORMS='linux/amd64,linux/arm64', CI_NATIVE_ARM64='false')
            plan = dict(head_sha='a'*40, base_sha='b'*40, reason='fallback-shared-change',
                        platforms=['linux/amd64', 'linux/arm64'], selected_images=['ragnarsec-base-min'])
            for key in ('IMAGE', 'PLATFORMS', 'CI_NATIVE_ARM64'):
                missing = dict(env)
                del missing[key]
                with self.subTest(missing=key), self.assertRaises(ValueError):
                    ctx.capture_complete_plan(plan, missing)
            for key, value in (('IMAGE', False), ('IMAGE', 'ragnarsec-clamav'),
                               ('PLATFORMS', []), ('PLATFORMS', 'linux/amd64'),
                               ('PLATFORMS', 'linux/amd64,linux/arm64,linux/amd64'),
                               ('CI_NATIVE_ARM64', False), ('CI_NATIVE_ARM64', 'true'),
                               ('CI_PUBLISH_REQUESTED', False)):
                with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                    ctx.capture_complete_plan(plan, dict(env, **{key: value}))
            self.assertFalse((Path(tmp) / 'validation-context.json').exists())

    def test_jenkins_plan_exports_auto_image_to_the_real_context_observer(self):
        stage = (ROOT / 'Jenkinsfile').read_text().split("stage('Plan')", 1)[1].split(
            "stage('Validate')", 1)[0]
        before_selection = stage.split('python3 tools/select_image.py', 1)[0]
        exports = '\n'.join(line.strip() for line in before_selection.splitlines()
                            if line.strip().startswith('export IMAGE='))
        observer = '''
import json, os, sys
from unittest.mock import patch
import validation_context as ctx
plan = json.load(sys.stdin)
with patch.object(ctx, 'resolve_revision', side_effect=[plan['base_sha'], plan['head_sha']]):
    ctx.capture_complete_plan(plan, os.environ)
'''
        for image in (None, '', 'ragnarsec-base-min'):
            with self.subTest(image=image), tempfile.TemporaryDirectory() as tmp:
                env = dict(os.environ, CHANGE_TARGET='development', CHANGE_ID='123', BUILD_NUMBER='1',
                           CI_PUBLISH_REQUESTED='false', CI_ROOT=tmp,
                           PLATFORMS='linux/amd64,linux/arm64', CI_NATIVE_ARM64='false',
                           PYTHONPATH=str(ROOT / 'tools'), PYTHONDONTWRITEBYTECODE='1')
                env.pop('IMAGE', None)
                if image is not None:
                    env['IMAGE'] = image
                plan = dict(head_sha='a'*40, base_sha='b'*40,
                            reason='explicit' if image else 'fallback-shared-change',
                            platforms=['linux/amd64', 'linux/arm64'],
                            selected_images=['ragnarsec-base-min'])
                if image is None:
                    missing = subprocess.run([sys.executable, '-c', observer], env=env,
                                             input=json.dumps(plan), capture_output=True, text=True)
                    self.assertNotEqual(missing.returncode, 0)
                    self.assertIn('missing-or-invalid-effective-parameters', missing.stderr)
                observed = subprocess.run(['bash', '-euc', exports + '\nexec "$@"',
                                           'plan-context', sys.executable, '-c', observer], env=env,
                                          input=json.dumps(plan), capture_output=True, text=True)
                self.assertEqual(observed.returncode, 0, observed.stderr)
                context = json.loads((Path(tmp) / 'validation-context.json').read_text())
                self.assertEqual(context['effective_parameters']['IMAGE'], image or '')
                self.assertIs(context['effective_parameters']['PUBLISH'], False)
                self.assertEqual(context['target'], 'development')


if __name__ == '__main__':
    unittest.main()
