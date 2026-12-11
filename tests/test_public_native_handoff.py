"""Contracts for the credential-free handoff from native CI validators."""
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import validation_handoff as handoff


class NativeHandoffPipeline(unittest.TestCase):
    def setUp(self):
        self.pipeline = (ROOT / 'Jenkinsfile').read_text()

    def test_only_one_amd64_agent_is_requested(self):
        self.assertEqual(self.pipeline.count("agent { label 'ragnarsec-linux' }"), 1)
        self.assertEqual(self.pipeline.count("agent { label 'ragnarsec-linux-arm64' }"), 1)

    def test_plan_is_accepted_by_the_jenkins_shell(self):
        plan = self.pipeline.split("stage('Plan')", 1)[1].split("stage('Validate')", 1)[0]
        block = re.search(r"\bsh\s+'''(.*?)'''", plan, re.S)
        self.assertIsNotNone(block)
        result = subprocess.run(['/bin/sh', '-n'], input=block[1], text=True, capture_output=True)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_reused_workspaces_clean_review_reports_before_source_scan(self):
        contract = self.pipeline.split("stage('Contract')", 1)[1]
        before_scan = contract.split('python3 tools/publication_guard.py', 1)[0]
        self.assertIn("dir('ci-summary') { deleteDir() }", before_scan)

    def test_handoff_runs_on_promotion_without_registry_credentials(self):
        self.assertIn("stage('Verify native handoff')", self.pipeline)
        handoff = self.pipeline.split("stage('Verify native handoff')", 1)[1].split("stage('Publish')", 1)[0]
        self.assertNotIn('params.PUBLISH', handoff)
        self.assertNotRegex(handoff, r'withCredentials|docker login')
        self.assertIn('validation_handoff.py assemble', handoff)
        self.assertIn('tools/validation_summary.py', handoff)
        self.assertLess(handoff.index('archiveArtifacts'), handoff.index('cleanup {'))
        publish = self.pipeline.split("stage('Publish')", 1)[1]
        self.assertLess(publish.index('input message'), publish.index('withCredentials'))

    def test_publication_inspects_but_never_executes_foreign_images(self):
        publish = (ROOT / 'tools' / 'image_ci.py').read_text().split('def publish(', 1)[1]
        self.assertNotIn('require_platforms_available', publish)
        self.assertRegex(publish, r'\bverify_receipts\(')

    def test_handoff_checks_private_docker_config_after_validation(self):
        native = self.pipeline.split('def validatePlatform()', 1)[1]
        self.assertIn('mkdir -m 700 "$DOCKER_CONFIG"', native)
        self.assertLess(native.index('tools/ci_docker_endpoint.py'),
                        native.index('mkdir -m 700 "$DOCKER_CONFIG"'))
        import_stage = self.pipeline.split("stage('Verify native handoff')", 1)[1].split("stage('Publish')", 1)[0]
        self.assertIn('tools/ci_docker_endpoint.py --config-only', import_stage)


    def test_native_checkout_fetches_only_missing_pinned_base_without_moving_refs(self):
        native = self.pipeline.split('def validatePlatform()', 1)[1]
        block = native.split('    base="$(python3', 1)[1].split('    python3 tools/ci_docker_endpoint.py', 1)[0]
        script = 'base="$(python3' + block
        for missing in (False, True):
            with self.subTest(missing=missing), tempfile.TemporaryDirectory() as tmp:
                directory = Path(tmp)
                (directory / 'validation-plan.json').write_text(json.dumps({'base_sha': 'b'*40}))
                harness = """set -eu
calls=''
fetches=0
missing=REPLACE_MISSING
git() {
  case "$1" in
    cat-file) if [ "$missing" = true ]; then return 1; fi ;;
    fetch)
      test "$*" = 'fetch --no-tags --no-write-fetch-head origin bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb'
      fetches=$((fetches + 1)); missing=false ;;
    rev-parse) printf '%s' aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa ;;
    *) return 99 ;;
  esac
}
""".replace('REPLACE_MISSING', str(missing).lower())
                harness += script + '\ntest "$fetches" = ' + str(int(missing))
                import os
                env = dict(os.environ, CI_ROOT=tmp, CI_SOURCE_REVISION='a'*40)
                result = subprocess.run(['bash'], input=harness, text=True, env=env, capture_output=True)
                self.assertEqual(result.returncode, 0, result.stderr)


class NativeHandoffReceipts(unittest.TestCase):
    image = 'ragnarsec-base-min'
    revision = 'a' * 40
    tag = f'sha-{revision}-42'

    def setUp(self):
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.root = Path(root.name)
        self.output = self.root / 'assembled'
        self.images = {}
        self.available = set()
        self.commands = []
        self.arm = self.root / 'arm64'
        self.amd = self.root / 'amd64'
        self.archive = self.arm / handoff.ARCHIVE
        self.manifest = self.arm / handoff.BUNDLE
        for platform, directory, image_id in (
                (handoff.AMD64, self.amd, 'sha256:' + '1' * 64),
                (handoff.ARM64, self.arm, 'sha256:' + '2' * 64)):
            directory.mkdir()
            arch = platform.split('/')[-1]
            ref = f'{handoff.ci.REGISTRY}{self.image}:{self.tag}-{arch}'
            sbom = f'{self.image}.{arch}.cdx.json'
            self.images[ref] = f'{image_id} {platform}'
            self.available.add(ref)
            (directory / sbom).write_bytes(b'{}')
            (directory / 'validate.log').write_text('validation fixture\n')
            (directory / 'validated.json').write_text(json.dumps([{
                'name': self.image, 'platform': platform, 'ref': ref, 'id': image_id,
                'sbom': sbom, 'sbom_sha256': hashlib.sha256(b'{}').hexdigest(),
            }]))
        self.arm_ref = next(ref for ref in self.available if ref.endswith('-arm64'))
        self.enterContext(patch.object(handoff.ci, 'command', side_effect=self.command))
        self.enterContext(patch.object(handoff.ci, 'require_platforms_available',
                                       side_effect=AssertionError('emulator check ran')))
        handoff.pack(self.image, self.tag, self.revision, self.arm)
        self.available.remove(self.arm_ref)
        self.commands.clear()

    def command(self, *args, capture=False):
        self.commands.append(args)
        stdout = ''
        if args == ('git', 'rev-parse', '--verify', 'HEAD'):
            stdout = self.revision
        elif args[:3] == ('docker', 'image', 'inspect'):
            self.assertIn(args[-1], self.available)
            stdout = self.images[args[-1]]
        elif args[:3] == ('docker', 'image', 'save'):
            self.assertEqual(args[3:], ('--platform', handoff.ARM64, '-o', str(self.archive), self.arm_ref))
            self.archive.write_bytes(b'archive fixture')
        elif args[:3] == ('docker', 'image', 'load'):
            self.assertEqual(args[3:], ('--platform', handoff.ARM64, '-i', str(self.archive)))
            self.available.add(self.arm_ref)
        else:
            self.fail(f'unexpected command {args}')
        return subprocess.CompletedProcess(args, 0, stdout=stdout)

    def assemble(self):
        handoff.assemble(self.image, self.tag, self.revision, self.root, self.output)

    def assert_no_load(self):
        self.assertFalse(any(args[:3] == ('docker', 'image', 'load') for args in self.commands))

    def test_loads_only_arm_and_checks_both_platforms(self):
        self.assemble()
        rows = json.loads((self.output / 'validated.json').read_text())
        self.assertEqual({r['platform'] for r in rows}, {handoff.AMD64, handoff.ARM64})
        self.assertIn(self.arm_ref, self.available)

    def test_changed_archive_is_rejected_before_load(self):
        self.archive.write_bytes(b'other archive')
        with self.assertRaisesRegex(ValueError, 'handoff-checksum-mismatch'):
            self.assemble()
        self.assert_no_load()

    def test_missing_archive_is_rejected_before_load(self):
        self.archive.unlink()
        with self.assertRaisesRegex(ValueError, 'missing-or-unsafe-handoff-file'):
            self.assemble()
        self.assert_no_load()

    def test_bundle_from_another_run_is_rejected_before_load(self):
        meta = json.loads(self.manifest.read_text())
        meta['tag'] = f'sha-{self.revision}-41'
        self.manifest.write_text(json.dumps(meta))
        with self.assertRaisesRegex(ValueError, 'handoff-identity-mismatch'):
            self.assemble()
        self.assert_no_load()

    def test_wrong_loaded_platform_fails_even_with_the_same_image_id(self):
        self.images[self.arm_ref] = self.images[self.arm_ref].replace(handoff.ARM64, handoff.AMD64)
        with self.assertRaisesRegex(ValueError, 'validated-image-changed'):
            self.assemble()



class CompletePlanReceipts(unittest.TestCase):
    """Every changed recipe/platform must survive the native evidence handoff."""
    revision = 'a' * 40
    base = 'b' * 40
    tag = f'sha-{revision}-42'

    def setUp(self):
        import select_image
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.paths = ['rabbitmq/Dockerfile', 'clamav/Dockerfile']
        self.plan = select_image.plan('', self.paths, handoff.ci.catalog())
        self.plan.update(schema_version=1, kind='image-validation-plan', head_sha=self.revision,
                         base_sha=self.base, platforms=list(handoff.ci.DEFAULT_PLATFORMS))
        self.plan_file = self.root / 'validation-plan.json'
        self.plan_file.write_text(json.dumps(self.plan))
        self.enterContext(patch('select_image.changed_paths', return_value=self.paths))
        self.enterContext(patch.object(handoff.ci, 'command', return_value=
                                       subprocess.CompletedProcess([], 0, stdout=self.revision)))
        self.rows = []
        for name in self.plan['build_order']:
            for platform in self.plan['platforms']:
                arch = platform.split('/')[-1]
                sbom = name + '.' + arch + '.cdx.json'
                (self.root / sbom).write_text('{}')
                self.rows.append(dict(name=name, platform=platform,
                                      ref=handoff.ci.REGISTRY + name + ':' + self.tag + '-' + arch,
                                      id='sha256:' + 'c'*64, sbom=sbom,
                                      sbom_sha256=hashlib.sha256(b'{}').hexdigest()))
        self.write_rows(self.rows)

    def write_rows(self, rows):
        (self.root / 'validated.json').write_text(json.dumps(rows))

    def verify(self):
        binding = handoff.ci.validation_plan(self.plan_file)
        return handoff.ci.verify_receipts(None, self.tag, self.root, self.plan['platforms'],
                                         inspect_images=False, binding=binding)

    def test_complete_multiimage_plan_has_one_receipt_per_parent_and_platform(self):
        rows = self.verify()
        self.assertEqual(len(rows), len(self.plan['build_order']) * 2)
        self.assertEqual(sum(r['name'] == 'ragnarsec-base' for r in rows), 2)
        self.assertEqual({r['name'] for r in rows}, set(self.plan['build_order']))

    def test_missing_recipe_missing_platform_and_duplicate_all_fail_closed(self):
        for incomplete in (
            [r for r in self.rows if r['name'] != 'ragnarsec-clamav'],
            [r for r in self.rows if r['platform'] != handoff.ARM64],
            self.rows + [self.rows[0]],
        ):
            with self.subTest(rows=len(incomplete)):
                self.write_rows(incomplete)
                with self.assertRaisesRegex(ValueError, 'validation-receipt-mismatch'):
                    self.verify()

    def test_plan_cannot_omit_recipe_or_parent_even_if_receipts_agree(self):
        for key in ('selected_images', 'build_order', 'build_plan'):
            incomplete = dict(self.plan, **{key: self.plan[key][1:]})
            self.plan_file.write_text(json.dumps(incomplete))
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.verify()

    def test_native_handoff_identity_binds_plan_hash_and_base(self):
        identity = handoff.identity(None, self.tag, self.revision, self.plan_file)
        self.assertEqual(identity['base_sha'], self.base)
        self.assertEqual(identity['images'], self.plan['selected_images'])
        self.assertEqual(identity['plan_sha256'], handoff.hash_file(self.plan_file))

    def test_summary_exports_original_receipts_sboms_and_binding_only(self):
        import validation_summary as vs
        import validation_context as ctx
        context = ctx.build_context(pull_request=300, head_sha=self.revision, base_sha=self.base,
                                    target='staging', image='ragnarsec-clamav', build_number=42,
                                    publish_requested=False)
        context.update(schema_version=2, images=self.plan['selected_images'])
        del context['image']
        context_file = self.root / 'validation-context.json'
        context_file.write_text(json.dumps(context))
        summary = vs.build_summary(self.root, '', self.revision, 'staging', budgets={})
        vs.bind_complete_plan(summary, self.root, self.plan_file, context_file, self.tag)
        self.assertTrue(summary['complete_plan'])
        destination = self.root / 'export'
        destination.mkdir()
        (destination / 'summary.json').write_text(json.dumps(summary))
        (destination / 'summary.md').write_text(vs.render_markdown(summary))
        (self.root / 'validate.log').write_text('not for export')
        vs.export_evidence(destination, self.root, self.plan_file, context_file)
        self.assertFalse((destination / 'validate.log').exists())
        for line in (destination / 'SHA256SUMS').read_text().splitlines():
            checksum, name = line.split('  ')
            self.assertEqual(hashlib.sha256((destination / name).read_bytes()).hexdigest(), checksum)
        self.assertEqual((destination / 'validated.json').read_bytes(),
                         (self.root / 'validated.json').read_bytes())
        context['base_sha'] = 'c'*40
        context_file.write_text(json.dumps(context))
        with self.assertRaisesRegex(ValueError, 'summary-context-mismatch'):
            vs.bind_complete_plan(summary, self.root, self.plan_file, context_file, self.tag)


if __name__ == '__main__':
    unittest.main()
