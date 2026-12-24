"""The read-only route preflight must reject either protected-lane conflict."""
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

TOOL = Path(__file__).resolve().parents[1] / 'tools' / 'promotion_route.py'


class PromotionRoute(unittest.TestCase):
    def setUp(self):
        self.temp = TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.repo = Path(self.temp.name)
        self.git('init', '-q')
        self.git('config', 'user.name', 'Route Fixture')
        self.git('config', 'user.email', 'route-fixture@invalid')
        self.git('config', 'commit.gpgsign', 'false')
        self.base = self.change('Jenkinsfile', 'base\n')

    def git(self, *args):
        return subprocess.run(['git', '-C', str(self.repo), *args], check=True,
                              capture_output=True, text=True).stdout.strip()

    def change(self, file, text):
        (self.repo / file).write_text(text)
        self.git('add', '--', file)
        self.git('commit', '-qm', f'fixture: {file}')
        return self.git('rev-parse', 'HEAD')

    def fork(self, origin, file, text):
        self.git('switch', '--detach', '-q', origin)
        return self.change(file, text)

    def run_route(self, development, staging, main, *extra):
        refs = self.git('show-ref')
        current = self.git('rev-parse', 'HEAD')
        result = subprocess.run([
            sys.executable, str(TOOL), '--repository', str(self.repo),
            '--staging', staging, '--main', main,
            *(['--development', development] if development is not None else []), *extra,
        ], capture_output=True, text=True)
        self.assertEqual(self.git('show-ref'), refs)
        self.assertEqual(self.git('rev-parse', 'HEAD'), current)
        self.assertEqual(self.git('status', '--porcelain'), '')
        report = json.loads(result.stdout)
        self.assertIs(report['merge_authorized'], False)
        self.assertEqual(report['exit_code'], result.returncode)
        return result.returncode, report

    def test_clean_routes_include_trees_without_touching_refs_or_worktree(self):
        development = self.fork(self.base, 'app', 'release\n')
        staging = self.fork(self.base, 'stage', 'frozen\n')
        main = self.fork(self.base, 'live', 'preserve\n')
        code, report = self.run_route(development, staging, main)
        self.assertEqual(code, 0)
        self.assertEqual(report['result'], 'pass')
        self.assertEqual([p['lane'] for p in report['phases']], ['development-to-staging', 'staging-to-main'])
        candidate = report['phases'][-1]['tree']
        self.assertEqual(self.git('show', f'{candidate}:app'), 'release')
        self.assertEqual(self.git('show', f'{candidate}:live'), 'preserve')
        staged, released = report['phases']
        self.assertFalse(staged['source_tree_matches'])
        self.assertFalse(released['source_tree_matches'])
        self.assertEqual(self.git('rev-parse', staged['simulated_candidate_sha'] + '^'), staging)
        self.assertEqual(released['head_sha'], staged['simulated_candidate_sha'])

    def test_does_not_attempt_main_if_the_staging_squash_conflicts(self):
        development = self.fork(self.base, 'Jenkinsfile', 'dev plan\n')
        staging = self.fork(self.base, 'Jenkinsfile', 'staging plan\n')
        code, report = self.run_route(development, staging, self.base)
        self.assertEqual(code, 1)
        self.assertEqual([(p['lane'], p['conflict_paths']) for p in report['phases']],
                         [('development-to-staging', ['Jenkinsfile'])])

    def test_successful_staging_squash_does_not_hide_main_conflict(self):
        staging = self.fork(self.base, 'Jenkinsfile', 'staging plan\n')
        development = self.fork(staging, 'app', 'release\n')
        main = self.fork(self.base, 'Jenkinsfile', 'main plan\n')
        code, report = self.run_route(development, staging, main)
        self.assertEqual(code, 1)
        self.assertEqual(report['phases'][0]['result'], 'clean')
        self.assertEqual(report['phases'][1]['conflict_paths'], ['Jenkinsfile'])

    def test_fix_can_conflict_with_development_before_any_promotion(self):
        development = self.fork(self.base, 'Jenkinsfile', 'dev plan\n')
        fix = self.fork(self.base, 'Jenkinsfile', 'fix plan\n')
        code, report = self.run_route(development, self.base, self.base, '--fix-head', fix)
        self.assertEqual(code, 1)
        self.assertEqual(report['phases'][0]['lane'], 'fix-to-development')
        self.assertEqual(len(report['phases']), 1)

    def test_equal_staging_tree_retains_development_ancestry(self):
        staging = self.fork(self.base, 'app', 'release\n')
        self.git('switch', '--detach', '-q', self.base)
        self.git('commit', '--allow-empty', '-qm', 'Distinct development history')
        development = self.change('app', 'release\n')
        self.assertNotEqual(development, staging)
        code, report = self.run_route(development, staging, self.base)
        self.assertEqual(code, 0)
        staged, released = report['phases']
        self.assertIs(staged['no_op'], True)  # Content is unchanged, ancestry is not.
        self.assertIs(staged['source_tree_matches'], True)
        candidate = staged['simulated_candidate_sha']
        self.assertNotEqual(candidate, staging)
        self.assertEqual(self.git('show', '-s', '--format=%P', candidate).split(),
                         [staging, development])
        self.assertEqual(self.git('rev-parse', candidate + '^{tree}'),
                         self.git('rev-parse', staging + '^{tree}'))
        self.assertEqual(released['head_sha'], candidate)
        self.assertEqual(self.git('show', '-s', '--format=%P',
                                  released['simulated_candidate_sha']).split(),
                         [self.base])

    def test_equal_tree_fix_squash_keeps_development_tip(self):
        development = self.fork(self.base, 'app', 'release\n')
        self.git('commit', '--allow-empty', '-qm', 'Unchanged fix tree')
        fix = self.git('rev-parse', 'HEAD')
        self.assertNotEqual(fix, development)
        code, report = self.run_route(development, self.base, self.base,
                                      '--fix-head', fix)
        self.assertEqual(code, 0)
        entry = report['phases'][0]
        self.assertIs(entry['no_op'], True)
        self.assertEqual(entry['simulated_candidate_sha'], development)
        self.assertEqual(report['phases'][1]['head_sha'], development)

    def test_actual_staging_mode_checks_only_the_frozen_tip(self):
        staging = self.fork(self.base, 'app', 'release\n')
        code, report = self.run_route(None, staging, self.base, '--staging-to-main-only')
        self.assertEqual(code, 0)
        self.assertEqual(set(report['inputs']), {'staging', 'main'})
        self.assertEqual([phase['lane'] for phase in report['phases']], ['staging-to-main'])
        code, report = self.run_route(self.base, staging, self.base, '--staging-to-main-only')
        self.assertEqual(code, 2)
        self.assertEqual(report['phases'], [])

    def test_conflict_paths_preserve_names_with_newlines(self):
        name = 'line\nbreak'
        common = self.change(name, 'base\n')
        development = self.fork(common, name, 'dev\n')
        staging = self.fork(common, name, 'staging\n')
        code, report = self.run_route(development, staging, common)
        self.assertEqual(code, 1)
        self.assertEqual(report['phases'][0]['conflict_paths'], [name])

    def test_requires_full_existing_commit_ids(self):
        self.git('tag', '-a', 'fixture', '-m', 'annotated')
        for value in ('HEAD', 'f' * 40, self.git('rev-parse', 'fixture')):
            with self.subTest(value=value):
                code, report = self.run_route(value, self.base, self.base)
                self.assertEqual(code, 2)
                self.assertEqual(report['phases'], [])

    def test_actual_main_candidate_has_one_parent_and_the_exact_staging_tree(self):
        staging = self.fork(self.base, 'app', 'release\n')
        code, report = self.run_route(None, staging, self.base, '--staging-to-main-only')
        self.assertEqual(code, 0)
        phase = report['phases'][-1]
        candidate = phase['simulated_candidate_sha']
        self.assertEqual(self.git('show', '-s', '--format=%P', candidate).split(), [self.base])
        self.assertEqual(phase['tree'], self.git('rev-parse', staging + '^{tree}'))

    def test_equal_main_tree_squash_keeps_main_tip(self):
        staging = self.fork(self.base, 'app', 'release\n')
        self.git('commit', '--allow-empty', '-qm', 'Distinct staging history')
        other = self.git('rev-parse', 'HEAD')
        code, report = self.run_route(None, other, staging, '--staging-to-main-only')
        self.assertEqual(code, 0)
        phase = report['phases'][-1]
        self.assertTrue(phase['no_op'])
        self.assertTrue(phase['source_tree_matches'])
        self.assertEqual(phase['simulated_candidate_sha'], staging)
