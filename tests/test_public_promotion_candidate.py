"""Exercise protected promotion assessments on exact PR events."""
from contextlib import redirect_stdout
import copy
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
TOOL = ROOT / 'tools/promotion_candidate.py'
sys.path.insert(0, str(ROOT / 'tools'))
from jenkins_promotion_route import RouteUnavailable
from promotion_candidate import REPO, REPO_ID, assess, event_inputs, main
from promotion_route import Repository


class PromotionCandidate(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / 'repo'
        self.git_init = ['git', '-C', str(temp.name), 'init', '-q', str(self.path)]
        subprocess.run(self.git_init, check=True, capture_output=True, text=True)
        self.git('config', 'user.name', 'Promotion Candidate Fixture')
        self.git('config', 'user.email', 'candidate-fixture@invalid')
        self.git('config', 'commit.gpgsign', 'false')
        self.git('remote', 'add', 'origin', str(self.path))
        self.base = self.commit('base', 'README.md', 'target')
        self.head = self.base
        self.head = self.commit('source change', 'source', 'head')
        self.git('checkout', '-q', '--detach', self.base)
        self.repo = Repository(str(self.path))

    def git(self, *args):
        return subprocess.run(['git', '-C', str(self.path), *args], check=True,
                              capture_output=True, text=True).stdout.strip()

    def commit(self, message, path, target):
        attr, branch = ('head', 'development') if target == 'head' else ('base', 'staging')
        start = getattr(self, attr, None)
        if start is not None:
            self.git('checkout', '-q', '--detach', start)
        (self.path / path).write_text(message + '\n')
        self.git('add', '--', path)
        self.git('commit', '-qm', message)
        sha = self.git('rev-parse', 'HEAD')
        self.git('branch', '-f', branch, sha)
        setattr(self, attr, sha)
        return sha

    def event(self):
        side = lambda ref, sha: {'repo': {'id': REPO_ID, 'full_name': REPO},
                                 'ref': ref, 'sha': sha}
        return {'pull_request': {'head': side('development', self.head),
                                 'base': side('staging', self.base)}}

    def run_assessment(self, event, move=False, moved_on_final_read=None):
        pr = event['pull_request']
        refs = {f"refs/heads/{side['ref']}": side['sha'] for side in (pr['head'], pr['base'])}
        for ref, revision in refs.items():
            self.git('update-ref', ref, revision)
        reads = 0

        def read_live(requested):
            nonlocal reads
            reads += 1
            if move:
                return {ref: '1' * 40 for ref in requested}
            observed = {ref: refs[ref] for ref in requested}
            if moved_on_final_read is not None and reads > 1:
                observed[moved_on_final_read] = '1' * 40
            return observed

        def run_git(*args):
            return subprocess.run(['git', '-C', str(self.path), *args], check=True,
                                  capture_output=True, text=True).stdout

        self.repo.phases.clear()
        return assess(event, self.repo, read_live=read_live, run_git=run_git)

    def test_clean_pass_emits_read_only_report(self):
        self.assertEqual(self.run_assessment(self.event()), (0, 'pass'))
        event_path = self.path / 'event.json'
        event_path.write_text(json.dumps(self.event()))
        run = subprocess.run([sys.executable, str(TOOL), str(event_path)], cwd=str(self.path),
                             text=True, capture_output=True, check=True)
        report = json.loads(run.stdout)
        self.assertFalse(report['merge_authorized'])
        self.assertEqual(report['phases'][0]['head_sha'], self.head)
        self.assertEqual(report['result'], 'pass')

    def test_conflict_fails_the_lane(self):
        self.git('checkout', '-q', '--detach', self.head)
        self.head = self.commit('head changed common', 'common', 'head')
        self.git('checkout', '-q', '--detach', self.base)
        self.base = self.commit('base changed common', 'common', 'target')
        self.assertEqual(self.run_assessment(self.event()), (1, 'conflict'))
        self.assertEqual(self.repo.phases[-1]['conflict_paths'], ['common'])

    def test_clean_merge_with_different_tree_fails(self):
        self.base = self.commit('another file in target', 'target-only', 'target')
        self.assertEqual(self.run_assessment(self.event()), (1, 'unexpected-candidate-tree'))

    def test_noop_fails(self):
        self.head = self.base
        self.assertEqual(self.run_assessment(self.event()), (1, 'no-op'))

    def test_moving_ref_fails(self):
        with self.assertRaisesRegex(RouteUnavailable, 'source-or-target-moved'):
            self.run_assessment(self.event(), move=True)

    def test_ordinary_refs_moving_after_simulation_fail(self):
        for ref in ('refs/heads/development', 'refs/heads/staging'):
            with self.subTest(ref=ref), self.assertRaisesRegex(RouteUnavailable, 'source-or-target-moved'):
                self.run_assessment(self.event(), moved_on_final_read=ref)
            self.assertEqual(len(self.repo.phases), 1)
            self.assertEqual(self.repo.phases[0]['result'], 'clean')

    def test_wrong_checkout_fails(self):
        self.git('checkout', '-q', '--detach', self.head)
        with self.assertRaisesRegex(RouteUnavailable, 'trusted-checkout'):
            self.run_assessment(self.event())

    def test_only_the_exact_forward_source_is_admitted(self):
        for target, valid_source in (('staging', 'development'), ('main', 'staging')):
            for invalid_source in ('fix/same-tree', 'main', 'development',
                                   f'sync/{valid_source}-to-{target}-{self.head}'):
                if invalid_source == valid_source:
                    continue
                event = copy.deepcopy(self.event())
                event['pull_request']['base']['ref'] = target
                event['pull_request']['head']['ref'] = invalid_source
                with self.subTest(target=target, source=invalid_source):
                    with self.assertRaisesRegex(RouteUnavailable, 'unsupported-ordinary-promotion-route'):
                        event_inputs(event)
            event = self.event()
            event['pull_request']['base']['ref'] = target
            event['pull_request']['head']['ref'] = valid_source
            self.assertEqual(self.run_assessment(event), (0, 'pass'))
            event['pull_request']['head']['repo']['id'] = 1
            with self.assertRaisesRegex(RouteUnavailable, 'same-repository-promotion-required'):
                event_inputs(event)

    def test_actions_and_jenkins_modes_use_the_same_direct_route(self):
        event = self.event()
        event_path = self.path.parent / 'event.json'
        event_path.write_text(json.dumps(event))
        source, target, head, base = event_inputs(event)
        reports = []
        previous_cwd = Path.cwd()
        try:
            os.chdir(self.path)
            for arguments in ([str(event_path)], ['--jenkins-input', source, target, head, base]):
                output = io.StringIO()
                with patch.object(sys, 'argv', [str(TOOL), *arguments]), redirect_stdout(output):
                    self.assertEqual(main(), 0)
                reports.append(json.loads(output.getvalue()))
        finally:
            os.chdir(previous_cwd)
        self.assertEqual(reports[0], reports[1])
        self.assertFalse(reports[0]['merge_authorized'])

    def test_each_target_preserves_its_required_parent_shape(self):
        for source, target, parents in (
                ('development', 'staging', [self.base, self.head]),
                ('staging', 'main', [self.base])):
            event = self.event()
            event['pull_request']['head']['ref'] = source
            event['pull_request']['base']['ref'] = target
            with self.subTest(target=target):
                self.assertEqual(self.run_assessment(event), (0, 'pass'))
                phase = self.repo.phases[-1]
                candidate = phase['simulated_candidate_sha']
                self.assertEqual(self.git('show', '-s', '--format=%P', candidate).split(), parents)
                self.assertEqual(phase['tree'], self.git('rev-parse', self.head + '^{tree}'))

    def test_main_final_ref_recheck_still_rejects_movement(self):
        event = self.event()
        event['pull_request']['head']['ref'] = 'staging'
        event['pull_request']['base']['ref'] = 'main'
        for ref in ('refs/heads/staging', 'refs/heads/main'):
            with self.subTest(ref=ref), self.assertRaisesRegex(RouteUnavailable, 'source-or-target-moved'):
                self.run_assessment(event, moved_on_final_read=ref)
            self.assertEqual(len(self.repo.phases), 1)


if __name__ == '__main__':
    unittest.main()
