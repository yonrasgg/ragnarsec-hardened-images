import unittest
import json
import os
import subprocess
import sys
import textwrap
from pathlib import Path

ROOT = Path(__file__).parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
from jenkins_promotion_route import SOURCE

HEADINGS = ('Purpose', 'Build inputs', 'Hardening declared', 'Patching', 'Controls and evidence', 'Using the image', 'License')

class DocumentationContractTests(unittest.TestCase):
    def test_wgdashboard_documents_writable_backup_under_read_only_config(self):
        readme = (ROOT / 'wgdashboard' / 'README.md').read_text()
        dockerfile = (ROOT / 'wgdashboard' / 'Dockerfile').read_text()
        self.assertIn('/etc/wireguard/WGDashboard_Backup', readme)
        self.assertIn(':rw', readme)
        self.assertIn('pre-create', readme.lower())
        self.assertIn('no-new-privileges=true', readme)
        self.assertIn('read-only file system', readme.lower())
        self.assertIn('WGDashboard_Backup', dockerfile)

    def test_security_policy_has_private_reporting_route_not_template_placeholders(self):
        policy = (ROOT / 'SECURITY.md').read_text()
        self.assertIn('https://github.com/yonrasgg/ragnarsec-hardened-images/security/advisories/new', policy)
        self.assertIn('privately', policy)
        self.assertIn('acknowledg', policy.lower())
        self.assertIn('declined', policy.lower())
        self.assertNotIn('Use this section to tell people', policy)
        self.assertNotIn('5.1.x', policy)

    def test_every_service_readme_has_a_reusable_contract(self):
        paths = list(ROOT.glob('*/README.md'))
        self.assertGreater(len(paths), 15)
        for path in paths:
            if not (path.parent / 'Dockerfile').is_file():
                continue
            text = path.read_text()
            for title in HEADINGS:
                self.assertIn('## ' + title, text, path.as_posix())

    def test_no_deployment_architecture_heading_or_diagram(self):
        for path in ROOT.rglob('*.md'):
            if '.git' in path.parts:
                continue
            text = path.read_text()
            self.assertNotIn('## Architecture', text)
            self.assertNotIn('```mermaid', text)
            self.assertNotIn('┌', text)

    def test_definitions_do_not_masquerade_as_image_passes(self):
        for path in ROOT.glob('*/README.md'):
            if (path.parent / 'Dockerfile').is_file():
                self.assertIn('No built-image pass', path.read_text())
        self.assertIn('Definitions are not proof', (ROOT / 'README.md').read_text())

    def test_controls_enforce_the_document_tests_too(self):
        for name in ['.githooks/pre-commit', 'Jenkinsfile']:
            self.assertIn('test_public*.py', (ROOT / name).read_text())

    def test_dependency_schedule_uses_a_neutral_timezone(self):
        config = json.loads((ROOT / 'renovate.json').read_text())
        self.assertEqual(config['timezone'], 'Etc/UTC')

    def test_dependency_updates_enter_only_development(self):
        config = json.loads((ROOT / 'renovate.json').read_text())
        self.assertEqual(config['baseBranchPatterns'], ['development'])
        self.assertEqual(config['branchPrefix'], 'fix/dependency-')
        self.assertEqual(config['branchPrefixOld'], 'renovate/')
        self.assertIs(config['automerge'], False)
        # Dependency topics must not introduce a second slash rejected by ingress.
        self.assertIs(config['branchNameStrict'], True)
        rules = config['packageRules']
        for rule in rules:
            self.assertNotIn('branchPrefix', rule)
            self.assertNotIn('baseBranches', rule)
            self.assertNotIn('baseBranchPatterns', rule)
            self.assertIs(rule.get('automerge', False), False)
        major = next(rule for rule in rules if rule.get('matchUpdateTypes') == ['major'])
        self.assertIs(major['automerge'], False)

    def test_alpine_updates_require_owner_dashboard_approval_without_recreation(self):
        config = json.loads((ROOT / 'renovate.json').read_text())
        rule = next(
            rule for rule in config['packageRules']
            if rule.get('matchPackageNames') == ['alpine']
            and rule.get('dependencyDashboardApproval') is True
        )
        self.assertEqual(rule['matchDatasources'], ['docker'])
        self.assertEqual(rule['recreateWhen'], 'never')
        self.assertIs(rule['automerge'], False)

    def test_wgdashboard_and_gvisor_updates_require_owner_dashboard_approval(self):
        config = json.loads((ROOT / 'renovate.json').read_text())
        rule = next(
            rule for rule in config['packageRules']
            if rule.get('matchPackageNames') == [
                'ghcr.io/wgdashboard/wgdashboard', 'gvisor.dev/gvisor'
            ]
        )
        self.assertEqual(sorted(rule['matchDatasources']), ['docker', 'go'])
        self.assertIs(rule['dependencyDashboardApproval'], True)
        self.assertEqual(rule['recreateWhen'], 'never')
        self.assertIs(rule['automerge'], False)

    def test_dependency_branch_fixtures_pass_actual_ingress_and_merge_notification(self):
        config = json.loads((ROOT / 'renovate.json').read_text())
        workflow = (ROOT / '.github/workflows/staging-draft-merge-trigger.yml').read_text()
        # This workflow contains one terminal shell step. Execute that actual
        # script instead of duplicating its branch allowlist in the test.
        marker = '        run: |\n'
        self.assertEqual(workflow.count(marker), 1)
        script = textwrap.dedent(workflow.split(marker, 1)[1])
        accepted = [config['branchPrefix'] + topic for topic in (
            'alpine-3.x', 'postgres-17.x', 'ghcr.io-yonrasgg-ragnarsec-base-digest',
        )] + ['fix/manual-update', 'feat/new-service']
        rejected = ['renovate/alpine-3.x', 'fix/dependency-ghcr.io/yonrasgg/base',
                    'development', 'staging', 'main', 'sync/development-to-staging']
        for branch in accepted + rejected:
            with self.subTest(branch=branch):
                expected = branch in accepted
                self.assertEqual(bool(SOURCE.fullmatch(branch)), expected)
                result = subprocess.run(
                    ['bash', '--noprofile', '--norc', '-c', script],
                    env={**os.environ, 'BASE_SHA': 'a' * 40, 'HEAD_SHA': 'b' * 40,
                         'HEAD_REF': branch, 'PR_NUMBER': '17'},
                    text=True, capture_output=True, timeout=10,
                )
                self.assertEqual(result.returncode == 0, expected, result.stderr)
                self.assertEqual('merge-noted pr=17 ' in result.stdout, expected)

    def test_branch_model_is_documented(self):
        for name in ('README.md', 'CONTRIBUTING.md'):
            text = (ROOT / name).read_text()
            for branch in ('development', 'staging', 'main'):
                self.assertIn(branch, text)
            self.assertNotIn('ci/bootstrap', text)
        self.assertNotIn('ci/bootstrap', (ROOT / 'Jenkinsfile').read_text())

    def test_promotion_order_is_fixed_and_failures_return_to_sender(self):
        text = ' '.join((ROOT / 'CONTRIBUTING.md').read_text().split())
        self.assertIn('`main` | Repository default and release', text)
        self.assertIn('short-lived branch -> `development` -> `staging` -> `main`', text)
        self.assertIn('`development` -> `staging` -> `main`', text)
        self.assertIn('never skipped', text)
        self.assertIn('Every change enters `development` through a pull request', text)
        self.assertIn('direct pushes are not accepted', text)
        self.assertIn('closed unmerged and returned to the sender', text)
        self.assertIn('new short-lived fix branch and pull request to `development`', text)
        self.assertIn('Missing, pending, or stale evidence blocks the promotion', text)
        self.assertIn('the owner uses **Create a merge commit**', text)
        self.assertIn('Only the owner reviews and merges into `staging` and `main`', text)
        self.assertNotIn('merge to `main` is intended to be automatic', text)
        self.assertIn('A staging promotion retains both the destination and reviewed source as parents.', text)
        self.assertIn('A main promotion uses a squash with only the current main base as its parent, preserving linear history.', text)
        self.assertIn('simulate the staging merge followed by the main squash', text)
        self.assertIn('Do not use GitHub Rebase and Merge as a substitute', text)
        self.assertIn('tools/promotion_route.py', text)
        self.assertIn('`--staging-to-main-only`', text)
        readme = ' '.join((ROOT / 'README.md').read_text().split())
        self.assertIn('`main` is the repository default branch', readme)
        self.assertIn('automation may prepare and qualify drafts, but it never merges them', readme)
        self.assertNotIn('promotion to `main` is intended to be automatic', readme)

if __name__ == '__main__':
    unittest.main()
