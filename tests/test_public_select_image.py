"""Image selection compatibility and complete dependency plans."""
import importlib.util
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / 'tools' / f'{name}.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


sel = load('select_image')
CATALOG = load('image_ci').catalog()


class SelectImage(unittest.TestCase):
    def test_explicit_parameter_wins(self):
        self.assertEqual(sel.select('ragnarsec-nginx', ['nginx-proxy-manager/Dockerfile'], CATALOG),
                         ('ragnarsec-nginx', 'explicit'))

    def test_explicit_unknown_image_fails(self):
        with self.assertRaisesRegex(ValueError, 'unknown-image:ragnarsec-nope'):
            sel.select('ragnarsec-nope', [], CATALOG)

    def test_promotion_rejects_unrelated_explicit_image(self):
        with self.assertRaisesRegex(
                ValueError, 'unrelated-promotion-image:ragnarsec-base-min;changed=ragnarsec-socket-proxy'):
            sel.select('ragnarsec-base-min', ['socket-proxy/Dockerfile'], CATALOG, require_changed_image=True)

    def test_promotion_accepts_explicit_image_for_matching_recipe_or_shared_change(self):
        for paths in (['socket-proxy/Dockerfile'], ['tools/image_ci.py']):
            with self.subTest(paths=paths):
                self.assertEqual(sel.select('ragnarsec-socket-proxy', paths, CATALOG, require_changed_image=True),
                                 ('ragnarsec-socket-proxy', 'explicit'))

    def test_single_recipe_is_inferred_from_any_file_in_its_context(self):
        paths = ['nginx-proxy-manager/layout.cjs', 'nginx-proxy-manager/README.md',
                 'tests/ragnarsec-nginx-proxy-manager.yaml']
        self.assertEqual(sel.select('', paths, CATALOG), ('ragnarsec-nginx-proxy-manager', 'inferred-from-diff'))

    def test_two_recipes_in_one_change_is_rejected(self):
        with self.assertRaisesRegex(ValueError, 'multiple-images-changed:ragnarsec-nginx,ragnarsec-nginx-proxy-manager'):
            sel.select('', ['nginx/Dockerfile', 'nginx-proxy-manager/start.sh'], CATALOG)

    def test_shared_only_change_falls_back_to_smallest_base(self):
        self.assertEqual(sel.select('', ['tools/image_ci.py', 'Jenkinsfile', 'tests/test_public_ci.py'], CATALOG),
                         ('ragnarsec-base-min', 'fallback-shared-change'))

    def test_fallback_image_exists_in_catalog(self):
        self.assertIn(sel.FALLBACK_IMAGE, CATALOG)

    def test_nested_plane_context_maps_to_plane_image(self):
        plane = [n for n in CATALOG if n.startswith('ragnarsec-plane-')]
        if not plane:
            self.skipTest('no plane/ recipes in catalog')
        name = plane[0]
        ctx = CATALOG[name]['dockerfile'].rsplit('/', 1)[0]
        self.assertEqual(sel.select('', [ctx + '/Dockerfile'], CATALOG), (name, 'inferred-from-diff'))


class SelectImagePlan(unittest.TestCase):
    def test_real_recipe_plan_covers_both_images_and_shared_parents_once(self):
        result = sel.plan('', ['rabbitmq/Dockerfile', 'clamav/Dockerfile'], CATALOG)
        self.assertEqual(result['selected_images'], ['ragnarsec-clamav', 'ragnarsec-rabbitmq'])
        order = result['build_order']
        self.assertEqual(len(order), len(set(order)))
        self.assertIn('ragnarsec-base', order)
        self.assertLess(order.index('ragnarsec-base'), order.index('ragnarsec-clamav'))
        self.assertLess(order.index('ragnarsec-base'), order.index('ragnarsec-rabbitmq'))
        self.assertEqual([item['name'] for item in result['build_plan']], order)
        self.assertEqual(result['reason'], 'inferred-from-diff')

    def test_plan_does_not_depend_on_input_path_or_catalog_iteration_order(self):
        paths = ['rabbitmq/Dockerfile', 'clamav/Dockerfile']
        forward = sel.plan('', paths, CATALOG)
        reverse = sel.plan('', list(reversed(paths)), dict(reversed(list(CATALOG.items()))))
        self.assertEqual(forward, reverse)

    def test_explicit_parameter_cannot_hide_another_changed_recipe(self):
        with self.assertRaisesRegex(ValueError, 'incomplete-image-selection:.*omitted=ragnarsec-clamav'):
            sel.plan('ragnarsec-rabbitmq', ['rabbitmq/Dockerfile', 'clamav/Dockerfile'], CATALOG)
        with self.assertRaisesRegex(ValueError, 'incomplete-image-selection:.*omitted=ragnarsec-rabbitmq'):
            sel.plan('ragnarsec-base-min', ['rabbitmq/Dockerfile'], CATALOG)

    def test_shared_change_keeps_explicit_fallback_scope(self):
        result = sel.plan('', ['README.md', 'tools/image_ci.py'], CATALOG)
        self.assertEqual(result['selected_images'], [sel.FALLBACK_IMAGE])
        self.assertEqual(result['reason'], 'fallback-shared-change')
        self.assertEqual(result['build_order'], [sel.FALLBACK_IMAGE])
        explicit = sel.plan('ragnarsec-rabbitmq', ['README.md'], CATALOG)
        self.assertEqual(explicit['selected_images'], ['ragnarsec-rabbitmq'])
        self.assertEqual(explicit['reason'], 'explicit')

    def test_invalid_catalog_dependency_cannot_produce_a_partial_plan(self):
        invalid = dict(CATALOG)
        recipe = dict(CATALOG['ragnarsec-rabbitmq'])
        invalid['ragnarsec-rabbitmq'] = recipe
        recipe['parents'] = ['ragnarsec-missing']
        with self.assertRaisesRegex(ValueError, 'unknown-image'):
            sel.plan('', ['rabbitmq/Dockerfile'], invalid)
        recipe['parents'] = ['ragnarsec-rabbitmq']
        with self.assertRaisesRegex(ValueError, 'dependency-cycle'):
            sel.plan('', ['rabbitmq/Dockerfile'], invalid)

    @staticmethod
    def chain_catalog():
        parents = {'base': [], 'middle': ['base'], 'leaf': ['middle'],
                   'sibling': ['base'], 'unrelated': []}
        return {'ragnarsec-' + name: dict(name='ragnarsec-' + name, context=name,
                    dockerfile=name + '/Dockerfile', parents=['ragnarsec-' + p for p in dependencies])
                for name, dependencies in parents.items()}

    def test_base_update_includes_all_transitive_consumers_and_excludes_unrelated(self):
        catalog = self.chain_catalog()
        result = sel.plan('', ['base/Dockerfile'], catalog)
        self.assertEqual(result['selected_images'],
                         ['ragnarsec-base', 'ragnarsec-leaf', 'ragnarsec-middle', 'ragnarsec-sibling'])
        self.assertEqual(result['build_order'],
                         ['ragnarsec-base', 'ragnarsec-middle', 'ragnarsec-leaf', 'ragnarsec-sibling'])
        self.assertEqual(result, sel.plan('', ['base/Dockerfile'], dict(reversed(list(catalog.items())))))

    def test_leaf_update_does_not_rebuild_sibling_consumers_of_unchanged_base(self):
        result = sel.plan('', ['leaf/config'], self.chain_catalog())
        self.assertEqual(result['selected_images'], ['ragnarsec-leaf'])
        self.assertEqual(result['build_order'], ['ragnarsec-base', 'ragnarsec-middle', 'ragnarsec-leaf'])

    def test_explicit_leaf_cannot_hide_affected_sibling_but_can_cover_single_chain(self):
        catalog = self.chain_catalog()
        with self.assertRaisesRegex(ValueError,
                '^incomplete-image-selection:ragnarsec-leaf;omitted=ragnarsec-sibling$'):
            sel.plan('ragnarsec-leaf', ['base/Dockerfile'], catalog)
        catalog.pop('ragnarsec-sibling')
        result = sel.plan('ragnarsec-leaf', ['base/Dockerfile'], catalog)
        self.assertEqual(result['build_order'], ['ragnarsec-base', 'ragnarsec-middle', 'ragnarsec-leaf'])

    def test_cycle_in_affected_consumer_chain_fails_instead_of_returning_partial_plan(self):
        catalog = self.chain_catalog()
        catalog['ragnarsec-middle']['parents'].append('ragnarsec-leaf')
        with self.assertRaisesRegex(ValueError, 'dependency-cycle'):
            sel.plan('', ['base/Dockerfile'], catalog)

    def test_unknown_explicit_selection_fails(self):
        with self.assertRaisesRegex(ValueError, 'unknown-image:ragnarsec-nope'):
            sel.plan('ragnarsec-nope', [], CATALOG)


class ChangedPaths(unittest.TestCase):
    def test_cross_recipe_rename_keeps_both_endpoints(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            def git(*args):
                return subprocess.run(['git', *args], cwd=root, check=True,
                                      capture_output=True, text=True).stdout.strip()

            git('init', '-q')
            git('config', 'user.email', 'test@example.invalid')
            git('config', 'user.name', 'test')
            (root / 'clamav').mkdir()
            (root / 'clamav' / 'Dockerfile').write_text('FROM scratch\n')
            git('add', '.')
            git('commit', '-q', '-m', 'base')
            base = git('rev-parse', 'HEAD')
            (root / 'rabbitmq').mkdir()
            git('mv', 'clamav/Dockerfile', 'rabbitmq/Dockerfile')
            git('commit', '-q', '-m', 'rename')
            head = git('rev-parse', 'HEAD')
            with mock.patch.object(sel, 'ROOT', root):
                paths = sel.changed_paths(base, head)

        self.assertEqual(set(paths), {'clamav/Dockerfile', 'rabbitmq/Dockerfile'})
        self.assertEqual(sel.images_for_paths(paths, CATALOG),
                         ['ragnarsec-clamav', 'ragnarsec-rabbitmq'])


if __name__ == '__main__':
    unittest.main()
