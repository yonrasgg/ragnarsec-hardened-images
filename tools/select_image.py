"""Infer a catalog image or a complete build plan from a change request.

Rules (first match wins):
1. ``--image`` explicitly given and not empty -> use it. With
   ``--require-changed-image``, reject a selection outside the changed recipes
   when the diff names one or more recipes.
2. Changed paths under exactly one recipe directory (``<dir>/Dockerfile`` exists) -> that image.
3. Changed paths under several recipe directories -> fail: one image per build is the
   legacy single-image interface; ``--plan`` includes all changed recipes.
4. Only shared files changed (``tools/``, ``tests/``, ``Jenkinsfile``, docs) -> the
   smallest base recipe (``ragnarsec-base-min``) so the plan-only gates still run.

``--plan`` includes changed recipes, their transitive consumers and deduplicated
build parents. An explicit root must cover every affected recipe, not just the
file directly changed. Shared-only changes retain the explicit fallback scope.
"""
import argparse
import importlib.util
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
FALLBACK_IMAGE = 'ragnarsec-base-min'


def _image_ci():
    spec = importlib.util.spec_from_file_location('image_ci', ROOT / 'tools' / 'image_ci.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _catalog():
    return _image_ci().catalog()


def changed_paths(base_ref, head_ref):
    """Paths changed between two refs (``git diff --no-renames --name-only``).

    Renames are reported as delete+add so both recipe contexts they touch reach
    the plan instead of only the destination path.
    """
    out = subprocess.run(['git', 'diff', '--no-renames', '--name-only', f'{base_ref}...{head_ref}'],
                         cwd=ROOT, capture_output=True, text=True, check=True).stdout
    return [p for p in out.splitlines() if p]


def images_for_paths(paths, catalog):
    """Map changed paths to catalog images by recipe context directory."""
    by_context = {}
    for image in catalog.values():
        by_context.setdefault(image['context'], image['name'])
        by_context.setdefault(str(Path(image['dockerfile']).parent), image['name'])
    hit = set()
    for p in paths:
        parts = Path(p).parts
        if not parts:
            continue
        for depth in (2, 1):
            key = '/'.join(parts[:depth])
            if key in by_context:
                hit.add(by_context[key])
                break
    return sorted(hit)


def select(explicit, paths, catalog, *, require_changed_image=False):
    if explicit:
        if explicit not in catalog:
            raise ValueError('unknown-image:' + explicit)
        if require_changed_image:
            changed = images_for_paths(paths, catalog)
            if changed and explicit not in changed:
                raise ValueError(f'unrelated-promotion-image:{explicit};changed={",".join(changed)}')
        return explicit, 'explicit'
    hit = images_for_paths(paths, catalog)
    if len(hit) == 1:
        return hit[0], 'inferred-from-diff'
    if len(hit) > 1:
        raise ValueError('multiple-images-changed:' + ','.join(hit))
    return FALLBACK_IMAGE, 'fallback-shared-change'


def plan(explicit, paths, catalog):
    """Return the complete, deterministic recipe and build dependency plan.

    A changed base affects all transitive consumers in the current catalog.
    build_plan adds their parents exactly once before each dependent recipe.
    Shared-only files do not imply a recipe change and retain fallback scope.
    This is a selection plan, not evidence of execution.
    """
    changed = images_for_paths(paths, catalog)
    affected = set(changed)
    while True:
        consumers = {name for name, image in catalog.items()
                     if affected.intersection(image['parents'])}
        expanded = affected | consumers
        if expanded == affected:
            break
        affected = expanded
    dependency_plan = _image_ci().plan
    if explicit:
        if explicit not in catalog:
            raise ValueError('unknown-image:' + explicit)
        covered = {image['name'] for image in dependency_plan(explicit, catalog)}
        omitted = sorted(affected - covered)
        if omitted:
            raise ValueError('incomplete-image-selection:' + explicit
                             + ';omitted=' + ','.join(omitted))
        selected, reason = [explicit], 'explicit'
    elif changed:
        selected, reason = sorted(affected), 'inferred-from-diff'
    else:
        selected, reason = [FALLBACK_IMAGE], 'fallback-shared-change'

    # Reuse the same dependency semantics as image_ci rather than introducing
    # a second catalog or a different definition of build parents.
    ordered, seen = [], set()
    for name in selected:
        for image in dependency_plan(name, catalog):
            if image['name'] not in seen:
                seen.add(image['name'])
                ordered.append(image)
    return {
        'selected_images': selected,
        'build_order': [image['name'] for image in ordered],
        'build_plan': ordered,
        'reason': reason,
        'changed_paths': len(paths),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--image', default='')
    parser.add_argument('--plan', action='store_true',
                        help='select every changed recipe and its build dependencies')
    parser.add_argument('--require-changed-image', action='store_true')
    parser.add_argument('--base', required=True, help='base ref, e.g. origin/development')
    parser.add_argument('--head', default='HEAD')
    args = parser.parse_args()
    catalog = _catalog()
    paths = changed_paths(args.base, args.head)
    try:
        if args.plan:
            from validation_context import resolve_revision
            result = plan(args.image, paths, catalog)
            result.update(schema_version=1, kind='image-validation-plan',
                          head_sha=resolve_revision(args.head), base_sha=resolve_revision(args.base),
                          platforms=sorted(_image_ci().platforms()))
            print(json.dumps(result, sort_keys=True))
            return
        image, reason = select(args.image, paths, catalog, require_changed_image=args.require_changed_image)
    except ValueError as exc:
        parser.error(str(exc))
    print(json.dumps({'image': image, 'reason': reason, 'changed_paths': len(paths)}))
    print(image, file=sys.stderr)


if __name__ == '__main__':
    main()
