#!/usr/bin/env python3
"""Remove only bounded, local RagnarSec CI validation image references.

This helper does not prune BuildKit cache, volumes, containers, registries, or
unrelated image tags. The Jenkins pipeline verifies the rootless Docker
endpoint before invoking it.
"""
import argparse
import json
from pathlib import Path
import re
import shutil
import subprocess

from image_ci import REGISTRY, catalog as image_catalog


ARCHES = frozenset({"amd64", "arm64"})
SELECTIONS = ARCHES | {"all"}
BASE_TAG = re.compile(
    r"sha-[0-9a-f]{40}-[1-9][0-9]*(?:-[A-Za-z0-9_.-]+)?")
INVENTORY_FORMAT = (
    '{"Repository":{{json .Repository}},'
    '"Tag":{{json .Tag}},"ID":{{json .ID}}}')


def command(*args, capture=False):
    return subprocess.run(
        args, check=True, text=True, capture_output=capture)


def parse_inventory(raw):
    rows = []
    for line in raw.splitlines():
        if not line.strip():
            continue
        try:
            row = json.loads(line)
        except json.JSONDecodeError as error:
            raise ValueError("invalid-docker-image-inventory") from error
        if (not isinstance(row, dict)
                or set(row) != {"Repository", "Tag", "ID"}
                or any(not isinstance(row[key], str) or not row[key]
                       for key in row)):
            raise ValueError("invalid-docker-image-inventory")
        rows.append(row)
    return rows


def inventory():
    result = command(
        "docker", "image", "ls", "--all", "--no-trunc",
        "--format", INVENTORY_FORMAT, capture=True)
    return parse_inventory(result.stdout)


def docker_root():
    result = command(
        "docker", "info", "--format", "{{json .DockerRootDir}}",
        capture=True)
    try:
        value = json.loads(result.stdout)
    except json.JSONDecodeError as error:
        raise ValueError("invalid-docker-root") from error
    if not isinstance(value, str) or not value:
        raise ValueError("invalid-docker-root")
    path = Path(value)
    try:
        resolved = path.resolve(strict=True)
    except OSError as error:
        raise ValueError("invalid-docker-root") from error
    if (not path.is_absolute() or ".." in path.parts
            or path.is_symlink() or not path.is_dir()
            or resolved != path):
        raise ValueError("invalid-docker-root")
    return path


def _validated_base_tag(tag):
    if not isinstance(tag, str) or not BASE_TAG.fullmatch(tag):
        raise ValueError("invalid-ci-image-tag")
    return tag


def select_references(rows, *, catalog, arch, preserve_tag=None,
                      only_tag=None):
    if arch not in SELECTIONS:
        raise ValueError("invalid-ci-architecture")
    if preserve_tag is not None and only_tag is not None:
        raise ValueError("conflicting-ci-reclaim-selection")
    if preserve_tag is not None:
        preserve_tag = _validated_base_tag(preserve_tag)
    if only_tag is not None:
        only_tag = _validated_base_tag(only_tag)
    known = {REGISTRY + name for name in catalog}
    arches = ARCHES if arch == "all" else {arch}
    tag_patterns = [
        re.compile(BASE_TAG.pattern + "-" + re.escape(item))
        for item in arches
    ]
    preserve = {
        preserve_tag + "-" + item for item in arches
    } if preserve_tag else set()
    exact = {
        only_tag + "-" + item for item in arches
    } if only_tag else set()
    selected = set()
    for row in rows:
        if row["Repository"] not in known:
            continue
        tag = row["Tag"]
        if exact:
            if tag in exact:
                selected.add(row["Repository"] + ":" + tag)
        elif (any(pattern.fullmatch(tag) for pattern in tag_patterns)
              and tag not in preserve):
            selected.add(row["Repository"] + ":" + tag)
    return sorted(selected)


def _remove(references):
    for start in range(0, len(references), 64):
        command(
            "docker", "image", "rm", "--",
            *references[start:start + 64], capture=True)


def reclaim(*, catalog, arch, preserve_tag=None, only_tag=None,
            capacity_path=None, minimum_free=0):
    if minimum_free < 0:
        raise ValueError("invalid-minimum-free-bytes")
    if minimum_free and capacity_path is None:
        raise ValueError("capacity-path-required")
    before = (shutil.disk_usage(capacity_path).free
              if capacity_path is not None else None)
    selected = select_references(
        inventory(), catalog=catalog, arch=arch,
        preserve_tag=preserve_tag, only_tag=only_tag)
    _remove(selected)
    remaining = {
        row["Repository"] + ":" + row["Tag"] for row in inventory()
    }
    if remaining.intersection(selected):
        raise RuntimeError("ci-image-reclaim-incomplete")
    after = (shutil.disk_usage(capacity_path).free
             if capacity_path is not None else None)
    if minimum_free and after < minimum_free:
        raise RuntimeError("insufficient-ci-disk-capacity")
    result = {"removed": len(selected), "references": selected}
    if before is not None:
        result.update({"free_before": before, "free_after": after,
                       "minimum_free": minimum_free})
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="action", required=True)
    stale = subparsers.add_parser(
        "stale", help="Remove old exact CI refs and enforce free capacity")
    stale.add_argument("--arch", required=True, choices=sorted(SELECTIONS))
    stale.add_argument("--preserve-tag", required=True)
    stale.add_argument("--minimum-free-bytes", required=True, type=int)
    current = subparsers.add_parser(
        "current", help="Remove only refs from the named CI run")
    current.add_argument("--arch", required=True, choices=sorted(SELECTIONS))
    current.add_argument("--tag", required=True)
    args = parser.parse_args()
    names = set(image_catalog())
    if args.action == "stale":
        result = reclaim(
            catalog=names,
            arch=args.arch,
            preserve_tag=args.preserve_tag,
            capacity_path=docker_root(),
            minimum_free=args.minimum_free_bytes,
        )
    else:
        result = reclaim(
            catalog=names,
            arch=args.arch,
            only_tag=args.tag,
        )
    print("CI_DOCKER_RECLAIM " + json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, RuntimeError,
            subprocess.CalledProcessError):
        raise SystemExit(
            "STOP: bounded CI image reclaim failed; "
            "no cache, volume, container, or registry fallback")
