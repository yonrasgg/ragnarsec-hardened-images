#!/usr/bin/env python3
"""Copy only the digest-checked release bytes named by the manifest for Jenkins."""
import hashlib
import json
from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from image_ci import require_index_manifest  # noqa: E402


def copy_release_artifacts(source, target):
    manifest = source / 'release.json'
    if not manifest.is_file() or manifest.is_symlink():
        raise ValueError('release-manifest-missing')
    manifest_bytes = manifest.read_bytes()
    release = json.loads(manifest_bytes)
    artifacts = {}
    for image in release['images']:
        name = image['name']
        if not re.fullmatch(r'ragnarsec-[a-z0-9-]+', name):
            raise ValueError('release-image-name')
        index_name = f'{name}.index.json'
        if image.get('index_manifest') != index_name or index_name in artifacts:
            raise ValueError('release-index-name')
        index = source / index_name
        if not index.is_file() or index.is_symlink():
            raise ValueError('release-index-missing')
        raw_index = index.read_bytes()
        index_ref = image.get('index')
        if (not isinstance(index_ref, str)
                or not re.fullmatch(re.escape('ghcr.io/yonrasgg/' + name)
                                    + r'@sha256:[a-f0-9]{64}', index_ref)
                or hashlib.sha256(raw_index).hexdigest() != index_ref.rsplit('@sha256:', 1)[1]):
            raise ValueError('release-index-bytes-mismatch')
        artifacts[index_name] = raw_index
        expected_refs = {}
        for platform, row in image['platforms'].items():
            if platform not in ('linux/amd64', 'linux/arm64'):
                raise ValueError('release-platform')
            expected_refs[platform] = row['digest']
            suffix = platform.split('/')[1]
            sbom_name = f'{name}.{suffix}.cdx.json'
            if row.get('sbom') != sbom_name or sbom_name in artifacts:
                raise ValueError('release-sbom-name')
            sbom = source / sbom_name
            if not sbom.is_file() or sbom.is_symlink():
                raise ValueError('release-sbom-missing')
            data = sbom.read_bytes()
            digest = hashlib.sha256(data).hexdigest()
            if digest != row.get('sbom_sha256') or len(data) != row.get('sbom_size_bytes'):
                raise ValueError('release-sbom-bytes-mismatch')
            artifacts[sbom_name] = data
        require_index_manifest(raw_index, index_ref, expected_refs)
    if not any(name.endswith('.cdx.json') for name in artifacts):
        raise ValueError('release-no-sboms')
    for name, data in artifacts.items():
        destination = target / name
        if destination.exists() or destination.is_symlink():
            raise ValueError('release-archive-target-exists')
        destination.write_bytes(data)
        destination.chmod(0o600)
        if hashlib.sha256(destination.read_bytes()).digest() != hashlib.sha256(data).digest():
            raise ValueError('release-archive-copy-mismatch')
    destination = target / 'release.json'
    if destination.exists() or destination.is_symlink():
        raise ValueError('release-archive-target-exists')
    destination.write_bytes(manifest_bytes)
    destination.chmod(0o600)
    if destination.read_bytes() != manifest_bytes:
        raise ValueError('release-archive-copy-mismatch')


if __name__ == '__main__':
    if len(sys.argv) != 3:
        raise SystemExit('usage: release_artifacts.py VALIDATION_OUTPUT ARCHIVE_DIRECTORY')
    copy_release_artifacts(Path(sys.argv[1]), Path(sys.argv[2]))
