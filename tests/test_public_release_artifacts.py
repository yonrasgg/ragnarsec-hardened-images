import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('release_artifacts', ROOT / 'tools/release_artifacts.py')
artifacts = importlib.util.module_from_spec(spec)
spec.loader.exec_module(artifacts)


class ReleaseArtifacts(unittest.TestCase):
    def _index(self, digests, *, docker=False):
        index_type = ('application/vnd.docker.distribution.manifest.list.v2+json' if docker
                      else 'application/vnd.oci.image.index.v1+json')
        child_type = ('application/vnd.docker.distribution.manifest.v2+json' if docker
                      else 'application/vnd.oci.image.manifest.v1+json')
        raw = (json.dumps({'schemaVersion': 2,
                           'mediaType': index_type,
                           'manifests': [{'mediaType': child_type, 'digest': digest,
                                          'platform': {'os': 'linux', 'architecture': platform.split('/')[1]}}
                                         for platform, digest in digests.items()]}) + '\n').encode()
        return raw, 'ghcr.io/yonrasgg/ragnarsec-node-exporter@sha256:' + hashlib.sha256(raw).hexdigest()

    def test_archives_exact_manifest_named_bytes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source, target = root / 'source', root / 'archive'
            source.mkdir()
            target.mkdir()
            name = 'ragnarsec-node-exporter.arm64.cdx.json'
            amd_name = 'ragnarsec-node-exporter.amd64.cdx.json'
            data = b'{ "bomFormat": "CycloneDX" }\n'
            (source / name).write_bytes(data)
            (source / amd_name).write_bytes(data)
            digests = {'linux/amd64': 'sha256:' + 'b' * 64,
                       'linux/arm64': 'sha256:' + 'a' * 64}
            raw_index, index_ref = self._index(digests, docker=True)
            (source / 'ragnarsec-node-exporter.index.json').write_bytes(raw_index)
            release = {'images': [{'name': 'ragnarsec-node-exporter',
                                   'index': index_ref,
                                   'index_manifest': 'ragnarsec-node-exporter.index.json',
                                   'platforms': {platform: {
                                       'digest': 'ghcr.io/yonrasgg/ragnarsec-node-exporter@' + digest,
                                       'sbom': 'ragnarsec-node-exporter.' + platform.split('/')[1] + '.cdx.json',
                                       'sbom_sha256': hashlib.sha256(data).hexdigest(),
                                       'sbom_size_bytes': len(data)}
                                       for platform, digest in digests.items()}}]}
            (source / 'release.json').write_text(json.dumps(release))
            artifacts.copy_release_artifacts(source, target)
            self.assertEqual((target / name).read_bytes(), data)
            self.assertEqual((target / amd_name).read_bytes(), data)
            self.assertEqual((target / 'ragnarsec-node-exporter.index.json').read_bytes(), raw_index)
            self.assertEqual((target / 'release.json').read_bytes(),
                             (source / 'release.json').read_bytes())

            (target / name).unlink()
            (target / amd_name).unlink()
            (target / 'ragnarsec-node-exporter.index.json').unlink()
            (target / 'release.json').unlink()
            (source / name).write_bytes(data + b' ')
            with self.assertRaisesRegex(ValueError, 'release-sbom-bytes-mismatch'):
                artifacts.copy_release_artifacts(source, target)
            self.assertEqual(list(target.iterdir()), [])

            (source / name).write_bytes(data)
            (source / 'ragnarsec-node-exporter.index.json').write_bytes(raw_index + b' ')
            with self.assertRaisesRegex(ValueError, 'release-index-bytes-mismatch'):
                artifacts.copy_release_artifacts(source, target)
            self.assertEqual(list(target.iterdir()), [])

    def test_rejects_missing_or_renamed_sbom(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source, target = root / 'source', root / 'archive'
            source.mkdir()
            target.mkdir()
            raw_index, index_ref = self._index({'linux/amd64': 'sha256:' + 'b' * 64,
                                                'linux/arm64': 'sha256:' + 'a' * 64})
            (source / 'ragnarsec-node-exporter.index.json').write_bytes(raw_index)
            release = {'images': [{'name': 'ragnarsec-node-exporter',
                                   'index': index_ref,
                                   'index_manifest': 'ragnarsec-node-exporter.index.json',
                                   'platforms': {'linux/arm64': {
                                       'digest': 'ghcr.io/yonrasgg/ragnarsec-node-exporter@sha256:' + 'a' * 64,
                                       'sbom': '../other.cdx.json',
                                       'sbom_sha256': '0' * 64,
                                       'sbom_size_bytes': 2}}}]}
            (source / 'release.json').write_text(json.dumps(release))
            with self.assertRaisesRegex(ValueError, 'release-sbom-name'):
                artifacts.copy_release_artifacts(source, target)
            self.assertEqual(list(target.iterdir()), [])

    def test_rejects_single_platform_archive(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source, target = root / 'source', root / 'archive'
            source.mkdir()
            target.mkdir()
            raw_index, index_ref = self._index({'linux/arm64': 'sha256:' + 'a' * 64})
            (source / 'ragnarsec-node-exporter.index.json').write_bytes(raw_index)
            name = 'ragnarsec-node-exporter.arm64.cdx.json'
            data = b'{}'
            (source / name).write_bytes(data)
            release = {'images': [{'name': 'ragnarsec-node-exporter',
                                   'index': index_ref,
                                   'index_manifest': 'ragnarsec-node-exporter.index.json',
                                   'platforms': {'linux/arm64': {
                                       'digest': 'ghcr.io/yonrasgg/ragnarsec-node-exporter@sha256:' + 'a' * 64,
                                       'sbom': name,
                                       'sbom_sha256': hashlib.sha256(data).hexdigest(),
                                       'sbom_size_bytes': len(data)}}}]}
            (source / 'release.json').write_text(json.dumps(release))
            with self.assertRaisesRegex(ValueError, 'index-requires-both-platforms'):
                artifacts.copy_release_artifacts(source, target)
            self.assertEqual(list(target.iterdir()), [])


if __name__ == '__main__':
    unittest.main()
