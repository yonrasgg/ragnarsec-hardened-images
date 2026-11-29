"""Stage the official Trivy Java index in a private, per-build cache."""

from datetime import datetime, timezone
import hashlib
from http.client import HTTPException
import json
from pathlib import Path
import re
import shutil
import tarfile
from tempfile import TemporaryDirectory
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener


REGISTRY = 'ghcr.io'
REPOSITORY = 'aquasecurity/trivy-java-db'
JAVA_DB = f'{REGISTRY}/{REPOSITORY}:1'
MEDIA_TYPE = 'application/vnd.aquasec.trivy.javadb.layer.v1.tar+gzip'
CDN = 'pkg-containers.githubusercontent.com'
CHUNK_SIZE = 128 * 1024 * 1024
IO_SIZE = 1024 * 1024


class RegistryRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        url = urlsplit(newurl)
        if (url.scheme != 'https' or url.hostname != CDN or url.port not in (None, 443)
                or url.username is not None or urlsplit(req.full_url).hostname != REGISTRY
                or not req.get_header('Range')):
            raise ValueError('java-db-unexpected-registry-redirect')
        return Request(newurl, headers={'Range': req.get_header('Range')})


def _token(opener):
    with opener.open(f'https://{REGISTRY}/token?scope=repository:{REPOSITORY}:pull&service={REGISTRY}',
                     timeout=30) as response:
        return json.loads(response.read(65536))['token']


def _manifest(opener):
    request = Request(f'https://{REGISTRY}/v2/{REPOSITORY}/manifests/1', headers={
        'Authorization': f'Bearer {_token(opener)}',
        'Accept': 'application/vnd.oci.image.manifest.v1+json',
    })
    with opener.open(request, timeout=30) as response:
        data = response.read(65537)
        digest = 'sha256:' + hashlib.sha256(data).hexdigest()
        if len(data) > 65536 or response.headers.get('Docker-Content-Digest') != digest:
            raise ValueError('java-db-manifest-digest-mismatch')
    layers = json.loads(data)['layers']
    if len(layers) != 1 or layers[0]['mediaType'] != MEDIA_TYPE:
        raise ValueError('java-db-unexpected-layer-type')
    layer = layers[0]
    if (not re.fullmatch(r'sha256:[0-9a-f]{64}', layer['digest'])
            or type(layer['size']) is not int or not 0 < layer['size'] <= 4 * 1024**3):
        raise ValueError('java-db-invalid-layer-descriptor')
    return digest, layer['digest'], layer['size']


def _download(opener, archive, digest, size):
    url = f'https://{REGISTRY}/v2/{REPOSITORY}/blobs/{digest}'
    with archive.open('w+b') as output:
        for start in range(0, size, CHUNK_SIZE):
            end = min(start + CHUNK_SIZE, size) - 1
            expected = f'bytes {start}-{end}/{size}'
            for attempt in range(3):
                output.seek(start)
                output.truncate()
                try:
                    request = Request(url, headers={
                        'Authorization': f'Bearer {_token(opener)}',
                        'Range': f'bytes={start}-{end}',
                    })
                    with opener.open(request, timeout=60) as response:
                        if response.status != 206 or response.headers.get('Content-Range') != expected:
                            raise ValueError('java-db-range-mismatch')
                        remaining = end - start + 1
                        while remaining:
                            data = response.read(min(remaining, IO_SIZE))
                            if not data:
                                raise EOFError('java-db-range-truncated')
                            output.write(data)
                            remaining -= len(data)
                        if response.read(1):
                            raise ValueError('java-db-range-oversized')
                    break
                except (HTTPError, URLError, HTTPException, ConnectionError, TimeoutError, EOFError) as error:
                    if isinstance(error, HTTPError):
                        error.close()
                    if attempt == 2:
                        raise RuntimeError(f'java-db-range-failed-at-{start}') from None
                    time.sleep(2 ** attempt)
        output.seek(0)
        if 'sha256:' + hashlib.file_digest(output, 'sha256').hexdigest() != digest:
            raise ValueError('java-db-layer-digest-mismatch')


def _extract(archive, destination):
    # The cache consumes two regular files. Never extract archive paths or links.
    limits = {'metadata.json': 65536, 'trivy-java.db': 8 * 1024**3}
    with tarfile.open(archive, 'r|gz') as files:
        for entry in files:
            name = entry.name.removeprefix('./')
            if not entry.isfile() or not 0 < entry.size <= limits.pop(name, 0):
                raise ValueError('java-db-unexpected-archive-member')
            with files.extractfile(entry) as data, (destination / name).open('xb') as output:
                shutil.copyfileobj(data, output, IO_SIZE)
    if limits:
        raise ValueError('java-db-missing-archive-member')
    meta = json.loads((destination / 'metadata.json').read_text())
    if meta.get('Version') != 1 or datetime.fromisoformat(meta['NextUpdate']) <= datetime.now(timezone.utc):
        raise ValueError('java-db-invalid-or-expired-metadata')
    with (destination / 'trivy-java.db').open('rb') as db:
        if db.read(16) != b'SQLite format 3\x00':
            raise ValueError('java-db-invalid-sqlite-header')


def prefetch(cache_dir):
    cache = Path(cache_dir)
    cache.mkdir(mode=0o700, parents=True, exist_ok=True)
    opener = build_opener(RegistryRedirect())
    try:
        manifest, digest, size = _manifest(opener)
    except (HTTPError, URLError, HTTPException, ConnectionError, TimeoutError) as error:
        if isinstance(error, HTTPError):
            error.close()
        raise RuntimeError('java-db-registry-metadata-download-failed') from None
    print(f'JAVA_DB_DOWNLOAD manifest={manifest} layer={digest} bytes={size}', flush=True)
    with TemporaryDirectory(prefix='.java-db-', dir=cache) as work:
        archive = Path(work) / 'java-db.tar.gz'
        destination = Path(work) / 'verified'
        destination.mkdir(mode=0o700)
        _download(opener, archive, digest, size)
        _extract(archive, destination)
        destination.rename(cache / 'java-db')
    print(f'JAVA_DB_READY manifest={manifest} layer={digest}', flush=True)
