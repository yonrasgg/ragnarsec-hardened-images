#!/usr/bin/env python3
"""Bounded multi-arch image validation.

Runner requirements: Linux with buildx. The dedicated native AArch64 runner
is limited to linux/arm64; x86_64 still requires binfmt for ARM64 targets.
No production hosts, deployment, global Docker cleanup or caches.
"""
import argparse
import base64
import binascii
import datetime
import gzip
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile
from urllib.parse import unquote

ROOT = Path(__file__).resolve().parents[1]
REGISTRY = 'ghcr.io/yonrasgg/'
sys.path.insert(0, str(Path(__file__).resolve().parent))
import image_policy as policy  # noqa: E402
import trivy_java_db  # noqa: E402

# Default keeps the previous behaviour explicit instead of implicit.
DEFAULT_PLATFORMS = ('linux/amd64', 'linux/arm64')
ALLOWED_PLATFORMS = {'linux/amd64': 'amd64', 'linux/arm64': 'arm64'}
QEMU_HANDLERS = {'amd64': 'qemu-x86_64', 'arm64': 'qemu-aarch64'}
BASE_MIN_APK_PACKAGES = {'alpine-baselayout-data', 'alpine-release',
                         'ca-certificates-bundle', 'musl', 'tini'}
VEX_DIR = 'vex'
VEX_SUFFIX = '.openvex.json'
VEX_STATUSES = {'not_affected', 'affected', 'fixed', 'under_investigation'}
VEX_JUSTIFICATIONS = {'component_not_present', 'vulnerable_code_not_present',
                      'vulnerable_code_not_in_execute_path',
                      'vulnerable_code_cannot_be_controlled_by_adversary',
                      'inline_mitigations_already_exist'}
SBOM_BYTES_PREDICATE_TYPE = ('https://github.com/yonrasgg/'
                             'ragnarsec-hardened-images/attestations/sbom-bytes/v1')
CYCLONEDX_PREDICATE_TYPE = 'https://cyclonedx.org/bom'


def platforms():
    raw = os.environ.get('PLATFORMS', ','.join(DEFAULT_PLATFORMS))
    items = [p.strip() for p in raw.split(',') if p.strip()]
    if not items:
        raise ValueError('no-platforms')
    unknown = [p for p in items if p not in ALLOWED_PLATFORMS]
    if unknown:
        raise ValueError('unsupported-platform:' + ','.join(unknown))
    if len(set(items)) != len(items):
        raise ValueError('duplicate-platform')
    return items


def catalog():
    result = {}
    for dockerfile in sorted(ROOT.glob('*/Dockerfile')) + sorted(ROOT.glob('plane/*/Dockerfile')):
        relative = dockerfile.relative_to(ROOT)
        name = 'ragnarsec-' + ('plane-' + dockerfile.parent.name if relative.parts[0] == 'plane' else dockerfile.parent.name)
        parents = re.findall(r'^FROM\s+ghcr\.io/yonrasgg/(ragnarsec-[\w-]+):\$\{BASE_TAG\}', dockerfile.read_text(), re.M)
        result[name] = {'name': name, 'context': '.' if relative.parts[0] == 'plane' else dockerfile.parent.name,
                        'dockerfile': relative.as_posix(), 'parents': list(dict.fromkeys(parents))}
    return result


def plan(selected, images=None):
    images = catalog() if images is None else images
    ordered, visiting, done = [], set(), set()

    def visit(name):
        if name not in images:
            raise ValueError('unknown-image')
        if name in visiting:
            raise ValueError('dependency-cycle')
        if name in done:
            return
        visiting.add(name)
        for parent in images[name]['parents']:
            visit(parent)
        visiting.remove(name)
        done.add(name)
        ordered.append(images[name])

    visit(selected)
    return ordered


def validation_plan(path):
    """Recompute a frozen complete plan from immutable Git inputs and this catalog."""
    if path.is_symlink() or not path.is_file():
        raise ValueError('unsafe-validation-plan')
    data = json.loads(path.read_text())
    if data.get('schema_version') != 1 or data.get('kind') != 'image-validation-plan':
        raise ValueError('unsupported-validation-plan')
    if not all(re.fullmatch(r'[0-9a-f]{40}', data.get(k, '')) for k in ('head_sha', 'base_sha')):
        raise ValueError('invalid-plan-revision')
    if command('git', 'rev-parse', '--verify', 'HEAD', capture=True).stdout.strip() != data['head_sha']:
        raise ValueError('plan-checkout-mismatch')
    from select_image import plan as select_plan, changed_paths
    roots = data.get('selected_images')
    if not isinstance(roots, list) or not roots or any(not isinstance(i, str) for i in roots):
        raise ValueError('invalid-plan-images')
    explicit = roots[0] if data.get('reason') == 'explicit' and len(roots) == 1 else ''
    expected = select_plan(explicit, changed_paths(data['base_sha'], data['head_sha']), catalog())
    if any(data.get(key) != value for key, value in expected.items()):
        raise ValueError('incomplete-or-changed-validation-plan')
    targets = data.get('platforms')
    if (not isinstance(targets, list) or not targets or len(set(targets)) != len(targets)
            or any(p not in ALLOWED_PLATFORMS for p in targets)):
        raise ValueError('invalid-plan-platforms')
    return data


def planned_images(selected, binding=None):
    return binding['build_plan'] if binding is not None else plan(selected)


def command(*args, capture=False):
    return subprocess.run(args, cwd=ROOT, check=True, text=True, capture_output=capture)


def command_bytes(*args):
    return subprocess.run(args, cwd=ROOT, check=True, capture_output=True).stdout


def archive_layer_bytes(fileobj, platform):
    """Count uncompressed layer blobs once as listed in the saved image."""
    with tarfile.open(fileobj=fileobj, mode='r:') as archive:
        def member(name):
            item = archive.getmember(name)
            if not item.isfile():
                raise ValueError('budget-image-archive-not-a-file')
            return archive.extractfile(item)

        with member('manifest.json') as manifest_file:
            manifests = json.load(manifest_file)
        if not isinstance(manifests, list) or len(manifests) != 1:
            raise ValueError('budget-image-archive-requires-one-image')
        image = manifests[0]
        with member(image['Config']) as config_file:
            config = json.load(config_file)
        if (config.get('os'), config.get('architecture')) != tuple(platform.split('/')):
            raise ValueError('budget-image-platform-mismatch')
        layers = image['Layers']
        rootfs = config['rootfs']
        diff_ids = rootfs['diff_ids']
        if rootfs.get('type') != 'layers' or len(layers) != len(diff_ids):
            raise ValueError('budget-image-layer-count-mismatch')
        size = 0
        for name, expected in zip(layers, diff_ids):
            with member(name) as data:
                magic = data.read(2)
                data.seek(0)
                stream = gzip.GzipFile(fileobj=data) if magic == b'\x1f\x8b' else data
                digest = hashlib.sha256()
                with stream:
                    for chunk in iter(lambda: stream.read(1024 * 1024), b''):
                        size += len(chunk)
                        digest.update(chunk)
                if 'sha256:' + digest.hexdigest() != expected:
                    raise ValueError('budget-layer-digest-mismatch')
        return size


def image_layer_bytes(ref, platform, output):
    # The image archive stays under the per-run workspace and is closed on error.
    with tempfile.TemporaryFile(dir=output) as archive:
        subprocess.run(('docker', 'image', 'save', '--platform', platform, ref),
                       cwd=ROOT, check=True, stdout=archive)
        archive.seek(0)
        return archive_layer_bytes(archive, platform)


def require_platforms_available(targets):
    host = os.uname().machine
    if host == 'aarch64':
        if tuple(targets) != ('linux/arm64',):
            raise ValueError('native-arm64-runner-requires-linux-arm64')
        return
    if host != 'x86_64':
        raise ValueError('unsupported-ci-host-arch:' + host)
    for platform in targets:
        arch = ALLOWED_PLATFORMS[platform]
        if arch == 'amd64':
            continue
        marker = Path('/proc/sys/fs/binfmt_misc') / QEMU_HANDLERS[arch]
        if not marker.exists():
            raise ValueError('platform-not-native-and-not-emulated:' + platform)


def require_local_parent_builder():
    """The docker driver shares --load images with dependent FROM instructions."""
    info = command('docker', 'buildx', 'inspect', capture=True).stdout
    driver = re.search(r'^Driver:[ \t]*(\S+)[ \t]*$', info, re.M)
    if not driver or driver.group(1) != 'docker':
        raise ValueError('builder-must-use-docker-driver')


def add_npm_runtime_components(image_id, sbom):
    """Record compiled/copied binaries not attributed to APK or language packages."""
    if not re.fullmatch(r'sha256:[0-9a-f]{64}', image_id):
        raise ValueError('invalid-npm-image-id')
    spec = json.loads((ROOT / 'nginx-proxy-manager' / 'runtime-components.json').read_text())
    paths = [component['path'] for component in spec]
    if len(set(paths)) != len(paths) or not all(re.fullmatch(r'/[a-zA-Z0-9_/.-]+', p) for p in paths):
        raise ValueError('invalid-npm-component-path')
    output = command('docker', 'run', '--rm', '--pull', 'never', '--network', 'none', '--read-only',
                     '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges', '--entrypoint',
                     '/bin/busybox', image_id, 'sha256sum', *paths, capture=True).stdout
    hashes = {}
    for line in output.splitlines():
        digest, path = line.split(maxsplit=1)
        if not re.fullmatch(r'[0-9a-f]{64}', digest) or path not in paths or path in hashes:
            raise ValueError('invalid-npm-component-hash')
        hashes[path] = digest
    if set(hashes) != set(paths):
        raise ValueError('incomplete-npm-component-hashes')
    document = json.loads(sbom.read_text())
    components = document.setdefault('components', [])
    root = document['metadata']['component']['bom-ref']
    dependencies = document['dependencies']
    root_node = next(node for node in dependencies if node['ref'] == root)
    for component in spec:
        if any(x.get('purl') == component['purl'] for x in components):
            raise ValueError('duplicate-npm-runtime-purl:' + component['purl'])
        filename = component['path']
        bom_ref = 'ragnarsec:runtime:' + filename
        components.append({**{k: component[k] for k in ('name', 'version', 'type', 'purl')},
                           'bom-ref': bom_ref,
                           'hashes': [{'alg': 'SHA-256', 'content': hashes[filename]}],
                           'externalReferences': [{'type': 'website', 'url': component['source']}],
                           'properties': [{'name': 'ragnarsec:image:path', 'value': filename}]})
        root_node.setdefault('dependsOn', []).append(bom_ref)
        dependencies.append({'ref': bom_ref, 'dependsOn': []})
    sbom.write_text(json.dumps(document, indent=2) + '\n')


def _build_args(image, tag, platform):
    revision = os.environ.get('GIT_COMMIT') or os.environ.get('GITHUB_SHA')
    metadata = ()
    if image['dockerfile'] == 'socket-proxy/Dockerfile':
        checkout, epoch = command('git', 'show', '-s', '--format=%H%n%ct', 'HEAD',
                                  capture=True).stdout.splitlines()
        if revision and revision != checkout:
            raise ValueError('socket-proxy-build-revision-mismatch')
        revision = checkout
        metadata = ('--build-arg', 'VERSION=sha-' + revision,
                    '--build-arg', 'SOURCE_DATE_EPOCH=' + epoch)
    return (*build_proxy_args(), *metadata, '--build-arg', 'BASE_TAG=' + tag,
            '--build-arg', 'BUILD_DATE=' + os.environ.get('BUILD_DATE', '1970-01-01T00:00:00Z'),
            '--build-arg', 'VCS_REF=' + (revision or 'local'),
            '-f', image['dockerfile'], image['context'])


EGRESS_MANIFEST = ROOT / 'tools' / 'build-egress.json'
_URL_HOST = re.compile(r'https://([a-z0-9.-]+\.[a-z]{2,})(?=[/:\s"\'`)]|$)', re.I)
_CONTEXT_SUFFIXES = ('.sh', '.cjs', '.js', '.py', '.txt', '.patch')


def build_egress_hosts(image):
    """Hostnames a recipe's build may contact over HTTPS: URL literals in the Dockerfile and
    its context scripts, plus implicit package sources inferred from base images and
    package managers (declared in tools/build-egress.json ``implicit_by_base``)."""
    manifest = json.loads(EGRESS_MANIFEST.read_text())
    implicit = manifest.get('implicit_by_base', {})
    dockerfile_path = ROOT / image['dockerfile']
    dockerfile = dockerfile_path.read_text(errors='replace')
    context = ROOT / image['context']
    files = [dockerfile_path] + sorted(f for f in context.iterdir()
                                       if f.is_file() and f.suffix in _CONTEXT_SUFFIXES)
    hosts = set()
    for f in files:
        hosts.update(h.lower() for h in _URL_HOST.findall(f.read_text(errors='replace')))
    bases = [b.lower() for b in re.findall(
        r'^FROM\s+(?:docker\.io/)?(?:library/)?'
        r'([a-z0-9][a-z0-9._/-]*(?::[a-z0-9_][a-z0-9_.-]*)?)', dockerfile, re.M | re.I)]
    for base in bases:
        if base.startswith('alpine'):
            hosts.update(implicit.get('alpine', []))
        if base.startswith(('debian', 'ubuntu')):
            hosts.update(implicit.get('debian', []))
        if re.match(r'node:.*-alpine', base):
            hosts.update(implicit.get('node:*-alpine', []))
    if re.search(r'\bapk\s+add\b', dockerfile):
        hosts.update(implicit.get('alpine', []))
    if re.search(r'\bapt-get\s+(?:update|install)\b', dockerfile):
        hosts.update(implicit.get('debian', []))
    if re.search(r'\byarn(?:\.js)?\s+install\b', dockerfile):
        hosts.update(implicit.get('yarn', []))
    if re.search(r'\bpip3?\b[^\n]*\binstall\b', dockerfile):
        hosts.update(implicit.get('pip', []))
    return sorted(hosts)


def check_build_egress(images):
    """Pre-flight for the build agents' egress proxy. Fails when any planned recipe needs a
    host that tools/build-egress.json does not allow. Never widens egress by itself: the
    manifest and the proxy allowlist are changed together under CHG-CI-003."""
    manifest = json.loads(EGRESS_MANIFEST.read_text())
    allowed = {h.lower() for h in manifest['allowed_hosts']}
    if any(not re.fullmatch(r'[a-z0-9.-]+\.[a-z]{2,}', h) or '*' in h for h in allowed):
        raise ValueError('build-egress-manifest-requires-exact-hosts')
    missing = {image['name']: sorted(set(build_egress_hosts(image)) - allowed) for image in images}
    missing = {k: v for k, v in missing.items() if v}
    if missing:
        raise ValueError('build-egress-not-allowlisted:' + json.dumps(missing, sort_keys=True))
    return sorted(allowed)


def staging_egress_required():
    return os.environ.get('RAGNARSEC_REQUIRE_STAGE_EGRESS') == '1'


def build_proxy_args():
    """Explicit proxy for RUN, separate from the daemon and Jenkins proxy."""
    proxy = os.environ.get('RAGNARSEC_BUILD_PROXY', '')
    if not proxy and not staging_egress_required():
        return ()
    endpoint = re.fullmatch(r'http://([0-9.]+):([0-9]{1,5})', proxy)
    if not endpoint:
        raise ValueError('build-proxy-requires-private-ipv4-endpoint')
    address = ipaddress.IPv4Address(endpoint[1])
    if not (address.is_private and not address.is_loopback and not address.is_link_local
            and not address.is_unspecified and not address.is_reserved
            and 1 <= int(endpoint[2]) <= 65535):
        raise ValueError('build-proxy-requires-private-ipv4-endpoint')
    settings = {'HTTP_PROXY': proxy, 'HTTPS_PROXY': proxy, 'NO_PROXY': ''}
    return tuple(arg for key, value in settings.items() for name in (key, key.lower())
                 for arg in ('--build-arg', f'{name}={value}'))


TRIVY_TIMEOUT = '20m'


def trivy_db_args():
    if staging_egress_required():
        return ('--db-repository', 'ghcr.io/aquasecurity/trivy-db:2',
                '--java-db-repository', trivy_java_db.JAVA_DB)
    return ()


def trivy_checks_args():
    if staging_egress_required():
        return ('--checks-bundle-repository', 'ghcr.io/aquasecurity/trivy-checks:0')
    return ()


def require_base_min_inventory(sbom):
    """A green scan is meaningless if the runtime's APK packages are invisible."""
    components = json.loads(sbom.read_text()).get('components') or []
    apk = [c for c in components if (c.get('purl') or '').startswith('pkg:apk/alpine/')]
    names = [c.get('name') for c in apk]
    if (set(names) != BASE_MIN_APK_PACKAGES or len(names) != len(BASE_MIN_APK_PACKAGES)
            or any(not c.get('version') for c in apk)
            or not any(c.get('name') == 'alpine' for c in components)):
        raise ValueError('base-min-sbom-package-inventory-mismatch')


def vex_path(name):
    """Return the reviewed VEX document for one catalog image, if any."""
    if name not in catalog():
        raise ValueError('unknown-image')
    path = ROOT / VEX_DIR / (name + VEX_SUFFIX)
    return path if path.is_file() else None


def require_vex(path):
    """Reject broad or undocumented suppressions before Trivy sees them."""
    doc = json.loads(path.read_text())
    if not isinstance(doc, dict):
        raise ValueError('vex-not-object')
    if not isinstance(doc.get('@context'), str) or 'openvex.dev/ns/' not in doc['@context']:
        raise ValueError('vex-context')
    for field in ('@id', 'author'):
        if not isinstance(doc.get(field), str) or not doc[field].strip():
            raise ValueError('vex-' + field.lstrip('@'))
    timestamp = doc.get('timestamp')
    if not isinstance(timestamp, str):
        raise ValueError('vex-timestamp')
    try:
        parsed = datetime.datetime.fromisoformat(timestamp.replace('Z', '+00:00'))
    except ValueError:
        raise ValueError('vex-timestamp')
    if parsed.tzinfo is None:
        raise ValueError('vex-timestamp')
    if not isinstance(doc.get('version'), int) or isinstance(doc['version'], bool) or doc['version'] < 1:
        raise ValueError('vex-version')
    statements = doc.get('statements')
    if not isinstance(statements, list) or not statements:
        raise ValueError('vex-statements')
    for statement in statements:
        if not isinstance(statement, dict):
            raise ValueError('vex-statement')
        vulnerability = statement.get('vulnerability')
        name = vulnerability.get('name') if isinstance(vulnerability, dict) else None
        if not isinstance(name, str) or not re.fullmatch(
                r'(?:CVE-\d{4}-\d{4,}|GHSA(?:-[a-z0-9]{4}){3})', name, re.I):
            raise ValueError('vex-vulnerability')
        products = statement.get('products')
        if not isinstance(products, list) or len(products) != 1:
            raise ValueError('vex-products')
        purl = products[0].get('@id') if isinstance(products[0], dict) else None
        if (not isinstance(purl, str) or not purl.startswith('pkg:')
                or '?' in purl or '#' in purl or purl.count('@') != 1):
            raise ValueError('vex-product')
        name_part, version = purl[4:].split('@', 1)
        if '/' not in name_part:
            raise ValueError('vex-product')
        package_type, name = name_part.split('/', 1)
        if not re.fullmatch(r'[a-z][a-z0-9.+-]*', package_type):
            raise ValueError('vex-product')
        name, version = unquote(name), unquote(version)
        if not re.fullmatch(r'@?[A-Za-z0-9][A-Za-z0-9._~/-]*', name):
            raise ValueError('vex-product')
        if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._+-]*', version):
            raise ValueError('vex-product-range')
        status = statement.get('status')
        if status not in VEX_STATUSES:
            raise ValueError('vex-status')
        impact = statement.get('impact_statement')
        if not isinstance(impact, str) or not impact.strip():
            raise ValueError('vex-impact')
        if status == 'not_affected':
            if statement.get('justification') not in VEX_JUSTIFICATIONS:
                raise ValueError('vex-justification')
        elif status == 'affected':
            action = statement.get('action_statement')
            if not isinstance(action, str) or not action.strip():
                raise ValueError('vex-action')


def _vex_snapshot(name, output):
    """Freeze the reviewed VEX once; the scanner must read exactly these bytes."""
    path = vex_path(name)
    if path is None:
        return {}, None
    require_vex(path)
    data = path.read_bytes()
    snapshot = output / (name + VEX_SUFFIX)
    snapshot.write_bytes(data)
    return ({'vex': path.relative_to(ROOT).as_posix(),
             'vex_sha256': hashlib.sha256(data).hexdigest()}, str(snapshot))


def validate(selected, tag, output, *, binding=None):
    build_proxy_args()
    db_args = trivy_db_args()
    if not re.fullmatch(r'[a-z0-9][a-z0-9_.-]{0,119}', tag):
        raise ValueError('invalid-image-tag')
    targets = platforms()
    if binding is not None and not set(targets).issubset(binding['platforms']):
        raise ValueError('validation-platform-outside-plan')
    require_platforms_available(targets)
    require_local_parent_builder()
    command('python3', 'tools/publication_guard.py', '.', '--history')
    output.mkdir(mode=0o700, exist_ok=False)
    receipts = []
    exception_registry = ROOT / VEX_DIR / 'exceptions.json'
    registry_problems = policy.check_exceptions(exception_registry)
    if registry_problems:
        raise ValueError('exception-registry:' + ','.join(registry_problems))
    budgets_path = ROOT / 'budgets.json'
    budgeted_images = json.loads(budgets_path.read_text())
    overrides_path = ROOT / 'budget-overrides.json'
    if overrides_path.is_file():
        budgeted_images.update(json.loads(overrides_path.read_text()))
    if db_args and any(i['name'] == 'ragnarsec-rabbitmq'
                       for i in planned_images(selected, binding)):
        # Keep each request below the transfer duration observed on this runner.
        trivy_java_db.prefetch(os.environ['TRIVY_CACHE_DIR'])
    for image in planned_images(selected, binding):
        name = image['name']
        test = ROOT / 'tests' / (name + '.yaml')
        if not test.is_file():
            raise ValueError('missing-structure-test')
        vex, vex_file = _vex_snapshot(name, output)
        if vex_file:
            unregistered = policy.unregistered_vex_statements(vex_file, exception_registry)
            if unregistered:
                raise ValueError('vex-unregistered:' + ','.join(unregistered))
        command('hadolint', '--ignore', 'DL3007', '--failure-threshold', 'warning', image['dockerfile'])
        problems = policy.check_dockerfile(ROOT / image['dockerfile'])
        cfg = json.loads((ROOT / 'policy.json').read_text())
        if problems and name in cfg.get('enforce', []):
            raise ValueError('dockerfile-policy:' + ','.join(problems))
        elif problems:
            print('POLICY_WARN ' + name + ' ' + ','.join(problems))
        for platform in targets:
            suffix = ALLOWED_PLATFORMS[platform]
            ref = REGISTRY + name + ':' + tag + '-' + suffix
            # buildx --load supports one platform per invocation; this keeps the
            # structure test and the scanner honest about the exact bytes.
            # Disable Buildx attestations: with a containerd store, even a single
            # platform otherwise pushes an index (runtime + provenance) rather
            # than the manifest that the publish/signing checks expect. Trivy
            # generates the SBOM; Cosign signs and attests the validated result.
            # Parents are tagged with the platform suffix, so BASE_TAG must match
            # that suffix or dependent recipes would look for a tag never built.
            command('docker', 'buildx', 'build', '--platform', platform,
                    '--provenance=false', '--sbom=false', '--load',
                    '-t', ref, *_build_args(image, tag + '-' + suffix, platform))
            image_id = command('docker', 'image', 'inspect', '--format={{.Id}}', ref, capture=True).stdout.strip()
            if name in budgeted_images:
                size = image_layer_bytes(ref, platform, output)
                print(f'IMAGE_LAYER_BYTES {name} {platform} {size}')
                over = policy.check_budget(name, size, budgets_path, budgeted_images)
                if over:
                    raise ValueError(over[0])
            command('container-structure-test', 'test', '--platform', platform,
                    '--image', ref, '--config', str(test))
            if name == 'ragnarsec-nginx-proxy-manager':
                command('bash', str(ROOT / 'nginx-proxy-manager' / 'test-runtime.sh'), image_id)
            waiver = ROOT / VEX_DIR / (name + '.trivyignore')
            # A slow registry must not turn a clean image into a gate failure:
            # Trivy's default 5m timeout covers the vulnerability DB download.
            scan = ['trivy', 'image', '--timeout', TRIVY_TIMEOUT, *db_args, *trivy_checks_args(),
                    '--scanners', 'vuln,secret,misconfig', '--severity', 'HIGH,CRITICAL',
                    '--exit-code', '1', '--exit-on-eol', '1', '--image-config-scanners',
                    'misconfig,secret', '--ignorefile',
                    str(waiver) if waiver.is_file() else '/dev/null']
            if vex_file:
                scan += ['--vex', vex_file]
            command(*scan, ref)
            command('trivy', 'image', '--timeout', TRIVY_TIMEOUT, *db_args, '--scanners', 'license', '--format', 'table', '--exit-code', '0', ref)
            sbom = output / (name + '.' + suffix + '.cdx.json')
            command('trivy', 'image', '--timeout', TRIVY_TIMEOUT, *db_args, '--format', 'cyclonedx', '--output', str(sbom), ref)
            if name == 'ragnarsec-base-min':
                require_base_min_inventory(sbom)
            if name == 'ragnarsec-nginx-proxy-manager':
                add_npm_runtime_components(image_id, sbom)
            receipts.append({'ref': ref, 'name': name, 'platform': platform, 'id': image_id,
                             'sbom': sbom.name,
                             'sbom_sha256': hashlib.sha256(sbom.read_bytes()).hexdigest(),
                             **vex})
    (output / 'validated.json').write_text(json.dumps(receipts, indent=2) + '\n')
    print(json.dumps({'validated_images': len(receipts), 'platforms': targets, 'published': False}))


def _inspect(ref):
    data = json.loads(command('docker', 'buildx', 'imagetools', 'inspect', ref,
                              '--format', '{{json .Manifest}}', capture=True).stdout)
    digest = data.get('digest')
    if not digest or not re.fullmatch(r'sha256:[a-f0-9]{64}', digest):
        raise ValueError('index-digest-unconfirmed')
    repository = ref.rsplit(':', 1)[0]
    per_platform = {}
    for item in data.get('manifests') or []:
        platform = item.get('platform') or {}
        key = platform.get('os', '') + '/' + platform.get('architecture', '')
        if key in ALLOWED_PLATFORMS and item.get('digest'):
            per_platform[key] = repository + '@' + item['digest']
    return repository + '@' + digest, per_platform


def require_index_manifest(raw, index, expected_refs):
    """Prove each released platform digest is in the exact registry index/list."""
    if set(expected_refs) != set(DEFAULT_PLATFORMS):
        raise ValueError('index-requires-both-platforms')
    repository, separator, digest = index.partition('@sha256:')
    if not separator or hashlib.sha256(raw).hexdigest() != digest:
        raise ValueError('index-raw-digest-mismatch')
    try:
        manifest = json.loads(raw)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ValueError('index-raw-invalid-json') from error
    child_media_types = {
        'application/vnd.oci.image.index.v1+json':
            'application/vnd.oci.image.manifest.v1+json',
        'application/vnd.docker.distribution.manifest.list.v2+json':
            'application/vnd.docker.distribution.manifest.v2+json',
    }
    if not isinstance(manifest, dict) or manifest.get('schemaVersion') != 2:
        raise ValueError('index-raw-schema-invalid')
    index_media_type = manifest.get('mediaType')
    child_media_type = (child_media_types.get(index_media_type)
                        if isinstance(index_media_type, str) else None)
    if child_media_type is None:
        raise ValueError('index-raw-media-type-unsupported')
    descriptors = manifest.get('manifests')
    if not isinstance(descriptors, list) or len(descriptors) != len(expected_refs):
        raise ValueError('index-platform-count-mismatch')
    found = {}
    for descriptor in descriptors:
        if not isinstance(descriptor, dict):
            raise ValueError('index-platform-descriptor')
        if descriptor.get('mediaType') != child_media_type:
            raise ValueError('index-platform-media-type-mismatch')
        platform = descriptor.get('platform')
        if not isinstance(platform, dict):
            raise ValueError('index-platform-descriptor')
        name = platform.get('os', '') + '/' + platform.get('architecture', '')
        if name in found or name not in expected_refs:
            raise ValueError('index-platform-duplicate-or-unexpected')
        platform_digest = descriptor.get('digest')
        if (not isinstance(platform_digest, str)
                or not re.fullmatch(r'sha256:[a-f0-9]{64}', platform_digest)
                or repository + '@' + platform_digest != expected_refs[name]):
            raise ValueError('index-platform-digest-mismatch:' + name)
        found[name] = platform_digest
    if set(found) != set(expected_refs):
        raise ValueError('index-platform-missing')


def verify_receipts(selected, tag, output, targets, *, inspect_images=True, binding=None):
    """Check exact plan coverage, input hashes and optional local image identity."""
    if (output / 'validated.json').is_symlink():
        raise ValueError('unsafe-validation-receipt')
    receipts = json.loads((output / 'validated.json').read_text())
    images = planned_images(selected, binding)
    expected = sorted((i['name'], p, REGISTRY + i['name'] + ':' + tag + '-' + ALLOWED_PLATFORMS[p])
                      for i in images for p in targets)
    seen = sorted((r['name'], r['platform'], r['ref']) for r in receipts)
    if seen != expected:
        raise ValueError('validation-receipt-mismatch')

    for r in receipts:
        if binding is not None and r['sbom'] != r['name'] + '.' + ALLOWED_PLATFORMS[r['platform']] + '.cdx.json':
            raise ValueError('noncanonical-plan-sbom')
        if Path(r['sbom']).name != r['sbom'] or (output / r['sbom']).is_symlink():
            raise ValueError('sbom-path')
        if hashlib.sha256((output / r['sbom']).read_bytes()).hexdigest() != r['sbom_sha256']:
            raise ValueError('sbom-changed')
        if r.get('vex'):
            expected = VEX_DIR + '/' + r['name'] + VEX_SUFFIX
            path = ROOT / r['vex']
            if (r['vex'] != expected or not path.is_file()
                    or hashlib.sha256(path.read_bytes()).hexdigest() != r.get('vex_sha256')):
                raise ValueError('vex-changed')
        if inspect_images:
            actual = command('docker', 'image', 'inspect',
                             '--format={{.Id}} {{.Os}}/{{.Architecture}}',
                             r['ref'], capture=True).stdout.strip()
            if actual != f"{r['id']} {r['platform']}":
                raise ValueError('validated-image-changed')
    return receipts


def _verified_attestation_statements(ref, public, predicate_type):
    """Read only statements whose signatures Cosign verified for this digest."""
    raw = command('cosign', 'verify-attestation', '--type', predicate_type,
                  '--key', str(public), ref, capture=True).stdout.strip()
    if not raw:
        raise ValueError('verified-attestation-empty')
    try:
        records = json.loads(raw)
    except json.JSONDecodeError:
        records = [json.loads(line) for line in raw.splitlines()]
    if not isinstance(records, list):
        records = [records]
    statements = []
    for record in records:
        if not isinstance(record, dict) or not isinstance(record.get('payload'), str):
            raise ValueError('verified-attestation-format')
        try:
            statement = json.loads(base64.b64decode(record['payload'], validate=True))
        except (binascii.Error, UnicodeDecodeError, json.JSONDecodeError) as error:
            raise ValueError('verified-attestation-payload') from error
        if not isinstance(statement, dict):
            raise ValueError('verified-attestation-statement')
        statements.append(statement)
    return statements


def _matching_predicates(statements, ref, predicate_type):
    repository, separator, digest = ref.partition('@sha256:')
    if not separator or not re.fullmatch(r'[a-f0-9]{64}', digest):
        raise ValueError('attestation-ref-digest')
    for statement in statements:
        if statement.get('predicateType') != predicate_type:
            continue
        if statement.get('subject') == [{'name': repository, 'digest': {'sha256': digest}}]:
            yield statement.get('predicate')


def verify_sbom_attestations(ref, public, sbom_path, expected_sha256):
    """Bind the original SBOM bytes and its parsed CycloneDX content to ref."""
    raw = sbom_path.read_bytes()
    actual_sha256 = hashlib.sha256(raw).hexdigest()
    if actual_sha256 != expected_sha256:
        raise ValueError('sbom-changed')
    try:
        document = json.loads(raw)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ValueError('sbom-invalid-json') from error
    if not isinstance(document, dict):
        raise ValueError('sbom-not-object')
    cyclonedx = _verified_attestation_statements(ref, public, 'cyclonedx')
    if len(cyclonedx) != 1:
        raise ValueError('cyclonedx-attestation-count')
    if not any(predicate == document for predicate in _matching_predicates(
            cyclonedx, ref, CYCLONEDX_PREDICATE_TYPE)):
        raise ValueError('cyclonedx-attestation-content-mismatch')
    binding = _verified_attestation_statements(ref, public, SBOM_BYTES_PREDICATE_TYPE)
    if len(binding) != 1:
        raise ValueError('sbom-bytes-attestation-count')
    expected = {'schema_version': 1, 'algorithm': 'sha256',
                'sha256': actual_sha256, 'size_bytes': len(raw),
                'media_type': 'application/vnd.cyclonedx+json'}
    if not any(predicate == expected for predicate in _matching_predicates(
            binding, ref, SBOM_BYTES_PREDICATE_TYPE)):
        raise ValueError('sbom-bytes-attestation-mismatch')
    return len(raw)


def publish(selected, tag, output):
    """Push only verified local images, without building or executing them."""
    release_path = output / 'release.json'
    if release_path.exists() or release_path.is_symlink():
        raise ValueError('release-manifest-already-exists')
    if os.environ.get('PUBLICATION_ENABLED') != 'true':
        raise ValueError('publication-not-enabled')
    from release_signing_guard import verify_signing_key
    verify_signing_key(os.environ.get('COSIGN_KEY'))
    key = os.environ.get('COSIGN_KEY')
    if not key or not Path(key).is_file():
        raise ValueError('signing-key-not-configured')
    targets = platforms()
    receipts = verify_receipts(selected, tag, output, targets)
    if set(targets) != set(DEFAULT_PLATFORMS):
        raise ValueError('release-requires-both-platforms')
    images = plan(selected)
    public = output / 'cosign.pub'
    if public.exists():
        public.unlink()
    command('cosign', 'public-key', '--key', key, '--outfile', str(public))
    if not public.is_file():
        raise ValueError('public-key-not-derived')

    revision = command('git', 'rev-parse', '--verify', 'HEAD', capture=True).stdout.strip()
    if not re.fullmatch(r'[a-f0-9]{40}', revision):
        raise ValueError('release-revision-unconfirmed')
    published = []

    for image in images:
        refs = {}
        for r in receipts:
            if r['name'] != image['name']:
                continue
            command('docker', 'push', r['ref'])
            repository = r['ref'].rsplit(':', 1)[0]
            digests = json.loads(command('docker', 'image', 'inspect', '--format={{json .RepoDigests}}',
                                         r['ref'], capture=True).stdout)
            digest = next((d for d in digests or [] if d.startswith(repository + '@sha256:')), None)
            if not digest or not re.fullmatch(re.escape(repository) + r'@sha256:[a-f0-9]{64}', digest):
                raise ValueError('pushed-digest-unconfirmed:' + r['platform'])
            refs[r['platform']] = digest
        needed = targets
        missing = [p for p in needed if p not in refs]
        if missing:
            raise ValueError('platform-digest-missing:' + ','.join(missing))

        index_ref = REGISTRY + image['name'] + ':' + tag
        command('docker', 'buildx', 'imagetools', 'create', '--tag', index_ref,
                *[refs[p] for p in needed])
        index, per_platform = _inspect(index_ref)
        for platform in needed:
            if per_platform.get(platform) != refs[platform]:
                raise ValueError('index-platform-mismatch:' + platform)
        raw_index = command_bytes('docker', 'buildx', 'imagetools', 'inspect',
                                  index, '--raw')
        require_index_manifest(raw_index, index, refs)
        index_manifest = image['name'] + '.index.json'
        index_path = output / index_manifest
        if index_path.exists() or index_path.is_symlink():
            raise ValueError('index-manifest-already-exists')
        index_path.write_bytes(raw_index)

        for platform in needed:
            r = next(x for x in receipts if x['name'] == image['name'] and x['platform'] == platform)
            command('cosign', 'attest', '--yes', '--key', key, '--type', 'cyclonedx',
                    '--predicate', str(output / r['sbom']), refs[platform])
            sbom_bytes = (output / r['sbom']).read_bytes()
            binding = {'schema_version': 1, 'algorithm': 'sha256',
                       'sha256': hashlib.sha256(sbom_bytes).hexdigest(),
                       'size_bytes': len(sbom_bytes),
                       'media_type': 'application/vnd.cyclonedx+json'}
            binding_path = output / (r['sbom'] + '.bytes-predicate.json')
            binding_path.write_text(json.dumps(binding, sort_keys=True) + '\n')
            command('cosign', 'attest', '--yes', '--key', key, '--type',
                    SBOM_BYTES_PREDICATE_TYPE, '--predicate', str(binding_path),
                    refs[platform])
            command('cosign', 'sign', '--yes', '--key', key, refs[platform])
        command('cosign', 'sign', '--yes', '--key', key, index)

        command('cosign', 'verify', '--key', str(public), index)
        for platform in needed:
            command('cosign', 'verify', '--key', str(public), refs[platform])
            r = next(x for x in receipts if x['name'] == image['name'] and x['platform'] == platform)
            verify_sbom_attestations(refs[platform], public, output / r['sbom'],
                                     r['sbom_sha256'])
        published.append({
            'name': image['name'],
            'index': index,
            'index_manifest': index_manifest,
            'platforms': {
                platform: {
                    'digest': refs[platform],
                    'sbom': next(r['sbom'] for r in receipts
                                 if r['name'] == image['name'] and r['platform'] == platform),
                    'sbom_sha256': next(r['sbom_sha256'] for r in receipts
                                        if r['name'] == image['name'] and r['platform'] == platform),
                    'sbom_size_bytes': (output / next(r['sbom'] for r in receipts
                                            if r['name'] == image['name'] and r['platform'] == platform)).stat().st_size,
                } for platform in needed
            },
        })
        print('Published validated index with signatures and attestations: ' + index)

    # A failed push, index check, signature or attestation leaves no release.json.
    # Keep only public identifiers; the signing key, password and registry token
    # are never serialized. Link a complete temporary file without overwriting
    # another build's result.
    release = {
        'schema_version': 1,
        'source_commit': revision,
        'selected_image': selected,
        'tag': tag,
        'signing_public_key_sha256': hashlib.sha256(public.read_bytes()).hexdigest(),
        'images': published,
    }
    data = (json.dumps(release, indent=2, sort_keys=True) + '\n').encode()
    with tempfile.NamedTemporaryFile(dir=output, prefix='.release-', delete=False) as temp:
        temporary = Path(temp.name)
        try:
            temp.write(data)
            temp.flush()
            os.fsync(temp.fileno())
            os.link(temporary, release_path)
        finally:
            temporary.unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=['plan', 'validate', 'publish'])
    selection = parser.add_mutually_exclusive_group(required=True)
    selection.add_argument('--image', choices=sorted(catalog()))
    selection.add_argument('--plan-file', type=Path)
    parser.add_argument('--tag', default='local-validation')
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    binding = validation_plan(args.plan_file) if args.plan_file else None
    if args.action == 'publish' and binding is not None:
        parser.error('publication requires the existing explicit single-image interface')
    if args.action == 'plan' and os.environ.get('CI_CAPTURE_PLAN_CONTEXT') == 'true':
        if binding is None:
            from validation_context import capture_plan_inputs
            capture_plan_inputs(args.image, os.environ)
        else:
            from validation_context import capture_complete_plan
            capture_complete_plan(binding, os.environ)
    if args.action == 'plan':
        ordered = planned_images(args.image, binding)
        # Pre-flight for the build agents' egress proxy: every host a recipe may contact
        # must be declared in tools/build-egress.json, or the plan fails before any build.
        check_build_egress(ordered)
        print(json.dumps(ordered))
    else:
        if args.output is None:
            parser.error('--output required')
        if args.action == 'validate':
            validate(args.image, args.tag, args.output, binding=binding)
        else:
            publish(args.image, args.tag, args.output)


if __name__ == '__main__':
    main()
