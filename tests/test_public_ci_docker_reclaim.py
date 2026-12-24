import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch


ROOT = Path(__file__).parents[1]
sys.path.insert(0, str(ROOT / "tools"))
SPEC = importlib.util.spec_from_file_location(
    "ci_docker_reclaim", ROOT / "tools/ci_docker_reclaim.py")
reclaim = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(reclaim)


HEAD = "a" * 40
OLD = "b" * 40
CATALOG = {"ragnarsec-base", "ragnarsec-grafana"}


def row(repository, tag, image_id):
    return json.dumps({
        "Repository": repository,
        "Tag": tag,
        "ID": image_id,
    })


class ReclaimSelection(unittest.TestCase):
    def test_stale_selection_is_registry_catalog_arch_and_tag_bounded(self):
        inventory = "\n".join([
            row("ghcr.io/yonrasgg/ragnarsec-base",
                f"sha-{OLD}-43-arm64", "sha256:01"),
            row("ghcr.io/yonrasgg/ragnarsec-grafana",
                f"sha-{OLD}-42-retry_1-arm64", "sha256:02"),
            row("ghcr.io/yonrasgg/ragnarsec-base",
                f"sha-{HEAD}-44-arm64", "sha256:03"),
            row("ghcr.io/yonrasgg/ragnarsec-base",
                f"sha-{OLD}-43-amd64", "sha256:04"),
            row("ghcr.io/yonrasgg/ragnarsec-unknown",
                f"sha-{OLD}-43-arm64", "sha256:05"),
            row("docker.io/yonrasgg/ragnarsec-base",
                f"sha-{OLD}-43-arm64", "sha256:06"),
            row("ghcr.io/yonrasgg/ragnarsec-base", "latest", "sha256:07"),
            row("<none>", "<none>", "sha256:08"),
        ])

        selected = reclaim.select_references(
            reclaim.parse_inventory(inventory),
            catalog=CATALOG,
            arch="arm64",
            preserve_tag=f"sha-{HEAD}-44",
        )

        self.assertEqual(selected, [
            f"ghcr.io/yonrasgg/ragnarsec-base:sha-{OLD}-43-arm64",
            f"ghcr.io/yonrasgg/ragnarsec-grafana:"
            f"sha-{OLD}-42-retry_1-arm64",
        ])

    def test_current_selection_matches_only_the_exact_run_tag(self):
        inventory = "\n".join([
            row("ghcr.io/yonrasgg/ragnarsec-base",
                f"sha-{HEAD}-44-arm64", "sha256:01"),
            row("ghcr.io/yonrasgg/ragnarsec-grafana",
                f"sha-{HEAD}-44-arm64", "sha256:02"),
            row("ghcr.io/yonrasgg/ragnarsec-base",
                f"sha-{HEAD}-440-arm64", "sha256:03"),
            row("ghcr.io/yonrasgg/ragnarsec-base",
                f"sha-{HEAD}-44-amd64", "sha256:04"),
        ])

        selected = reclaim.select_references(
            reclaim.parse_inventory(inventory),
            catalog=CATALOG,
            arch="arm64",
            only_tag=f"sha-{HEAD}-44",
        )

        self.assertEqual(selected, [
            f"ghcr.io/yonrasgg/ragnarsec-base:sha-{HEAD}-44-arm64",
            f"ghcr.io/yonrasgg/ragnarsec-grafana:sha-{HEAD}-44-arm64",
        ])

    def test_all_arch_selection_reclaims_native_and_imported_refs(self):
        inventory = "\n".join([
            row("ghcr.io/yonrasgg/ragnarsec-base",
                f"sha-{OLD}-43-amd64", "sha256:01"),
            row("ghcr.io/yonrasgg/ragnarsec-base",
                f"sha-{OLD}-43-arm64", "sha256:02"),
            row("ghcr.io/yonrasgg/ragnarsec-base",
                f"sha-{HEAD}-44-amd64", "sha256:03"),
            row("ghcr.io/yonrasgg/ragnarsec-base",
                f"sha-{HEAD}-44-arm64", "sha256:04"),
        ])

        stale = reclaim.select_references(
            reclaim.parse_inventory(inventory),
            catalog=CATALOG,
            arch="all",
            preserve_tag=f"sha-{HEAD}-44",
        )
        current = reclaim.select_references(
            reclaim.parse_inventory(inventory),
            catalog=CATALOG,
            arch="all",
            only_tag=f"sha-{HEAD}-44",
        )

        self.assertEqual(stale, [
            f"ghcr.io/yonrasgg/ragnarsec-base:sha-{OLD}-43-amd64",
            f"ghcr.io/yonrasgg/ragnarsec-base:sha-{OLD}-43-arm64",
        ])
        self.assertEqual(current, [
            f"ghcr.io/yonrasgg/ragnarsec-base:sha-{HEAD}-44-amd64",
            f"ghcr.io/yonrasgg/ragnarsec-base:sha-{HEAD}-44-arm64",
        ])

    def test_inventory_rejects_missing_or_extra_fields(self):
        for invalid in (
            '{"Repository":"repo","Tag":"tag"}',
            '{"Repository":"repo","Tag":"tag","ID":"id","Size":"1"}',
            "not-json",
        ):
            with self.subTest(invalid=invalid):
                with self.assertRaises(ValueError):
                    reclaim.parse_inventory(invalid)

    def test_invalid_arch_and_tag_fail_closed(self):
        rows = reclaim.parse_inventory(
            row("ghcr.io/yonrasgg/ragnarsec-base",
                f"sha-{OLD}-43-arm64", "sha256:01"))
        with self.assertRaises(ValueError):
            reclaim.select_references(
                rows, catalog=CATALOG, arch="s390x")
        with self.assertRaises(ValueError):
            reclaim.select_references(
                rows, catalog=CATALOG, arch="arm64", only_tag="latest")


class ReclaimExecution(unittest.TestCase):
    def test_capacity_path_comes_from_the_validated_docker_daemon(self):
        with tempfile.TemporaryDirectory() as directory, \
                patch.object(
                    reclaim, "command",
                    return_value=subprocess.CompletedProcess(
                        (), 0, stdout=json.dumps(directory) + "\n")) as cmd:
            observed = reclaim.docker_root()

        self.assertEqual(observed, Path(directory))
        cmd.assert_called_once_with(
            "docker", "info", "--format", "{{json .DockerRootDir}}",
            capture=True)

    def test_docker_root_rejects_relative_missing_and_symlink_paths(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "target"
            target.mkdir()
            link = root / "link"
            link.symlink_to(target, target_is_directory=True)
            for invalid in ("relative", str(root / "missing"), str(link)):
                with self.subTest(invalid=invalid), patch.object(
                        reclaim, "command",
                        return_value=subprocess.CompletedProcess(
                            (), 0, stdout=json.dumps(invalid) + "\n")):
                    with self.assertRaises(ValueError):
                        reclaim.docker_root()

    def test_removes_only_selected_refs_and_verifies_they_are_absent(self):
        old_ref = f"ghcr.io/yonrasgg/ragnarsec-base:sha-{OLD}-43-arm64"
        inventories = [
            row("ghcr.io/yonrasgg/ragnarsec-base",
                f"sha-{OLD}-43-arm64", "sha256:01"),
            "",
        ]

        def fake(*args, capture=False):
            if args[:3] == ("docker", "image", "ls"):
                return subprocess.CompletedProcess(
                    args, 0, stdout=inventories.pop(0))
            if args[:3] == ("docker", "image", "rm"):
                self.assertEqual(args[3:], ("--", old_ref))
                return subprocess.CompletedProcess(args, 0, stdout="")
            self.fail(f"unexpected command: {args}")

        with patch.object(reclaim, "command", side_effect=fake):
            result = reclaim.reclaim(
                catalog=CATALOG,
                arch="arm64",
                preserve_tag=f"sha-{HEAD}-44",
            )

        self.assertEqual(result, {"removed": 1, "references": [old_ref]})

    def test_capacity_gate_runs_after_bounded_reclaim(self):
        with tempfile.TemporaryDirectory() as directory:
            usage = [
                SimpleNamespace(free=1),
                SimpleNamespace(free=8 * 1024**3),
            ]
            with patch.object(reclaim, "inventory", side_effect=[[], []]), \
                    patch.object(reclaim.shutil, "disk_usage",
                                 side_effect=usage):
                result = reclaim.reclaim(
                    catalog=CATALOG,
                    arch="arm64",
                    preserve_tag=f"sha-{HEAD}-44",
                    capacity_path=Path(directory),
                    minimum_free=8 * 1024**3,
                )

        self.assertEqual(result["free_before"], 1)
        self.assertEqual(result["free_after"], 8 * 1024**3)

    def test_capacity_gate_fails_when_reclaim_cannot_make_the_runner_safe(self):
        with tempfile.TemporaryDirectory() as directory, \
                patch.object(reclaim, "inventory", side_effect=[[], []]), \
                patch.object(reclaim.shutil, "disk_usage",
                             side_effect=[
                                 SimpleNamespace(free=1),
                                 SimpleNamespace(free=8 * 1024**3 - 1),
                             ]):
            with self.assertRaisesRegex(
                    RuntimeError, "insufficient-ci-disk-capacity"):
                reclaim.reclaim(
                    catalog=CATALOG,
                    arch="arm64",
                    preserve_tag=f"sha-{HEAD}-44",
                    capacity_path=Path(directory),
                    minimum_free=8 * 1024**3,
                )


class JenkinsReclaimContract(unittest.TestCase):
    def test_native_validation_reclaims_stale_tags_before_tool_install(self):
        pipeline = (ROOT / "Jenkinsfile").read_text()
        function = pipeline.split("def validatePlatform()", 1)[1]
        endpoint = function.index("python3 tools/ci_docker_endpoint.py")
        reclaim_stale = function.index(
            "python3 tools/ci_docker_reclaim.py stale")
        install = function.index("python3 tools/install_ci_tools.py")
        self.assertLess(endpoint, reclaim_stale)
        self.assertLess(reclaim_stale, install)
        self.assertIn(
            '[ "$CI_RUNNER_ARCH" = amd64 ] && reclaim_arch=all',
            function)
        self.assertIn('--arch "$reclaim_arch"', function)
        self.assertIn("--minimum-free-bytes 8589934592", function)
        self.assertNotIn('--capacity-path "$WORKSPACE"', function)

    def test_each_native_daemon_cleans_only_the_current_run_after_use(self):
        pipeline = (ROOT / "Jenkinsfile").read_text()
        arm_post = pipeline.split(
            "stage('Validate linux/arm64')", 1)[1].split(
                "stage('Verify native handoff')", 1)[0]
        global_post = pipeline.split("\n  post {", 1)[1]
        command = (
            'python3 tools/ci_docker_reclaim.py current '
            '--arch "$CI_RUNNER_ARCH" --tag "$CI_IMAGE_TAG"'
        )
        self.assertIn(command, arm_post)
        self.assertIn(
            'python3 tools/ci_docker_reclaim.py current '
            '--arch all --tag "$CI_IMAGE_TAG"',
            global_post)
        amd_cleanup = global_post.index(
            'python3 tools/ci_docker_reclaim.py current '
            '--arch all --tag "$CI_IMAGE_TAG"')
        cleanup_shell = global_post[
            global_post.rfind("sh '''", 0, amd_cleanup):amd_cleanup]
        self.assertIn("set -euo pipefail", cleanup_shell)
        self.assertLess(
            pipeline.index("python3 tools/image_ci.py publish"),
            pipeline.index(
                'python3 tools/ci_docker_reclaim.py current '
                '--arch all --tag "$CI_IMAGE_TAG"'))


if __name__ == "__main__":
    unittest.main()
