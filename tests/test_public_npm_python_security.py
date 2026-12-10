"""Regression coverage for NPM's fixed Alpine Python package."""

from pathlib import Path
import re
import unittest


ROOT = Path(__file__).resolve().parents[1]


class NpmPythonSecurity(unittest.TestCase):
    def test_every_python_install_uses_fixed_alpine_324_package(self):
        dockerfile = (ROOT / "nginx-proxy-manager/Dockerfile").read_text()
        versions = re.findall(r"\bpython3=([^\s\\]+)", dockerfile)
        self.assertEqual(versions, ["3.14.11-r0"] * 3)


if __name__ == "__main__":
    unittest.main()
