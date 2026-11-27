"""Repository, packaging, and hygiene tests using git-tracked file inventory."""
from __future__ import annotations

import os
import re
import subprocess
import unittest
import unittest.loader

from helpers import ROOT, TemplateCageTestCase

SKIP_DIRS = {".git", "__pycache__", "build", "dist"}
SKIP_SUFFIXES = (".pyc", ".pyo")


def tracked_files():
    try:
        proc = subprocess.run(
            ["git", "ls-files", "-z"],
            cwd=ROOT,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
        if proc.returncode == 0 and proc.stdout:
            return [item.decode("utf-8") for item in proc.stdout.split(b"\x00") if item]
    except OSError:
        pass
    files = []
    for base, dirs, names in os.walk(ROOT):
        dirs[:] = [name for name in dirs if name not in SKIP_DIRS]
        for name in names:
            if name.endswith(SKIP_SUFFIXES):
                continue
            files.append(os.path.relpath(os.path.join(base, name), ROOT).replace(os.sep, "/"))
    return sorted(files)


def read_repo_file(relative):
    with open(os.path.join(ROOT, relative), "rb") as handle:
        return handle.read()


class RepositoryHygieneTests(TemplateCageTestCase):
    def test_inventory_is_not_empty(self):
        self.assertIn("src/pytemplatecage/__init__.py", tracked_files())

    def test_no_em_or_en_dash_bytes(self):
        forbidden = (chr(0x2014).encode("utf-8"), chr(0x2013).encode("utf-8"))
        for relative in tracked_files():
            if relative.endswith(SKIP_SUFFIXES):
                continue
            data = read_repo_file(relative)
            for marker in forbidden:
                self.assertNotIn(marker, data, relative)

    def test_no_local_user_paths(self):
        marker = ("/" + "Users" + "/").encode("ascii")
        for relative in tracked_files():
            self.assertNotIn(marker, read_repo_file(relative), relative)

    def test_no_email_addresses_in_repo_files(self):
        pattern = re.compile(rb"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
        for relative in tracked_files():
            self.assertIsNone(pattern.search(read_repo_file(relative)), relative)

    def test_no_bytecode_or_key_like_files_in_inventory(self):
        for relative in tracked_files():
            self.assertNotIn("__pycache__", relative)
            self.assertFalse(relative.endswith((".pyc", ".pyo", ".pem", ".key", ".p12", ".pfx")), relative)

    def test_all_text_files_decode_utf8(self):
        for relative in tracked_files():
            if relative.endswith((".py", ".md", ".toml", ".yml", ".txt", ".in")) or relative in ("LICENSE", ".gitignore", ".gitattributes"):
                read_repo_file(relative).decode("utf-8")

    def test_runtime_dependencies_empty(self):
        data = read_repo_file("pyproject.toml").decode("utf-8")
        self.assertIn("dependencies = []", data)

    def test_version_consistency(self):
        pyproject = read_repo_file("pyproject.toml").decode("utf-8")
        init = read_repo_file("src/pytemplatecage/__init__.py").decode("utf-8")
        changelog = read_repo_file("CHANGELOG.md").decode("utf-8")
        self.assertIn('version = "1.0.0"', pyproject)
        self.assertIn('__version__ = "1.0.0"', init)
        self.assertIn("[1.0.0]", changelog)

    def test_py_typed_tracked(self):
        self.assertIn("src/pytemplatecage/py.typed", tracked_files())

    def test_publish_workflow_is_release_only_oidc(self):
        data = read_repo_file(".github/workflows/publish.yml").decode("utf-8")
        self.assertIn("types: [published]", data)
        self.assertIn("id-token: write", data)
        self.assertIn("environment:", data)
        self.assertNotIn("workflow_dispatch", data)

    def test_ci_matrix_and_platform(self):
        data = read_repo_file(".github/workflows/ci.yml").decode("utf-8")
        self.assertIn("ubuntu-24.04", data)
        for version in ("3.9", "3.10", "3.11", "3.12", "3.13"):
            self.assertIn(version, data)

    def test_renderer_source_has_no_dynamic_evaluation_or_attribute_access(self):
        for relative in ("src/pytemplatecage/renderer.py", "src/pytemplatecage/safe_format.py"):
            data = read_repo_file(relative).decode("utf-8")
            for token in ("eval(", "exec(", "getattr(", "setattr(", "delattr("):
                self.assertNotIn(token, data, relative + " contains " + token)

    def test_cli_neutralizes_unicode_format_characters(self):
        data = read_repo_file("src/pytemplatecage/cli.py").decode("utf-8")
        self.assertIn("unicodedata.category", data)
        self.assertIn("0x2028", data)
        self.assertIn("0x2029", data)

    def test_test_suite_has_at_least_700_tests(self):
        suite = unittest.defaultTestLoader.discover(os.path.join(ROOT, "tests"))
        self.assertGreaterEqual(suite.countTestCases(), 700)


if __name__ == "__main__":
    unittest.main()
