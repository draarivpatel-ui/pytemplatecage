"""CLI behavior, exit codes, bounded input, and terminal neutralization tests."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest

from helpers import ROOT, TemplateCageTestCase


def cli_command(*args):
    env = os.environ.copy()
    env["PYTHONPATH"] = os.path.join(ROOT, "src")
    return [sys.executable, "-m", "pytemplatecage"] + list(args), env


def run_cli(*args, input_data=b""):
    command, env = cli_command(*args)
    return subprocess.run(command, input=input_data, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env, cwd=ROOT)


class CliTests(TemplateCageTestCase):
    def write_temp(self, directory, name, content):
        path = os.path.join(directory, name)
        with open(path, "wb") as handle:
            handle.write(content)
        return path

    def test_version(self):
        proc = run_cli("--version")
        self.assertEqual(proc.returncode, 0)
        self.assertIn(b"pytemplatecage 1.0.0", proc.stdout)

    def test_no_command_is_usage_error(self):
        proc = run_cli()
        self.assertEqual(proc.returncode, 2)

    def test_audit_safe_file_json(self):
        with tempfile.TemporaryDirectory() as directory:
            path = self.write_temp(directory, "safe.tpl", b"Hello {{ user.name }}\n")
            proc = run_cli("audit", path, "--json")
        self.assertEqual(proc.returncode, 0)
        data = json.loads(proc.stdout.decode("ascii"))
        self.assertTrue(data["safe"])

    def test_audit_hostile_file_json(self):
        with tempfile.TemporaryDirectory() as directory:
            path = self.write_temp(directory, "evil.tpl", b"{{ user.__class__ }}\n")
            proc = run_cli("audit", path, "--json")
        self.assertEqual(proc.returncode, 1)
        data = json.loads(proc.stdout.decode("ascii"))
        self.assertFalse(data["safe"])
        self.assertIn("PYTEMPLATECAGE_DUNDER_ACCESS", [item["code"] for item in data["findings"]])

    def test_audit_safe_stdin(self):
        proc = run_cli("audit", "-", "--json", input_data=b"Hello {{ name }}\n")
        self.assertEqual(proc.returncode, 0)

    def test_audit_hostile_stdin(self):
        proc = run_cli("audit", "-", input_data=b"{{ x.__globals__ }}\n")
        self.assertEqual(proc.returncode, 1)
        self.assertIn(b"PYTEMPLATECAGE_DUNDER_ACCESS", proc.stdout)

    def test_render_file_inline_data(self):
        with tempfile.TemporaryDirectory() as directory:
            path = self.write_temp(directory, "template.tpl", b"Hello {{ user.name }}\n")
            proc = run_cli("render", path, "--data", '{"user":{"name":"Ada"}}', "--policy", "notification")
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(proc.stdout, b"Hello Ada\n")

    def test_render_data_file(self):
        with tempfile.TemporaryDirectory() as directory:
            template = self.write_temp(directory, "template.tpl", b"Hello {{ name }}\n")
            data_path = self.write_temp(directory, "data.json", b'{"name":"Ada"}')
            proc = run_cli("render", template, "--data", "@" + data_path, "--policy", "notification")
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(proc.stdout, b"Hello Ada\n")

    def test_render_stdin(self):
        proc = run_cli("render", "-", "--data", '{"name":"Ada"}', "--policy", "notification", input_data=b"Hello {{ name }}\n")
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(proc.stdout, b"Hello Ada\n")

    def test_only_one_trailing_newline_removed(self):
        proc = run_cli("render", "-", "--data", '{}', "--policy", "notification", input_data=b"Hello\n\n")
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(proc.stdout, b"Hello\\n\n")

    def test_leading_whitespace_not_stripped(self):
        proc = run_cli("render", "-", "--data", '{}', "--policy", "notification", input_data=b"  Hello\n")
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(proc.stdout, b"  Hello\n")

    def test_render_json(self):
        proc = run_cli("render", "-", "--data", '{"name":"Ada"}', "--policy", "notification", "--json", input_data=b"Hello {{ name }}\n")
        self.assertEqual(proc.returncode, 0)
        data = json.loads(proc.stdout.decode("ascii"))
        self.assertEqual(data["text"], "Hello Ada")
        self.assertIn("stats", data)

    def test_render_hostile_template_exit_one(self):
        proc = run_cli("render", "-", "--data", '{}', input_data=b"{{{x}}}\n")
        self.assertEqual(proc.returncode, 1)
        self.assertIn(b"PYTEMPLATECAGE_RAW_HTML", proc.stderr)

    def test_extract_vars_plain(self):
        proc = run_cli("extract-vars", "-", input_data=b"{{ z }}{{#if a}}{{ b }}{{/if}}\n")
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(proc.stdout, b"a\nb\nz\n")

    def test_extract_vars_json(self):
        proc = run_cli("extract-vars", "-", "--json", input_data=b"{{ z }}\n")
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(json.loads(proc.stdout.decode("ascii"))["variables"], ["z"])

    def test_extract_vars_invalid_template(self):
        proc = run_cli("extract-vars", "-", input_data=b"{{#if x}}\n")
        self.assertEqual(proc.returncode, 1)

    def test_invalid_utf8_is_input_error(self):
        proc = run_cli("audit", "-", input_data=b"\xff")
        self.assertEqual(proc.returncode, 2)
        self.assertIn(b"strict UTF-8", proc.stderr)

    def test_missing_file_is_input_error(self):
        proc = run_cli("audit", "definitely-missing-template-file")
        self.assertEqual(proc.returncode, 2)

    def test_unknown_policy_is_input_error(self):
        proc = run_cli("audit", "-", "--policy", "missing", input_data=b"x")
        self.assertEqual(proc.returncode, 2)

    def test_invalid_data_json(self):
        proc = run_cli("render", "-", "--data", "not-json", input_data=b"x")
        self.assertEqual(proc.returncode, 2)

    def test_nonobject_data_json(self):
        proc = run_cli("render", "-", "--data", "[]", input_data=b"x")
        self.assertEqual(proc.returncode, 2)

    def test_terminal_control_neutralized(self):
        payload = '{"x":"\\u001b[31mred"}'
        proc = run_cli("render", "-", "--data", payload, "--policy", "notification", input_data=b"{{ x }}\n")
        self.assertEqual(proc.returncode, 0)
        self.assertNotIn(b"\x1b", proc.stdout)
        self.assertIn(b"\\x1b", proc.stdout)

    def test_json_output_ascii(self):
        payload = '{"x":"caf\\u00e9"}'
        proc = run_cli("render", "-", "--data", payload, "--policy", "notification", "--json", input_data=b"{{ x }}\n")
        self.assertEqual(proc.returncode, 0)
        proc.stdout.decode("ascii")
        self.assertIn(b"caf\\u00e9", proc.stdout)

    def test_bounded_stdin(self):
        proc = run_cli("audit", "-", input_data=b"a" * (1048576 + 1))
        self.assertEqual(proc.returncode, 2)
        self.assertIn(b"MAX_BYTES", proc.stderr)

    def test_audit_policy_flag_raw_html(self):
        proc = run_cli("audit", "-", "--policy", "notification", input_data=b"{{{x}}}\n")
        self.assertEqual(proc.returncode, 0)


    def test_deeply_nested_data_json_is_input_error_not_traceback(self):
        deep_json = "[" * 1500 + "0" + "]" * 1500
        proc = run_cli("render", "-", "--data", deep_json, input_data=b"x")
        self.assertEqual(proc.returncode, 2)
        self.assertNotIn(b"Traceback", proc.stderr)
        self.assertNotIn(b"RecursionError", proc.stderr)


if __name__ == "__main__":
    unittest.main()
