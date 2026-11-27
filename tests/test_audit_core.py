"""Core audit behavior and public API tests."""
from __future__ import annotations

import unittest

from helpers import TemplateCageTestCase
from pytemplatecage import (
    EMAIL_POLICY,
    ERROR_CODES,
    STRICT_POLICY,
    TemplateCageError,
    TemplateFinding,
    audit_template,
    is_safe_template,
    validate_template,
)


class AuditApiTests(TemplateCageTestCase):
    def test_plain_text_is_safe(self):
        report = self.assertSafe("Hello world")
        self.assertEqual(report.stats.input_chars, 11)
        self.assertEqual(report.stats.tag_count, 0)

    def test_safe_mustache_variable_is_safe(self):
        self.assertSafe("Hello {{ user.name }}")

    def test_validate_returns_safe_report(self):
        report = validate_template("Hello {{ user.name }}")
        self.assertTrue(report.safe)

    def test_validate_raises_first_security_finding(self):
        with self.assertRaises(TemplateCageError) as caught:
            validate_template("{{ user.__class__ }}")
        self.assertEqual(caught.exception.code, "PYTEMPLATECAGE_DUNDER_ACCESS")
        self.assertIsInstance(caught.exception.detail, str)
        self.assertIsInstance(caught.exception.offset, int)

    def test_is_safe_template_boolean(self):
        self.assertTrue(is_safe_template("Hello {{ name }}"))
        self.assertFalse(is_safe_template("{{ name.__globals__ }}"))

    def test_bytes_input(self):
        self.assertSafe(b"Hello {{ name }}")

    def test_bytearray_input(self):
        self.assertSafe(bytearray(b"Hello {{ name }}"))

    def test_memoryview_input(self):
        self.assertSafe(memoryview(b"Hello {{ name }}"))

    def test_invalid_utf8_is_critical(self):
        report = audit_template(b"\xff")
        self.assertFalse(report.safe)
        self.assertEqual(report.findings[0].code, "PYTEMPLATECAGE_INVALID_INPUT")
        self.assertEqual(report.findings[0].severity, "critical")

    def test_nul_is_rejected(self):
        report = audit_template("a\x00b")
        self.assertFalse(report.safe)
        self.assertEqual(report.findings[0].code, "PYTEMPLATECAGE_INVALID_INPUT")

    def test_c1_is_rejected(self):
        report = audit_template("a\x85b")
        self.assertFalse(report.safe)
        self.assertEqual(report.findings[0].code, "PYTEMPLATECAGE_INVALID_INPUT")

    def test_unicode_cf_is_rejected(self):
        report = audit_template("a\u200eb")
        self.assertFalse(report.safe)
        self.assertEqual(report.findings[0].code, "PYTEMPLATECAGE_INVALID_INPUT")

    def test_u2028_is_rejected(self):
        report = audit_template("a\u2028b")
        self.assertFalse(report.safe)
        self.assertEqual(report.findings[0].code, "PYTEMPLATECAGE_INVALID_INPUT")

    def test_max_bytes_input_error(self):
        report = audit_template("abcdef", max_bytes=3)
        self.assertFalse(report.safe)
        self.assertEqual(report.findings[0].code, "PYTEMPLATECAGE_MAX_BYTES")

    def test_max_findings_zero_fails_closed(self):
        report = audit_template("{{ x.__class__ }}", max_findings=0)
        self.assertFalse(report.safe)
        self.assertTrue(report.finding_cap_reached)
        self.assertEqual(report.findings, ())
        self.assertGreater(report.stats.total_findings, 0)

    def test_max_findings_cap(self):
        report = audit_template("{{ x.__class__.__mro__.__globals__ }}", max_findings=1)
        self.assertFalse(report.safe)
        self.assertTrue(report.finding_cap_reached)
        self.assertEqual(len(report.findings), 1)
        self.assertGreater(report.stats.total_findings, 1)

    def test_finding_immutable_shape(self):
        finding = TemplateFinding("PYTEMPLATECAGE_INVALID_INPUT", "high", "message", 3, "detail")
        self.assertEqual(finding.to_dict()["offset"], 3)
        self.assertEqual(finding.detail, "detail")

    def test_error_shape(self):
        error = TemplateCageError("PYTEMPLATECAGE_INVALID_INPUT", "detail", 7)
        self.assertEqual(error.code, "PYTEMPLATECAGE_INVALID_INPUT")
        self.assertEqual(error.detail, "detail")
        self.assertEqual(error.offset, 7)
        self.assertEqual(error.to_dict()["detail"], "detail")

    def test_error_rejects_foreign_code(self):
        with self.assertRaises(ValueError):
            TemplateCageError("OTHER", "detail")

    def test_email_policy_flags_raw_html(self):
        report = audit_template("{{{x}}}", preset="email")
        self.assertFalse(report.safe)
        self.assertIn("PYTEMPLATECAGE_RAW_HTML", [finding.code for finding in report.findings])

    def test_notification_policy_does_not_flag_raw_html_as_html(self):
        report = audit_template("{{{x}}}", preset="notification")
        self.assertTrue(report.safe, [finding.to_dict() for finding in report.findings])

    def test_unterminated_tag_is_unsafe(self):
        self.assertUnsafeCode("{{ user.name", "PYTEMPLATECAGE_UNTERMINATED_TAG")

    def test_mismatched_block_is_unsafe(self):
        self.assertUnsafeCode("{% if x %}{% endfor %}", "PYTEMPLATECAGE_UNBALANCED_BLOCK")

    def test_unclosed_block_is_unsafe(self):
        self.assertUnsafeCode("{% if x %}hello", "PYTEMPLATECAGE_UNBALANCED_BLOCK")

    def test_balanced_block_is_safe(self):
        self.assertSafe("{% if user %}Hello {{ user.name }}{% endif %}")

    def test_mustache_section_balance(self):
        self.assertSafe("{{#items}}{{name}}{{/items}}")

    def test_mustache_unclosed_section(self):
        self.assertUnsafeCode("{{#items}}{{name}}", "PYTEMPLATECAGE_UNBALANCED_BLOCK")

    def test_comment_is_scanned_conservatively(self):
        report = audit_template("{# {{ user.__class__ }} #}")
        self.assertFalse(report.safe)
        self.assertIn("PYTEMPLATECAGE_DUNDER_ACCESS", [finding.code for finding in report.findings])

    def test_dollar_expression_safe_variable(self):
        self.assertSafe("${user.name}")

    def test_dollar_expression_dunder(self):
        self.assertUnsafeCode("${user.__class__}", "PYTEMPLATECAGE_DUNDER_ACCESS")

    def test_safe_format_field_plain(self):
        report = self.assertSafe("Hello {name}")
        self.assertEqual(report.stats.format_field_count, 1)

    def test_go_template_plain_variable(self):
        self.assertSafe("{{ .Name }}")

    def test_whitespace_control_include(self):
        self.assertUnsafeCode("{%- include secret.txt -%}", "PYTEMPLATECAGE_DANGEROUS_DIRECTIVE")

    def test_whitespace_control_dunder(self):
        self.assertUnsafeCode("{{- user.__class__ -}}", "PYTEMPLATECAGE_DUNDER_ACCESS")

    def test_whitespace_control_balanced_block(self):
        self.assertSafe("{%- if user -%}Hello{{ user.name }}{%- endif -%}")


SAFE_SAMPLES = [
    "Hello world",
    "Hello {{ user.name }}",
    "Hello {name}",
    "${user.name}",
    "{% if user %}yes{% endif %}",
    "{{#items}}{{name}}{{/items}}",
    "a literal with ordinary text",
    "{{ user.name | upper }}",
    "<p>{{ user.title }}</p>",
    "order {id} for {user}",
]


class GeneratedSafeAuditTests(TemplateCageTestCase):
    pass


def make_safe(index, source):
    def test(self):
        self.assertSafe(source)
    return test


for index, sample in enumerate(SAFE_SAMPLES):
    setattr(GeneratedSafeAuditTests, "test_safe_sample_%03d" % index, make_safe(index, sample))


if __name__ == "__main__":
    unittest.main()
