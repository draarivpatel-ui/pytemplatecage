"""Shared test helpers."""
from __future__ import annotations

import os
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class TemplateCageTestCase(unittest.TestCase):
    def assertCodesInclude(self, report, *codes):
        actual = [finding.code for finding in report.findings]
        for code in codes:
            self.assertIn(code, actual)

    def assertUnsafeCode(self, source, code, **overrides):
        from pytemplatecage import audit_template
        report = audit_template(source, **overrides)
        self.assertFalse(report.safe)
        self.assertIn(code, [finding.code for finding in report.findings])
        return report

    def assertSafe(self, source, **overrides):
        from pytemplatecage import audit_template
        report = audit_template(source, **overrides)
        self.assertTrue(report.safe, [finding.to_dict() for finding in report.findings])
        return report
