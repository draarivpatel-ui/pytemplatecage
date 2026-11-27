"""Obfuscation and evasion regression tests."""
from __future__ import annotations

import unittest

from helpers import TemplateCageTestCase
from pytemplatecage import audit_template

TOKENS = [
    "__class__", "__mro__", "__base__", "__bases__", "__subclasses__",
    "__globals__", "__builtins__", "__import__", "__init__", "__dict__",
    "__code__", "__closure__", "__func__", "__self__", "__module__",
    "__loader__", "__spec__", "__reduce__", "__getattribute__",
    "eval", "exec", "compile", "getattr", "subprocess",
    "cycler", "joiner", "namespace", "lipsum", "request", "config",
    "constructor", "__proto__", "prototype", "globalthis", "process",
    "mainmodule", "require", "function", "reflect", "proxy", "child_process",
]


def hex_escape(value):
    return "".join("\\x" + format(ord(character), "02x") for character in value)


def unicode_escape(value):
    return "".join("\\u" + format(ord(character), "04x") for character in value)


def octal_escape(value):
    return "".join("\\" + format(ord(character), "03o") for character in value)


def split_concat(value, operator, quote="'"):
    midpoint = max(1, len(value) // 2)
    return quote + value[:midpoint] + quote + " " + operator + " " + quote + value[midpoint:] + quote


class GeneratedEncodedPayloadTests(TemplateCageTestCase):
    pass


def make_encoded(index, token, encoded, wrapper):
    def test(self):
        template = wrapper.replace("PAYLOAD", encoded)
        report = audit_template(template)
        self.assertFalse(report.safe)
        self.assertIn("PYTEMPLATECAGE_OBFUSCATED_PAYLOAD", [finding.code for finding in report.findings])
    return test


WRAPPERS = [
    '{{ "PAYLOAD" }}',
    "${'PAYLOAD'}",
    '<%= "PAYLOAD" %>',
]

case_index = 0
for token in TOKENS:
    encodings = (hex_escape(token), unicode_escape(token), octal_escape(token))
    for encoded in encodings:
        for wrapper in WRAPPERS:
            setattr(GeneratedEncodedPayloadTests, "test_encoded_%03d" % case_index, make_encoded(case_index, token, encoded, wrapper))
            case_index += 1


class GeneratedConcatPayloadTests(TemplateCageTestCase):
    pass


def make_concat(index, expression, wrapper):
    def test(self):
        template = wrapper.replace("PAYLOAD", expression)
        report = audit_template(template)
        self.assertFalse(report.safe)
        self.assertIn("PYTEMPLATECAGE_OBFUSCATED_PAYLOAD", [finding.code for finding in report.findings])
    return test


case_index = 0
for token in TOKENS:
    expressions = [
        split_concat(token, "+", "'"),
        split_concat(token, "~", "'"),
        split_concat(token, "+", '"'),
        "[" + repr(token[:max(1, len(token) // 2)]) + ", " + repr(token[max(1, len(token) // 2):]) + "]|join",
    ]
    for expression in expressions:
        for wrapper in ("{{ PAYLOAD }}", "${PAYLOAD}"):
            setattr(GeneratedConcatPayloadTests, "test_concat_%03d" % case_index, make_concat(case_index, expression, wrapper))
            case_index += 1


class AttrTraversalObfuscationTests(TemplateCageTestCase):
    pass


ATTR_PAYLOADS = [
    "{{ ''|attr('__class__') }}",
    "{{ x|attr('__globals__') }}",
    "{{ x | attr('__mro__') }}",
    "{{ attr('__class__') }}",
    "{{ x|attr('__cla' + 'ss__') }}",
    "{{ x|attr('\\x5f\\x5fclass\\x5f\\x5f') }}",
    "${x|attr('__class__')}",
    "<%= x.attr('constructor') %>",
]


def make_attr(index, template):
    def test(self):
        report = audit_template(template)
        self.assertFalse(report.safe)
        codes = [finding.code for finding in report.findings]
        self.assertTrue("PYTEMPLATECAGE_ATTR_FILTER" in codes or "PYTEMPLATECAGE_OBFUSCATED_PAYLOAD" in codes or "PYTEMPLATECAGE_JS_ESCAPE" in codes)
    return test


for index, template in enumerate(ATTR_PAYLOADS):
    setattr(AttrTraversalObfuscationTests, "test_attr_%03d" % index, make_attr(index, template))


class KnownBypassRegressionTests(TemplateCageTestCase):
    def test_jinja_concat_class(self):
        self.assertUnsafeCode("{{ ''['__cla' + 'ss__'] }}", "PYTEMPLATECAGE_OBFUSCATED_PAYLOAD")

    def test_jinja_tilde_concat_class(self):
        self.assertUnsafeCode("{{ ''['__cla' ~ 'ss__'] }}", "PYTEMPLATECAGE_OBFUSCATED_PAYLOAD")

    def test_hex_globals(self):
        self.assertUnsafeCode('{{ "\\x5f\\x5fglobals\\x5f\\x5f" }}', "PYTEMPLATECAGE_OBFUSCATED_PAYLOAD")

    def test_unicode_builtins(self):
        self.assertUnsafeCode('{{ "\\u005f\\u005fbuiltins\\u005f\\u005f" }}', "PYTEMPLATECAGE_OBFUSCATED_PAYLOAD")

    def test_octal_import(self):
        self.assertUnsafeCode('{{ "\\137\\137import\\137\\137" }}', "PYTEMPLATECAGE_OBFUSCATED_PAYLOAD")

    def test_join_filter_concat(self):
        self.assertUnsafeCode("{{ ['__cl', 'ass__']|join }}", "PYTEMPLATECAGE_OBFUSCATED_PAYLOAD")

    def test_encoded_constructor(self):
        self.assertUnsafeCode('<%= "\\x63onstructor" %>', "PYTEMPLATECAGE_OBFUSCATED_PAYLOAD")

    def test_mixed_case_dunder(self):
        self.assertUnsafeCode("{{ user.__ClAsS__ }}", "PYTEMPLATECAGE_DUNDER_ACCESS")

    def test_spaced_attr_filter(self):
        self.assertUnsafeCode("{{ x | attr ( '__class__' ) }}", "PYTEMPLATECAGE_ATTR_FILTER")

    def test_multiple_pieces_reverse_order_is_conservative(self):
        report = audit_template("{{ ['ss__', '__cla']|join }}")
        self.assertFalse(report.safe)
        self.assertIn("PYTEMPLATECAGE_OBFUSCATED_PAYLOAD", [finding.code for finding in report.findings])


class UnicodeDelimiterRegressionTests(TemplateCageTestCase):
    def test_fullwidth_jinja_delimiters(self):
        self.assertUnsafeCode("｛｛7＊7｝｝", "PYTEMPLATECAGE_OBFUSCATED_PAYLOAD")

    def test_fullwidth_dollar_delimiter(self):
        self.assertUnsafeCode("＄{7*7}", "PYTEMPLATECAGE_OBFUSCATED_PAYLOAD")

    def test_fullwidth_hash_delimiter(self):
        self.assertUnsafeCode("＃{7*7}", "PYTEMPLATECAGE_OBFUSCATED_PAYLOAD")

    def test_fullwidth_operator_inside_ascii_delimiters(self):
        self.assertUnsafeCode("{{7＊7}}", "PYTEMPLATECAGE_EXPRESSION_EVALUATION")


if __name__ == "__main__":
    unittest.main()
