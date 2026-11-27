"""Policy validation, input bounds, immutability, and resource exhaustion tests."""
from __future__ import annotations

import array
import unittest

from helpers import TemplateCageTestCase
from pytemplatecage import (
    AUDIT_POLICY,
    EMAIL_POLICY,
    NOTIFICATION_POLICY,
    STRICT_POLICY,
    TemplateCageError,
    TemplatePolicy,
    audit_template,
    compile_template,
    get_policy,
    normalize_policy,
    render_template,
)


class PolicyValidationTests(TemplateCageTestCase):
    def test_default_policy(self):
        policy = TemplatePolicy()
        self.assertEqual(policy.escape_mode, "html")
        self.assertIn("upper", policy.allowed_filters)
        self.assertIsInstance(policy.allowed_filters, frozenset)

    def test_get_policy_names(self):
        self.assertIs(get_policy("strict"), STRICT_POLICY)
        self.assertIs(get_policy("email"), EMAIL_POLICY)
        self.assertIs(get_policy("notification"), NOTIFICATION_POLICY)
        self.assertIs(get_policy("audit"), AUDIT_POLICY)

    def test_get_policy_case_and_space(self):
        self.assertIs(get_policy(" Email "), EMAIL_POLICY)

    def test_unknown_preset(self):
        with self.assertRaises(TemplateCageError):
            get_policy("missing")

    def test_policy_and_preset_conflict(self):
        with self.assertRaises(TemplateCageError):
            normalize_policy(STRICT_POLICY, "email")

    def test_policy_wrong_type(self):
        with self.assertRaises(TemplateCageError):
            normalize_policy(object())

    def test_override_creates_new_policy(self):
        changed = STRICT_POLICY.replace(max_bytes=10)
        self.assertEqual(changed.max_bytes, 10)
        self.assertNotEqual(STRICT_POLICY.max_bytes, 10)

    def test_to_dict_is_copy(self):
        policy = TemplatePolicy()
        data = policy.to_dict()
        data["max_bytes"] = 1
        data["allowed_filters"].append("bad")
        self.assertNotEqual(policy.max_bytes, 1)
        self.assertNotIn("bad", policy.allowed_filters)

    def test_filter_cannot_expand_allowlist(self):
        with self.assertRaises(TemplateCageError):
            TemplatePolicy(allowed_filters=("eval",))

    def test_filter_rejects_private_name(self):
        with self.assertRaises(TemplateCageError):
            TemplatePolicy(allowed_filters=("_upper",))

    def test_invalid_escape_mode(self):
        with self.assertRaises(TemplateCageError):
            TemplatePolicy(escape_mode="xml")

    def test_invalid_bool(self):
        with self.assertRaises(TemplateCageError):
            TemplatePolicy(flag_raw_html=1)

    def test_unknown_override(self):
        with self.assertRaises(TemplateCageError):
            STRICT_POLICY.replace(not_a_field=1)


INT_FIELDS = [
    "max_bytes", "max_tags", "max_nesting_depth", "max_expression_length",
    "max_loop_depth", "max_iterations", "max_output_bytes", "max_findings",
    "max_format_width", "max_format_precision",
]
BAD_INTS = [-1, True, 1.5, "10", None]


class GeneratedPolicyValidationTests(TemplateCageTestCase):
    pass


def make_policy_value(index, field, value):
    def test(self):
        kwargs = {field: value}
        with self.assertRaises(TemplateCageError):
            TemplatePolicy(**kwargs)
    return test


case_index = 0
for field in INT_FIELDS:
    for value in BAD_INTS:
        setattr(GeneratedPolicyValidationTests, "test_policy_value_%03d" % case_index, make_policy_value(case_index, field, value))
        case_index += 1


class InputBoundTests(TemplateCageTestCase):
    def test_str_max_bytes_uses_utf8_length(self):
        report = audit_template("\u00e9\u00e9", max_bytes=3)
        self.assertEqual(report.findings[0].code, "PYTEMPLATECAGE_MAX_BYTES")

    def test_memoryview_format_rejected_before_copy(self):
        values = array.array("H", [1, 2, 3])
        report = audit_template(memoryview(values))
        self.assertEqual(report.findings[0].code, "PYTEMPLATECAGE_INVALID_INPUT")

    def test_noncontiguous_memoryview_rejected(self):
        view = memoryview(bytearray(b"abcdef"))[::2]
        report = audit_template(view)
        self.assertEqual(report.findings[0].code, "PYTEMPLATECAGE_INVALID_INPUT")

    def test_released_memoryview_rejected(self):
        view = memoryview(b"abc")
        view.release()
        report = audit_template(view)
        self.assertEqual(report.findings[0].code, "PYTEMPLATECAGE_INVALID_INPUT")

    def test_memoryview_max_bytes_precopy(self):
        report = audit_template(memoryview(b"abcdef"), max_bytes=3)
        self.assertEqual(report.findings[0].code, "PYTEMPLATECAGE_MAX_BYTES")

    def test_bytearray_max_bytes_precopy(self):
        report = audit_template(bytearray(b"abcdef"), max_bytes=3)
        self.assertEqual(report.findings[0].code, "PYTEMPLATECAGE_MAX_BYTES")

    def test_wrong_input_type(self):
        report = audit_template(123)
        self.assertFalse(report.safe)
        self.assertEqual(report.findings[0].code, "PYTEMPLATECAGE_INVALID_INPUT")

    def test_tab_lf_cr_are_allowed(self):
        self.assertTrue(audit_template("a\tb\nc\rd").safe)


CONTROL_INPUTS = [
    "\x01", "\x02", "\x08", "\x0b", "\x0c", "\x0e", "\x1f", "\x7f",
    "\x80", "\x85", "\x9f", "\u061c", "\u200e", "\u200f", "\u2028", "\u2029", "\u2066",
]


class GeneratedControlInputTests(TemplateCageTestCase):
    pass


def make_control(index, character):
    def test(self):
        report = audit_template("a" + character + "b")
        self.assertFalse(report.safe)
        self.assertEqual(report.findings[0].code, "PYTEMPLATECAGE_INVALID_INPUT")
    return test


for index, character in enumerate(CONTROL_INPUTS):
    setattr(GeneratedControlInputTests, "test_control_%03d" % index, make_control(index, character))


class AuditResourceTests(TemplateCageTestCase):
    def test_max_tags(self):
        report = audit_template("{{a}}{{b}}", max_tags=1)
        self.assertIn("PYTEMPLATECAGE_MAX_TAGS", [finding.code for finding in report.findings])
        self.assertFalse(report.safe)

    def test_zero_tags_fail_closed(self):
        report = audit_template("{{a}}", max_tags=0)
        self.assertFalse(report.safe)
        self.assertIn("PYTEMPLATECAGE_MAX_TAGS", [finding.code for finding in report.findings])

    def test_expression_length(self):
        report = audit_template("{{ abcdef }}", max_expression_length=3)
        self.assertIn("PYTEMPLATECAGE_MAX_EXPRESSION_LENGTH", [finding.code for finding in report.findings])

    def test_format_expression_length(self):
        report = audit_template("{abcdef}", max_expression_length=3)
        self.assertIn("PYTEMPLATECAGE_MAX_EXPRESSION_LENGTH", [finding.code for finding in report.findings])

    def test_nesting_depth(self):
        report = audit_template("{% if a %}{% if b %}x{% endif %}{% endif %}", max_nesting_depth=1)
        self.assertIn("PYTEMPLATECAGE_MAX_NESTING_DEPTH", [finding.code for finding in report.findings])

    def test_loop_depth(self):
        report = audit_template("{% for a in x %}{% for b in y %}x{% endfor %}{% endfor %}", max_loop_depth=1)
        self.assertIn("PYTEMPLATECAGE_MAX_LOOP_DEPTH", [finding.code for finding in report.findings])

    def test_mustache_loop_depth(self):
        report = audit_template("{{#each a}}{{#each b}}x{{/each}}{{/each}}", max_loop_depth=1)
        self.assertIn("PYTEMPLATECAGE_MAX_LOOP_DEPTH", [finding.code for finding in report.findings])

    def test_format_width_audit(self):
        report = audit_template("{x:1000}")
        self.assertIn("PYTEMPLATECAGE_FORMAT_WIDTH", [finding.code for finding in report.findings])

    def test_format_precision_audit(self):
        report = audit_template("{x:.1000f}")
        self.assertIn("PYTEMPLATECAGE_FORMAT_PRECISION", [finding.code for finding in report.findings])

    def test_deep_audit_is_iterative(self):
        depth = 3000
        source = "{% if x %}" * depth + "x" + "{% endif %}" * depth
        report = audit_template(source, max_tags=7000, max_nesting_depth=4000, max_findings=10)
        self.assertEqual(report.stats.max_nesting_depth, depth)

    def test_deep_format_braces_do_not_recurse(self):
        source = "{x" + "{y}" * 2000
        report = audit_template(source, max_expression_length=10000, max_tags=3000)
        self.assertFalse(report.safe)
        self.assertNotIsInstance(report, RecursionError)


class ImmutabilityTests(TemplateCageTestCase):
    def objects(self):
        compiled = compile_template("Hello {{ x }}")
        report = audit_template("Hello")
        finding = report.findings[0] if report.findings else audit_template("{{x.__class__}}").findings[0]
        result = render_template("Hello", {})
        return (TemplatePolicy(), compiled, report, finding, result, result.stats)

    def test_object_setattr_field_fails(self):
        for obj in self.objects():
            field = obj._fields[0]
            with self.assertRaises(AttributeError):
                object.__setattr__(obj, field, None)

    def test_object_setattr_shadow_fails(self):
        for obj in self.objects():
            with self.assertRaises(AttributeError):
                object.__setattr__(obj, "shadow", None)

    def test_normal_assignment_fails(self):
        for obj in self.objects():
            with self.assertRaises(AttributeError):
                setattr(obj, obj._fields[0], None)

    def test_public_containers_immutable(self):
        compiled = compile_template("{{ x }}{# comment #}")
        self.assertIsInstance(compiled.nodes, tuple)
        self.assertIsInstance(compiled.variables, tuple)
        self.assertIsInstance(compiled.policy.allowed_filters, frozenset)
        report = audit_template("{{ x.__class__ }}")
        self.assertIsInstance(report.findings, tuple)
        with self.assertRaises(AttributeError):
            report.findings.append("x")

    def test_compiled_nodes_are_tuple_tree(self):
        compiled = compile_template("{{#if x}}a{{else}}b{{/if}}")
        for node in compiled.nodes:
            self.assertIsInstance(node, tuple)
            self.assertIsInstance(node[2], tuple)
            self.assertIsInstance(node[3], tuple)

    def test_findings_tuple_cannot_be_mutated(self):
        report = audit_template("{{ x.__class__ }}")
        with self.assertRaises(TypeError):
            report.findings[0] = None

    def test_compiled_constructor_rejects_mutable_node_tree(self):
        with self.assertRaises(ValueError):
            type(compile_template("x"))(([],), (), STRICT_POLICY, 1, 0, 0)

    def test_compiled_constructor_rejects_mutable_variables(self):
        compiled_type = type(compile_template("x"))
        with self.assertRaises(ValueError):
            compiled_type((("text", "x", 0),), (1,), STRICT_POLICY, 1, 0, 0)

    def test_policy_equality_and_copy(self):
        first = TemplatePolicy(max_bytes=10)
        second = TemplatePolicy(max_bytes=10)
        self.assertEqual(first, second)
        self.assertIsNot(first, second)


if __name__ == "__main__":
    unittest.main()
