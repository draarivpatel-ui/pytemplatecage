"""safe_format correctness and expansion defense tests."""
from __future__ import annotations

import copy
import unittest

from helpers import TemplateCageTestCase
from pytemplatecage import TemplateCageError, safe_format


class SafeFormatBasicTests(TemplateCageTestCase):
    def test_simple_string(self):
        self.assertEqual(safe_format("Hello {name}", {"name": "Ada"}), "Hello Ada")

    def test_two_fields(self):
        self.assertEqual(safe_format("{a}-{b}", {"a": "x", "b": "y"}), "x-y")

    def test_repeated_field(self):
        self.assertEqual(safe_format("{a}{a}", {"a": "x"}), "xx")

    def test_int_value(self):
        self.assertEqual(safe_format("{x}", {"x": 3}), "3")

    def test_float_value(self):
        self.assertEqual(safe_format("{x}", {"x": 1.5}), "1.5")

    def test_bool_value_python_semantics(self):
        self.assertEqual(safe_format("{x}", {"x": True}), "True")

    def test_none_value_python_semantics(self):
        self.assertEqual(safe_format("{x}", {"x": None}), "None")

    def test_numeric_string_key(self):
        self.assertEqual(safe_format("{0}", {"0": "zero"}), "zero")

    def test_numeric_int_key(self):
        self.assertEqual(safe_format("{0}", {0: "zero"}), "zero")

    def test_escaped_open_brace(self):
        self.assertEqual(safe_format("{{x}}", {"x": "bad"}), "{x}")

    def test_escaped_close_brace(self):
        self.assertEqual(safe_format("a}}b", {}), "a}b")

    def test_mixed_escaped_braces(self):
        self.assertEqual(safe_format("{{{x}}}", {"x": "v"}), "{v}")

    def test_width(self):
        self.assertEqual(safe_format("{x:5}", {"x": "a"}), "a    ")

    def test_zero_padded_integer(self):
        self.assertEqual(safe_format("{x:05d}", {"x": 3}), "00003")

    def test_precision_float(self):
        self.assertEqual(safe_format("{x:.2f}", {"x": 1.234}), "1.23")

    def test_nested_width(self):
        self.assertEqual(safe_format("{x:{width}}", {"x": "a", "width": 5}), "a    ")

    def test_nested_precision(self):
        self.assertEqual(safe_format("{x:.{precision}f}", {"x": 1.234, "precision": 2}), "1.23")

    def test_conversion_s(self):
        self.assertEqual(safe_format("{x!s}", {"x": 3}), "3")

    def test_conversion_r_int(self):
        self.assertEqual(safe_format("{x!r}", {"x": 3}), "3")

    def test_conversion_r_string(self):
        self.assertEqual(safe_format("{x!r}", {"x": "a"}), "'a'")

    def test_conversion_a(self):
        self.assertEqual(safe_format("{x!a}", {"x": "caf\u00e9"}), "'caf\\xe9'")

    def test_conversion_with_spec(self):
        self.assertEqual(safe_format("{x!s:>4}", {"x": 3}), "   3")

    def test_mapping_not_mutated(self):
        mapping = {"x": "a", "width": 4}
        original = copy.deepcopy(mapping)
        safe_format("{x:{width}}", mapping)
        self.assertEqual(mapping, original)

    def test_output_cap(self):
        with self.assertRaises(TemplateCageError) as caught:
            safe_format("abcdef", {}, max_output_bytes=3)
        self.assertEqual(caught.exception.code, "PYTEMPLATECAGE_MAX_OUTPUT_BYTES")

    def test_expansion_output_cap(self):
        with self.assertRaises(TemplateCageError) as caught:
            safe_format("{x:20}", {"x": "a"}, max_output_bytes=5)
        self.assertEqual(caught.exception.code, "PYTEMPLATECAGE_MAX_OUTPUT_BYTES")


SAFE_SPEC_CASES = [
    ("{x:<5}", "a", "a    "), ("{x:>5}", "a", "    a"), ("{x:^5}", "a", "  a  "),
    ("{x:*<5}", "a", "a****"), ("{x:*>5}", "a", "****a"), ("{x:*^6}", "a", "**a***"),
    ("{x:+d}", 3, "+3"), ("{x: d}", 3, " 3"), ("{x:-d}", 3, "3"),
    ("{x:05d}", 3, "00003"), ("{x:05.1f}", 1.25, "001.2"),
    ("{x:.3s}", "abcdef", "abc"), ("{x:6.3s}", "abcdef", "abc   "),
    ("{x:b}", 5, "101"), ("{x:o}", 8, "10"), ("{x:x}", 255, "ff"),
    ("{x:X}", 255, "FF"), ("{x:e}", 1.5, "1.500000e+00"),
    ("{x:.1e}", 1.5, "1.5e+00"), ("{x:g}", 1.5, "1.5"),
]


class GeneratedSafeSpecTests(TemplateCageTestCase):
    pass


def make_spec(index, template, value, expected):
    def test(self):
        self.assertEqual(safe_format(template, {"x": value}), expected)
    return test


for index, case in enumerate(SAFE_SPEC_CASES):
    setattr(GeneratedSafeSpecTests, "test_safe_spec_%03d" % index, make_spec(index, *case))


TRAVERSAL_PAYLOADS = [
    "{user.name}", "{user.__class__}", "{0.__class__}", "{x.y.z}",
    "{user[0]}", "{user['x']}", "{user[password]}", "{0[0]}",
    "{user.__class__.__mro__[1]}", "{x.y:{width}}", "{x:{w.width}}",
    "{x:{w[0]}}", "{_secret}", "{__class__}",
]


class GeneratedTraversalBlockTests(TemplateCageTestCase):
    pass


def make_traversal(index, template):
    def test(self):
        with self.assertRaises(TemplateCageError) as caught:
            safe_format(template, {"user": object(), "x": "x", "w": object(), "width": 2})
        self.assertIn(caught.exception.code, ("PYTEMPLATECAGE_FORMAT_TRAVERSAL", "PYTEMPLATECAGE_DUNDER_ACCESS"))
    return test


for index, template in enumerate(TRAVERSAL_PAYLOADS):
    setattr(GeneratedTraversalBlockTests, "test_traversal_%03d" % index, make_traversal(index, template))


WIDTH_BOMBS = [
    "{x:100000000}", "{x:999999999999}", "{x:0201}", "{x:1000}",
    "{x:<1000}", "{x:>1000}", "{x:^1000}", "{x:01000d}",
]


class GeneratedWidthBombTests(TemplateCageTestCase):
    pass


def make_width(index, template):
    def test(self):
        with self.assertRaises(TemplateCageError) as caught:
            safe_format(template, {"x": "a"})
        self.assertEqual(caught.exception.code, "PYTEMPLATECAGE_FORMAT_WIDTH")
    return test


for index, template in enumerate(WIDTH_BOMBS):
    setattr(GeneratedWidthBombTests, "test_width_bomb_%03d" % index, make_width(index, template))


class WidthAndPrecisionTests(TemplateCageTestCase):
    def test_width_at_cap_is_allowed(self):
        self.assertEqual(len(safe_format("{x:200}", {"x": "a"})), 200)

    def test_width_above_cap_is_blocked(self):
        with self.assertRaises(TemplateCageError) as caught:
            safe_format("{x:201}", {"x": "a"})
        self.assertEqual(caught.exception.code, "PYTEMPLATECAGE_FORMAT_WIDTH")

    def test_precision_at_cap_is_allowed(self):
        result = safe_format("{x:.200f}", {"x": 1.0})
        self.assertGreaterEqual(len(result), 200)

    def test_precision_above_cap_is_blocked(self):
        with self.assertRaises(TemplateCageError) as caught:
            safe_format("{x:.201f}", {"x": 1.0})
        self.assertEqual(caught.exception.code, "PYTEMPLATECAGE_FORMAT_PRECISION")

    def test_nested_width_bomb_is_blocked(self):
        with self.assertRaises(TemplateCageError) as caught:
            safe_format("{x:{width}}", {"x": "a", "width": 1000})
        self.assertEqual(caught.exception.code, "PYTEMPLATECAGE_FORMAT_WIDTH")

    def test_nested_precision_bomb_is_blocked(self):
        with self.assertRaises(TemplateCageError) as caught:
            safe_format("{x:.{precision}f}", {"x": 1.0, "precision": 1000})
        self.assertEqual(caught.exception.code, "PYTEMPLATECAGE_FORMAT_PRECISION")

    def test_custom_width_cap(self):
        with self.assertRaises(TemplateCageError):
            safe_format("{x:10}", {"x": "a"}, max_format_width=5)

    def test_custom_precision_cap(self):
        with self.assertRaises(TemplateCageError):
            safe_format("{x:.10f}", {"x": 1.0}, max_format_precision=5)


class MalformedFormatTests(TemplateCageTestCase):
    def test_unmatched_open(self):
        with self.assertRaises(TemplateCageError) as caught:
            safe_format("{x", {"x": "a"})
        self.assertEqual(caught.exception.code, "PYTEMPLATECAGE_UNTERMINATED_TAG")

    def test_unmatched_close(self):
        with self.assertRaises(TemplateCageError) as caught:
            safe_format("x}", {})
        self.assertEqual(caught.exception.code, "PYTEMPLATECAGE_INVALID_TEMPLATE")

    def test_empty_field(self):
        with self.assertRaises(TemplateCageError):
            safe_format("{}", {})

    def test_missing_variable(self):
        with self.assertRaises(TemplateCageError) as caught:
            safe_format("{missing}", {})
        self.assertEqual(caught.exception.code, "PYTEMPLATECAGE_MISSING_VARIABLE")

    def test_nested_missing_variable(self):
        with self.assertRaises(TemplateCageError) as caught:
            safe_format("{x:{missing}}", {"x": "a"})
        self.assertEqual(caught.exception.code, "PYTEMPLATECAGE_MISSING_VARIABLE")

    def test_nested_conversion_rejected(self):
        with self.assertRaises(TemplateCageError):
            safe_format("{x:{width!s}}", {"x": "a", "width": 3})

    def test_nested_nested_rejected(self):
        with self.assertRaises(TemplateCageError):
            safe_format("{x:{width:{deep}}}", {"x": "a", "width": 3, "deep": 2})

    def test_bad_conversion(self):
        with self.assertRaises(TemplateCageError):
            safe_format("{x!z}", {"x": "a"})

    def test_bad_spec(self):
        with self.assertRaises(TemplateCageError) as caught:
            safe_format("{x:qqqq}", {"x": "a"})
        self.assertEqual(caught.exception.code, "PYTEMPLATECAGE_INVALID_TEMPLATE")

    def test_expression_length(self):
        with self.assertRaises(TemplateCageError) as caught:
            safe_format("{abcdef}", {"abcdef": "x"}, max_expression_length=3)
        self.assertEqual(caught.exception.code, "PYTEMPLATECAGE_MAX_EXPRESSION_LENGTH")

    def test_mapping_required(self):
        with self.assertRaises(TemplateCageError):
            safe_format("{x}", [])

    def test_unsupported_list_value(self):
        with self.assertRaises(TemplateCageError) as caught:
            safe_format("{x}", {"x": []})
        self.assertEqual(caught.exception.code, "PYTEMPLATECAGE_UNSAFE_VALUE")

    def test_unsupported_object_value(self):
        with self.assertRaises(TemplateCageError):
            safe_format("{x}", {"x": object()})

    def test_unsupported_mapping_value(self):
        with self.assertRaises(TemplateCageError):
            safe_format("{x}", {"x": {}})

    def test_control_input_rejected(self):
        with self.assertRaises(TemplateCageError):
            safe_format("a\x00b{x}", {"x": "x"})

    def test_surrogate_value_is_typed_error(self):
        with self.assertRaises(TemplateCageError) as caught:
            safe_format("{x}", {"x": "\ud800"})
        self.assertEqual(caught.exception.code, "PYTEMPLATECAGE_UNSAFE_VALUE")


class SafeFormatBoundaryRegressionTests(TemplateCageTestCase):
    def test_field_count_uses_max_tags(self):
        with self.assertRaises(TemplateCageError) as caught:
            safe_format("{a}" * 11, {"a": "x"}, max_tags=10)
        self.assertEqual(caught.exception.code, "PYTEMPLATECAGE_MAX_TAGS")

    def test_long_decimal_width_is_typed_error(self):
        with self.assertRaises(TemplateCageError) as caught:
            safe_format("{x:" + ("9" * 5000) + "}", {"x": "a"}, max_expression_length=6000)
        self.assertEqual(caught.exception.code, "PYTEMPLATECAGE_FORMAT_WIDTH")

    def test_mapping_subclass_is_rejected(self):
        class MappingSubclass(dict):
            pass

        with self.assertRaises(TemplateCageError) as caught:
            safe_format("{x}", MappingSubclass(x="a"))
        self.assertEqual(caught.exception.code, "PYTEMPLATECAGE_INVALID_INPUT")

    def test_oversized_nested_spec_value_is_bounded(self):
        with self.assertRaises(TemplateCageError) as caught:
            safe_format("{x:{width}}", {"x": "a", "width": "9" * 1000})
        self.assertEqual(caught.exception.code, "PYTEMPLATECAGE_MAX_EXPRESSION_LENGTH")

    def test_oversized_scalar_is_bounded_before_formatting(self):
        with self.assertRaises(TemplateCageError) as caught:
            safe_format("{x}", {"x": "a" * 101}, max_output_bytes=100)
        self.assertEqual(caught.exception.code, "PYTEMPLATECAGE_MAX_OUTPUT_BYTES")


    def test_object_mapping_keys_are_rejected_without_equality_calls(self):
        calls = []

        class EvilKey:
            def __eq__(self, other):
                calls.append("eq")
                return False

            def __hash__(self):
                return 42

        with self.assertRaises(TemplateCageError) as caught:
            safe_format("{x}", {EvilKey(): "bad", "x": "ok"})
        self.assertEqual(caught.exception.code, "PYTEMPLATECAGE_UNSAFE_VALUE")
        self.assertEqual(calls, [])


    def test_huge_integer_scalar_is_typed_error(self):
        with self.assertRaises(TemplateCageError) as caught:
            safe_format("{x}", {"x": 10 ** 5000})
        self.assertEqual(caught.exception.code, "PYTEMPLATECAGE_UNSAFE_VALUE")


if __name__ == "__main__":
    unittest.main()
