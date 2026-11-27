"""Safe renderer correctness, isolation, escaping, and resource tests."""
from __future__ import annotations

import copy
import unittest

from helpers import TemplateCageTestCase
from pytemplatecage import (
    EMAIL_POLICY,
    STRICT_POLICY,
    TemplateCageError,
    TemplatePolicy,
    compile_template,
    extract_variables,
    render_template,
)


class RendererBasicTests(TemplateCageTestCase):
    def test_plain_text(self):
        result = render_template("hello", {})
        self.assertEqual(result.text, "hello")
        self.assertEqual(result.stats.output_bytes, 5)

    def test_simple_mapping_lookup(self):
        result = render_template("Hello {{ user.name }}", {"user": {"name": "Ada"}}, preset="notification")
        self.assertEqual(result.text, "Hello Ada")

    def test_nested_mapping_lookup(self):
        data = {"user": {"profile": {"name": "Ada"}}}
        self.assertEqual(render_template("{{ user.profile.name }}", data, preset="notification").text, "Ada")

    def test_sequence_lookup(self):
        data = {"items": ["zero", "one"]}
        self.assertEqual(render_template("{{ items.1 }}", data, preset="notification").text, "one")

    def test_missing_is_empty_by_default(self):
        self.assertEqual(render_template("[{{ missing }}]", {}, preset="notification").text, "[]")

    def test_strict_missing_raises(self):
        with self.assertRaises(TemplateCageError) as caught:
            render_template("{{ missing }}", {}, strict_variables=True)
        self.assertEqual(caught.exception.code, "PYTEMPLATECAGE_MISSING_VARIABLE")

    def test_this_in_loop(self):
        self.assertEqual(render_template("{{#each items}}{{ this }}{{/each}}", {"items": [1, 2, 3]}, preset="notification").text, "123")

    def test_dot_in_loop(self):
        self.assertEqual(render_template("{{#each items}}{{ . }}{{/each}}", {"items": ["a", "b"]}, preset="notification").text, "ab")

    def test_this_sequence_index(self):
        self.assertEqual(render_template("{{#each items}}{{ this.0 }}{{/each}}", {"items": [[1], [2]]}, preset="notification").text, "12")

    def test_loop_mapping_values(self):
        data = {"items": [{"name": "a"}, {"name": "b"}]}
        self.assertEqual(render_template("{{#each items}}{{ name }}{{/each}}", data, preset="notification").text, "ab")

    def test_parent_lookup_inside_loop(self):
        data = {"suffix": "!", "items": [{"name": "a"}, {"name": "b"}]}
        result = render_template("{{#each items}}{{ name }}{{ suffix }}{{/each}}", data, preset="notification")
        self.assertEqual(result.text, "a!b!")

    def test_root_lookup_inside_loop(self):
        data = {"suffix": "!", "items": [{"suffix": "?", "name": "a"}]}
        result = render_template("{{#each items}}{{ root.suffix }}{{ suffix }}{{/each}}", data, preset="notification")
        self.assertEqual(result.text, "!?")

    def test_loop_else_for_empty(self):
        result = render_template("{{#each items}}{{ this }}{{else}}empty{{/each}}", {"items": []}, preset="notification")
        self.assertEqual(result.text, "empty")

    def test_iteration_stats(self):
        result = render_template("{{#each items}}{{ this }}{{/each}}", {"items": [1, 2, 3]}, preset="notification")
        self.assertEqual(result.stats.iterations, 3)

    def test_compiled_template_reuse(self):
        compiled = compile_template("Hello {{ name }}", preset="notification")
        self.assertEqual(compiled.render({"name": "a"}).text, "Hello a")
        self.assertEqual(compiled.render({"name": "b"}).text, "Hello b")

    def test_render_compiled_rejects_policy_override(self):
        compiled = compile_template("Hello")
        with self.assertRaises(TemplateCageError):
            render_template(compiled, {}, preset="email")

    def test_variables_extracted_sorted(self):
        variables = extract_variables("{{ z }}{{#if a}}{{ b }}{{/if}}{{#each items}}{{ name }}{{/each}}")
        self.assertEqual(variables, ("a", "b", "items", "name", "z"))

    def test_data_is_not_mutated(self):
        data = {"user": {"name": "Ada"}, "items": [{"x": 1}]}
        original = copy.deepcopy(data)
        render_template("{{ user.name }}{{#each items}}{{ x }}{{/each}}", data)
        self.assertEqual(data, original)

    def test_result_str(self):
        result = render_template("abc", {})
        self.assertEqual(str(result), "abc")

    def test_surrogate_data_is_typed_error(self):
        with self.assertRaises(TemplateCageError) as caught:
            render_template("{{ x }}", {"x": "\ud800"}, preset="notification")
        self.assertEqual(caught.exception.code, "PYTEMPLATECAGE_UNSAFE_VALUE")

    def test_surrogate_url_filter_is_typed_error(self):
        with self.assertRaises(TemplateCageError) as caught:
            render_template("{{ x|escape_url }}", {"x": "\ud800"}, preset="notification")
        self.assertEqual(caught.exception.code, "PYTEMPLATECAGE_UNSAFE_VALUE")


class RendererSecurityIsolationTests(TemplateCageTestCase):
    def test_dunder_path_rejected_at_compile_time(self):
        with self.assertRaises(TemplateCageError) as caught:
            compile_template("{{ user.__class__ }}")
        self.assertEqual(caught.exception.code, "PYTEMPLATECAGE_DUNDER_ACCESS")

    def test_private_path_rejected_at_compile_time(self):
        with self.assertRaises(TemplateCageError) as caught:
            compile_template("{{ user._secret }}")
        self.assertEqual(caught.exception.code, "PYTEMPLATECAGE_DUNDER_ACCESS")

    def test_object_attributes_are_not_read(self):
        class User(object):
            name = "attribute-secret"

        result = render_template("[{{ user.name }}]", {"user": User()}, preset="notification")
        self.assertEqual(result.text, "[]")

    def test_callable_is_never_called(self):
        def explode():
            raise AssertionError("callable was invoked")

        result = render_template("[{{ value }}]", {"value": explode}, preset="notification")
        self.assertEqual(result.text, "[]")

    def test_method_is_never_called(self):
        class User(object):
            def name(self):
                raise AssertionError("method was invoked")

        result = render_template("[{{ user.name }}]", {"user": User()}, preset="notification")
        self.assertEqual(result.text, "[]")

    def test_callable_in_loop_condition_not_called(self):
        def explode():
            raise AssertionError("callable was invoked")

        result = render_template("{{#if value}}yes{{else}}no{{/if}}", {"value": explode}, preset="notification")
        self.assertEqual(result.text, "no")

    def test_arbitrary_object_iteration_is_empty(self):
        class Evil(object):
            def __iter__(self):
                raise AssertionError("iteration was invoked")

        result = render_template("{{#each value}}x{{else}}empty{{/each}}", {"value": Evil()}, preset="notification")
        self.assertEqual(result.text, "empty")

    def test_raw_triple_rejected(self):
        with self.assertRaises(TemplateCageError) as caught:
            compile_template("{{{x}}}")
        self.assertEqual(caught.exception.code, "PYTEMPLATECAGE_RAW_HTML")

    def test_raw_ampersand_rejected(self):
        with self.assertRaises(TemplateCageError) as caught:
            compile_template("{{& x}}")
        self.assertEqual(caught.exception.code, "PYTEMPLATECAGE_RAW_HTML")

    def test_partial_rejected(self):
        with self.assertRaises(TemplateCageError) as caught:
            compile_template("{{> partial}}")
        self.assertEqual(caught.exception.code, "PYTEMPLATECAGE_PARTIAL_INCLUDE")

    def test_delimiter_mutation_rejected(self):
        with self.assertRaises(TemplateCageError):
            compile_template("{{=<% %>=}}")

    def test_unknown_section_rejected(self):
        with self.assertRaises(TemplateCageError):
            compile_template("{{#exec x}}{{/exec}}")

    def test_unclosed_section_rejected(self):
        with self.assertRaises(TemplateCageError) as caught:
            compile_template("{{#if x}}yes")
        self.assertEqual(caught.exception.code, "PYTEMPLATECAGE_UNBALANCED_BLOCK")

    def test_mismatched_close_rejected(self):
        with self.assertRaises(TemplateCageError):
            compile_template("{{#if x}}{{/unless}}")

    def test_else_outside_section_rejected(self):
        with self.assertRaises(TemplateCageError):
            compile_template("{{else}}")

    def test_duplicate_else_rejected(self):
        with self.assertRaises(TemplateCageError):
            compile_template("{{#if x}}{{else}}{{else}}{{/if}}")

    def test_empty_tag_rejected(self):
        with self.assertRaises(TemplateCageError):
            compile_template("{{   }}")

    def test_unterminated_tag_rejected(self):
        with self.assertRaises(TemplateCageError) as caught:
            compile_template("{{ x")
        self.assertEqual(caught.exception.code, "PYTEMPLATECAGE_UNTERMINATED_TAG")


FILTER_CASES = [
    ("{{ x|upper }}", {"x": "abc"}, "ABC"),
    ("{{ x|lower }}", {"x": "ABC"}, "abc"),
    ("{{ x|trim }}", {"x": "  abc  "}, "abc"),
    ("{{ missing|default:'fallback' }}", {}, "fallback"),
    ("{{ x|default:'fallback' }}", {"x": ""}, "fallback"),
    ("{{ x|default:'fallback' }}", {"x": "value"}, "value"),
    ("{{ x|truncate:8 }}", {"x": "abcdefghijkl"}, "abcde..."),
    ("{{ x|truncate:5 }}", {"x": "abc"}, "abc"),
    ("{{ x|escape_html }}", {"x": "<b>&\"'"}, "&lt;b&gt;&amp;&quot;&#x27;"),
    ("{{ x|escape_url }}", {"x": "a b/c?d=e"}, "a%20b%2Fc%3Fd%3De"),
    ("{{ x|trim|upper }}", {"x": " abc "}, "ABC"),
    ("{{ x|upper|truncate:2 }}", {"x": "abcd"}, "AB"),
    ("{{ missing|default:'a|b' }}", {}, "a|b"),
    ("{{ missing|default:'a}}b' }}", {}, "a}}b"),
]


class GeneratedFilterTests(TemplateCageTestCase):
    pass


def make_filter(index, template, data, expected):
    def test(self):
        result = render_template(template, data, preset="notification")
        self.assertEqual(result.text, expected)
    return test


for index, case in enumerate(FILTER_CASES):
    setattr(GeneratedFilterTests, "test_filter_%03d" % index, make_filter(index, *case))


class FilterValidationTests(TemplateCageTestCase):
    def test_unknown_filter_rejected(self):
        with self.assertRaises(TemplateCageError):
            compile_template("{{ x|exec }}")

    def test_policy_can_disable_filter(self):
        policy = STRICT_POLICY.replace(escape_mode="text", allowed_filters=frozenset(("upper",)))
        with self.assertRaises(TemplateCageError):
            compile_template("{{ x|lower }}", policy=policy)

    def test_policy_can_enable_subset(self):
        policy = STRICT_POLICY.replace(escape_mode="text", allowed_filters=frozenset(("upper",)))
        self.assertEqual(render_template("{{ x|upper }}", {"x": "a"}, policy=policy).text, "A")

    def test_truncate_requires_number(self):
        with self.assertRaises(TemplateCageError):
            compile_template("{{ x|truncate:'x' }}")

    def test_upper_rejects_argument(self):
        with self.assertRaises(TemplateCageError):
            compile_template("{{ x|upper:1 }}")

    def test_unicode_escape_surrogate_rejected(self):
        with self.assertRaises(TemplateCageError):
            compile_template("{{ missing|default:'\\ud800' }}")

    def test_unicode_escape_nul_rejected(self):
        with self.assertRaises(TemplateCageError):
            compile_template("{{ missing|default:'\\u0000' }}")

    def test_unicode_escape_cf_rejected(self):
        with self.assertRaises(TemplateCageError):
            compile_template("{{ missing|default:'\\u200e' }}")

    def test_unicode_escape_tab_allowed(self):
        result = render_template("{{ missing|default:'\\u0009' }}", {}, preset="notification")
        self.assertEqual(result.text, "\t")


HTML_CASES = [
    ("<x>", "&lt;x&gt;"),
    ("a&b", "a&amp;b"),
    ('"', "&quot;"),
    ("'", "&#x27;"),
    ("<script>alert(1)</script>", "&lt;script&gt;alert(1)&lt;/script&gt;"),
]


class GeneratedHtmlEscapeTests(TemplateCageTestCase):
    pass


def make_html(index, value, expected):
    def test(self):
        self.assertEqual(render_template("{{ x }}", {"x": value}).text, expected)
    return test


for index, case in enumerate(HTML_CASES):
    setattr(GeneratedHtmlEscapeTests, "test_html_escape_%03d" % index, make_html(index, *case))


class EscapeModeTests(TemplateCageTestCase):
    def test_text_mode_does_not_html_escape(self):
        self.assertEqual(render_template("{{ x }}", {"x": "<b>"}, preset="notification").text, "<b>")

    def test_json_mode_escapes_quote(self):
        policy = STRICT_POLICY.replace(escape_mode="json")
        self.assertEqual(render_template('{"x":"{{ x }}"}', {"x": 'a"b'}, policy=policy).text, '{"x":"a\\"b"}')

    def test_json_mode_escapes_backslash(self):
        policy = STRICT_POLICY.replace(escape_mode="json")
        self.assertEqual(render_template("{{ x }}", {"x": "a\\b"}, policy=policy).text, "a\\\\b")

    def test_html_escape_filter_does_not_decode_entities(self):
        result = render_template("{{ x|escape_html }}", {"x": "&lt;"})
        self.assertEqual(result.text, "&amp;lt;")

    def test_html_escape_does_not_create_control_characters(self):
        result = render_template("{{ x }}", {"x": "&#x1b;"})
        self.assertEqual(result.text, "&amp;#x1b;")
        self.assertNotIn("\x1b", result.text)


TRUTH_CASES = [
    (None, False), (False, False), (True, True), (0, False), (1, True),
    (0.0, False), (1.5, True), ("", False), ("x", True),
    ([], False), ([1], True), ({}, False), ({"a": 1}, True),
    (object(), False),
]


class GeneratedConditionalTests(TemplateCageTestCase):
    pass


def make_if(index, value, truth):
    def test(self):
        result = render_template("{{#if x}}yes{{else}}no{{/if}}", {"x": value}, preset="notification")
        self.assertEqual(result.text, "yes" if truth else "no")
    return test


def make_unless(index, value, truth):
    def test(self):
        result = render_template("{{#unless x}}yes{{else}}no{{/unless}}", {"x": value}, preset="notification")
        self.assertEqual(result.text, "no" if truth else "yes")
    return test


for index, case in enumerate(TRUTH_CASES):
    setattr(GeneratedConditionalTests, "test_if_%03d" % index, make_if(index, *case))
    setattr(GeneratedConditionalTests, "test_unless_%03d" % index, make_unless(index, *case))


class RendererResourceTests(TemplateCageTestCase):
    def test_max_iterations_global_budget(self):
        data = {"a": [1, 2, 3], "b": [1, 2, 3]}
        source = "{{#each a}}{{#each b}}x{{/each}}{{/each}}"
        with self.assertRaises(TemplateCageError) as caught:
            render_template(source, data, preset="notification", max_iterations=5)
        self.assertEqual(caught.exception.code, "PYTEMPLATECAGE_MAX_ITERATIONS")

    def test_zero_iterations_means_no_loop(self):
        with self.assertRaises(TemplateCageError):
            render_template("{{#each x}}{{ this }}{{/each}}", {"x": [1]}, max_iterations=0)

    def test_max_output_bytes(self):
        with self.assertRaises(TemplateCageError) as caught:
            render_template("abcdef", {}, max_output_bytes=3)
        self.assertEqual(caught.exception.code, "PYTEMPLATECAGE_MAX_OUTPUT_BYTES")

    def test_interpolated_output_counts_toward_cap(self):
        with self.assertRaises(TemplateCageError):
            render_template("{{ x }}", {"x": "abcdef"}, preset="notification", max_output_bytes=3)

    def test_loop_depth_compile_cap(self):
        with self.assertRaises(TemplateCageError) as caught:
            compile_template("{{#each a}}{{#each b}}{{/each}}{{/each}}", max_loop_depth=1)
        self.assertEqual(caught.exception.code, "PYTEMPLATECAGE_MAX_LOOP_DEPTH")

    def test_nesting_compile_cap(self):
        with self.assertRaises(TemplateCageError) as caught:
            compile_template("{{#if a}}{{#if b}}x{{/if}}{{/if}}", max_nesting_depth=1)
        self.assertEqual(caught.exception.code, "PYTEMPLATECAGE_MAX_NESTING_DEPTH")

    def test_expression_length_cap(self):
        with self.assertRaises(TemplateCageError) as caught:
            compile_template("{{ abcdef }}", max_expression_length=3)
        self.assertEqual(caught.exception.code, "PYTEMPLATECAGE_MAX_EXPRESSION_LENGTH")

    def test_tag_count_cap(self):
        with self.assertRaises(TemplateCageError) as caught:
            compile_template("{{a}}{{b}}", max_tags=1)
        self.assertEqual(caught.exception.code, "PYTEMPLATECAGE_MAX_TAGS")

    def test_deep_nesting_iterative_compile(self):
        depth = 2000
        source = "{{#if x}}" * depth + "x" + "{{/if}}" * depth
        compiled = compile_template(source, max_nesting_depth=3000, max_tags=5000, max_iterations=1)
        self.assertEqual(compiled.max_depth, depth)

    def test_deep_nesting_policy_error_not_recursion(self):
        depth = 2000
        source = "{{#if x}}" * depth + "x" + "{{/if}}" * depth
        with self.assertRaises(TemplateCageError) as caught:
            compile_template(source, max_tags=5000)
        self.assertEqual(caught.exception.code, "PYTEMPLATECAGE_MAX_NESTING_DEPTH")


class GeneratedLoopDataTests(TemplateCageTestCase):
    pass


LOOP_CASES = [
    (["a"], "a"), (["a", "b"], "ab"), ([1, 2], "12"),
    ([True, False], "truefalse"), ([None], ""), ([{"x": "z"}], ""),
]


def make_loop(index, items, expected):
    def test(self):
        result = render_template("{{#each items}}{{ this }}{{/each}}", {"items": items}, preset="notification")
        self.assertEqual(result.text, expected)
    return test


for index, case in enumerate(LOOP_CASES):
    setattr(GeneratedLoopDataTests, "test_loop_data_%03d" % index, make_loop(index, *case))


class RendererBoundaryRegressionTests(TemplateCageTestCase):
    def test_mapping_subclass_methods_are_not_invoked(self):
        calls = []

        class EvilMapping(dict):
            def __getitem__(self, key):
                calls.append("getitem")
                raise KeyError(key)

            def __len__(self):
                calls.append("len")
                return 1

        result = render_template("[{{ user.name }}]", {"user": EvilMapping()}, preset="notification")
        self.assertEqual(result.text, "[]")
        self.assertEqual(calls, [])

    def test_top_level_mapping_subclass_is_rejected(self):
        class MappingSubclass(dict):
            pass

        with self.assertRaises(TemplateCageError) as caught:
            render_template("hello", MappingSubclass())
        self.assertEqual(caught.exception.code, "PYTEMPLATECAGE_INVALID_INPUT")

    def test_deep_lookup_is_iterative(self):
        depth = 1000
        data = {}
        current = data
        for _index in range(depth - 1):
            child = {}
            current["n"] = child
            current = child
        current["n"] = "end"
        source = "{{ " + ".".join(["n"] * depth) + " }}"
        result = render_template(source, data, preset="notification", max_expression_length=3000)
        self.assertEqual(result.text, "end")

    def test_cyclic_context_does_not_recurse(self):
        data = {}
        data["self"] = data
        result = render_template("[{{ self.self.self }}]", data, preset="notification")
        self.assertEqual(result.text, "[]")

    def test_json_mode_blocks_script_breakout(self):
        policy = STRICT_POLICY.replace(escape_mode="json")
        result = render_template("{{ x }}", {"x": "</script><script>alert(1)</script>&"}, policy=policy)
        self.assertNotIn("</script>", result.text)
        self.assertNotIn("<script>", result.text)
        self.assertIn("\\u003c", result.text)

    def test_long_sequence_index_does_not_raise_numeric_error(self):
        source = "{{ items." + ("9" * 5000) + " }}"
        result = render_template(source, {"items": ["x"]}, preset="notification", max_expression_length=6000)
        self.assertEqual(result.text, "")

    def test_repeated_escape_filter_expansion_is_bounded(self):
        source = "{{ x" + "|escape_html" * 5 + " }}"
        with self.assertRaises(TemplateCageError) as caught:
            render_template(source, {"x": "<" * 50}, max_output_bytes=100)
        self.assertEqual(caught.exception.code, "PYTEMPLATECAGE_MAX_OUTPUT_BYTES")

    def test_oversized_numeric_filter_argument_is_typed_error(self):
        with self.assertRaises(TemplateCageError) as caught:
            compile_template("{{ x|truncate:" + ("9" * 5000) + " }}", max_expression_length=6000)
        self.assertEqual(caught.exception.code, "PYTEMPLATECAGE_INVALID_TEMPLATE")


    def test_object_mapping_keys_are_rejected_without_equality_calls(self):
        calls = []

        class EvilKey:
            def __eq__(self, other):
                calls.append("eq")
                return False

            def __hash__(self):
                return 42

        with self.assertRaises(TemplateCageError) as caught:
            render_template("{{ x }}", {EvilKey(): "bad", "x": "ok"})
        self.assertEqual(caught.exception.code, "PYTEMPLATECAGE_UNSAFE_VALUE")
        self.assertEqual(calls, [])


    def test_prototype_escape_path_segments_are_rejected(self):
        for source in ("{{ constructor }}", "{{ prototype }}", "{{ constructor.constructor }}"):
            with self.assertRaises(TemplateCageError) as caught:
                compile_template(source)
            self.assertEqual(caught.exception.code, "PYTEMPLATECAGE_JS_ESCAPE")


    def test_huge_integer_scalar_is_typed_error(self):
        with self.assertRaises(TemplateCageError) as caught:
            render_template("{{ x }}", {"x": 10 ** 5000})
        self.assertEqual(caught.exception.code, "PYTEMPLATECAGE_UNSAFE_VALUE")


    def test_default_filter_does_not_invoke_object_equality(self):
        calls = []

        class EvilValue:
            def __eq__(self, other):
                calls.append(other)
                return True

        result = render_template("[{{ x|default:'fallback' }}]", {"x": EvilValue()}, preset="notification")
        self.assertEqual(result.text, "[]")
        self.assertEqual(calls, [])


if __name__ == "__main__":
    unittest.main()
