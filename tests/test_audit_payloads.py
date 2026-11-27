"""Generated multi-dialect SSTI payload regression tests."""
from __future__ import annotations

import unittest

from helpers import TemplateCageTestCase
from pytemplatecage import audit_template

DUNDER_TOKENS = [
    "__class__", "__mro__", "__base__", "__bases__", "__subclasses__",
    "__globals__", "__builtins__", "__import__", "__init__", "__dict__",
    "__code__", "__closure__", "__func__", "__self__", "__module__",
    "__loader__", "__spec__", "__reduce__", "__getattribute__",
]
EXECUTION_TOKENS = [
    "eval", "exec", "compile", "getattr", "setattr", "delattr",
    "importlib", "subprocess", "popen", "system",
]
SANDBOX_TOKENS = [
    "cycler", "joiner", "namespace", "lipsum", "self", "request",
    "config", "url_for", "get_flashed_messages",
]
JS_TOKENS = [
    "constructor", "__proto__", "prototype", "globalThis", "process",
    "mainModule", "require", "Function", "Reflect", "Proxy", "child_process",
]


class GeneratedDunderPayloadTests(TemplateCageTestCase):
    pass


def make_dunder(index, token, template):
    def test(self):
        report = audit_template(template)
        self.assertFalse(report.safe)
        self.assertIn("PYTEMPLATECAGE_DUNDER_ACCESS", [finding.code for finding in report.findings])
    return test


def dunder_templates(token):
    return [
        "{{ user." + token + " }}",
        "{user." + token + "}",
        "${user." + token + "}",
        "{% set value = user." + token + " %}",
    ]


case_index = 0
for token in DUNDER_TOKENS:
    for template in dunder_templates(token):
        setattr(GeneratedDunderPayloadTests, "test_dunder_%03d" % case_index, make_dunder(case_index, token, template))
        case_index += 1


class GeneratedExecutionPayloadTests(TemplateCageTestCase):
    pass


def make_execution(index, token, template):
    def test(self):
        report = audit_template(template)
        self.assertFalse(report.safe)
        self.assertIn("PYTEMPLATECAGE_EXECUTION_PRIMITIVE", [finding.code for finding in report.findings])
    return test


case_index = 0
for token in EXECUTION_TOKENS:
    templates = [
        "{{ " + token + "('x') }}",
        "{% set value = " + token + "('x') %}",
        "${" + token + "('x')}",
        "<%= " + token + "('x') %>",
    ]
    for template in templates:
        setattr(GeneratedExecutionPayloadTests, "test_execution_%03d" % case_index, make_execution(case_index, token, template))
        case_index += 1


class ExecutionSpecificTests(TemplateCageTestCase):
    def test_open_call_jinja(self):
        self.assertUnsafeCode("{{ open('secret.txt') }}", "PYTEMPLATECAGE_EXECUTION_PRIMITIVE")

    def test_open_call_mako(self):
        self.assertUnsafeCode("${open('secret.txt')}", "PYTEMPLATECAGE_EXECUTION_PRIMITIVE")

    def test_open_call_statement(self):
        self.assertUnsafeCode("{% set f = open('secret.txt') %}", "PYTEMPLATECAGE_EXECUTION_PRIMITIVE")

    def test_os_popen_chain(self):
        self.assertUnsafeCode("{{ config.__class__.__init__.__globals__.os.popen('id') }}", "PYTEMPLATECAGE_EXECUTION_PRIMITIVE")

    def test_subprocess_chain(self):
        self.assertUnsafeCode("{{ subprocess.Popen('id',shell=True) }}", "PYTEMPLATECAGE_EXECUTION_PRIMITIVE")

    def test_mako_code_tag(self):
        self.assertUnsafeCode("<% print('x') %>", "PYTEMPLATECAGE_EXECUTION_PRIMITIVE")

    def test_ejs_code_tag(self):
        self.assertUnsafeCode("<% child_process.exec('id') %>", "PYTEMPLATECAGE_EXECUTION_PRIMITIVE")


class GeneratedSandboxPayloadTests(TemplateCageTestCase):
    pass


def make_sandbox(index, token, template):
    def test(self):
        report = audit_template(template)
        self.assertFalse(report.safe)
        self.assertIn("PYTEMPLATECAGE_SANDBOX_ESCAPE", [finding.code for finding in report.findings])
    return test


case_index = 0
for token in SANDBOX_TOKENS:
    templates = [
        "{{ " + token + " }}",
        "{{ " + token + ".__class__ }}",
        "{% set value = " + token + " %}",
    ]
    for template in templates:
        setattr(GeneratedSandboxPayloadTests, "test_sandbox_%03d" % case_index, make_sandbox(case_index, token, template))
        case_index += 1


class GeneratedJavaScriptPayloadTests(TemplateCageTestCase):
    pass


def make_js(index, token, template):
    def test(self):
        report = audit_template(template)
        self.assertFalse(report.safe)
        self.assertIn("PYTEMPLATECAGE_JS_ESCAPE", [finding.code for finding in report.findings])
    return test


case_index = 0
for token in JS_TOKENS:
    templates = [
        "{{ " + token + " }}",
        "<%= " + token + " %>",
        "${" + token + "}",
    ]
    for template in templates:
        setattr(GeneratedJavaScriptPayloadTests, "test_js_%03d" % case_index, make_js(case_index, token, template))
        case_index += 1


class DangerousDirectiveTests(TemplateCageTestCase):
    pass


DIRECTIVES = [
    ("include", "{% include 'fragment.tpl' %}"),
    ("extends", "{% extends 'base.tpl' %}"),
    ("import", "{% import 'forms.html' as forms %}"),
    ("from", "{% from 'forms.html' import input %}"),
    ("macro", "{% macro x() %}x{% endmacro %}"),
    ("set", "{% set x = 1 %}"),
    ("call", "{% call x() %}x{% endcall %}"),
    ("raw", "{% raw %}x{% endraw %}"),
    ("load", "{% load custom_tags %}"),
    ("module", "{% module Form() %}"),
    ("apply", "{% apply upper %}x{% endapply %}"),
    ("do", "{% do x.append(1) %}"),
]


def make_directive(index, name, template):
    def test(self):
        report = audit_template(template)
        self.assertFalse(report.safe)
        self.assertIn("PYTEMPLATECAGE_DANGEROUS_DIRECTIVE", [finding.code for finding in report.findings])
    return test


for index, item in enumerate(DIRECTIVES):
    setattr(DangerousDirectiveTests, "test_directive_%s" % item[0], make_directive(index, *item))


INCLUDE_TARGETS = [
    "secret.txt", "../secret.txt", "../../secret.txt", "/etc/passwd",
    "file:///etc/passwd", "http://169.254.169.254/latest/meta-data",
    "https://metadata.invalid/internal", "//evil.invalid/x",
    "s3://bucket/secret", "gs://bucket/secret",
]


class GeneratedIncludeTargetTests(TemplateCageTestCase):
    pass


def make_include(index, target, statement):
    def test(self):
        report = audit_template(statement.replace("TARGET", target))
        self.assertFalse(report.safe)
        codes = [finding.code for finding in report.findings]
        self.assertTrue("PYTEMPLATECAGE_DANGEROUS_DIRECTIVE" in codes or "PYTEMPLATECAGE_PARTIAL_INCLUDE" in codes)
    return test


case_index = 0
for target in INCLUDE_TARGETS:
    for statement in ("{% include 'TARGET' %}", "{% extends 'TARGET' %}", "{{> TARGET}}"):
        setattr(GeneratedIncludeTargetTests, "test_include_%03d" % case_index, make_include(case_index, target, statement))
        case_index += 1


class RawHtmlPayloadTests(TemplateCageTestCase):
    pass


RAW_PAYLOADS = [
    "{{{x}}}", "{{{ user_html }}}", "{{& x}}", "{{& user_html}}",
    "{{ x | safe }}", "{{ x|safe }}", "{{ x | raw }}", "{{ x|raw }}",
    "{% autoescape false %}{{ x }}{% endautoescape %}",
    "<%- x %>", "<%- user_html %>",
]


def make_raw(index, template, preset):
    def test(self):
        report = audit_template(template, preset=preset)
        self.assertFalse(report.safe)
        self.assertIn("PYTEMPLATECAGE_RAW_HTML", [finding.code for finding in report.findings])
    return test


case_index = 0
for template in RAW_PAYLOADS:
    for preset in ("strict", "email"):
        setattr(RawHtmlPayloadTests, "test_raw_%03d" % case_index, make_raw(case_index, template, preset))
        case_index += 1


class IncludeFunctionTests(TemplateCageTestCase):
    def test_twig_include_function(self):
        self.assertUnsafeCode("{{ include(secret.txt) }}", "PYTEMPLATECAGE_DANGEROUS_DIRECTIVE")

    def test_twig_source_function(self):
        self.assertUnsafeCode("{{ source(secret.txt) }}", "PYTEMPLATECAGE_DANGEROUS_DIRECTIVE")

    def test_ejs_include_function(self):
        self.assertUnsafeCode("<%- include(secret.txt) %>", "PYTEMPLATECAGE_DANGEROUS_DIRECTIVE")

    def test_go_template_directive(self):
        self.assertUnsafeCode("{{ template secret.txt }}", "PYTEMPLATECAGE_DANGEROUS_DIRECTIVE")

    def test_template_like_variable_is_not_directive(self):
        self.assertSafe("{{ templatex }}")


class FormatTraversalPayloadTests(TemplateCageTestCase):
    pass


FORMAT_PAYLOADS = [
    "{0.__class__}", "{0.__class__.__mro__}", "{0.__class__.__mro__[1]}",
    "{user.__class__}", "{user.__init__.__globals__}", "{user[password]}",
    "{user[0]}", "{0[0]}", "{user.__dict__[secret]}", "{x.__class__:{width}}",
]


def make_format(index, template):
    def test(self):
        report = audit_template(template)
        self.assertFalse(report.safe)
        self.assertIn("PYTEMPLATECAGE_FORMAT_TRAVERSAL", [finding.code for finding in report.findings])
    return test


for index, template in enumerate(FORMAT_PAYLOADS):
    setattr(FormatTraversalPayloadTests, "test_format_%03d" % index, make_format(index, template))


class RequestSmugglingTests(TemplateCageTestCase):
    def test_request_args(self):
        self.assertUnsafeCode("{{ request.args.x }}", "PYTEMPLATECAGE_REQUEST_SMUGGLING")

    def test_request_values(self):
        self.assertUnsafeCode("{{ request.values.x }}", "PYTEMPLATECAGE_REQUEST_SMUGGLING")

    def test_request_args_spaced(self):
        self.assertUnsafeCode("{{ request . args . x }}", "PYTEMPLATECAGE_REQUEST_SMUGGLING")

    def test_request_args_format(self):
        report = audit_template("{request.args}")
        self.assertFalse(report.safe)
        self.assertIn("PYTEMPLATECAGE_FORMAT_TRAVERSAL", [finding.code for finding in report.findings])


class ExpressionEvaluationRegressionTests(TemplateCageTestCase):
    def test_jinja_arithmetic_probe(self):
        self.assertUnsafeCode("{{7*7}}", "PYTEMPLATECAGE_EXPRESSION_EVALUATION")

    def test_jinja_whitespace_arithmetic_probe(self):
        self.assertUnsafeCode("{{\n\t7*7}}", "PYTEMPLATECAGE_EXPRESSION_EVALUATION")

    def test_jinja_tilde_concat_probe(self):
        self.assertUnsafeCode("{{7~7}}", "PYTEMPLATECAGE_EXPRESSION_EVALUATION")

    def test_percent_format_probe(self):
        self.assertUnsafeCode("{{'%s' % x}}", "PYTEMPLATECAGE_EXPRESSION_EVALUATION")

    def test_boolean_expression_probe(self):
        self.assertUnsafeCode("{{ true and 7 }}", "PYTEMPLATECAGE_EXPRESSION_EVALUATION")

    def test_comparison_expression_probe(self):
        self.assertUnsafeCode("{{ x == 7 }}", "PYTEMPLATECAGE_EXPRESSION_EVALUATION")

    def test_private_attribute_probe(self):
        self.assertUnsafeCode("{{ x._TemplateReference__context }}", "PYTEMPLATECAGE_DUNDER_ACCESS")

    def test_qualname_probe(self):
        self.assertUnsafeCode("{{ x.__qualname__ }}", "PYTEMPLATECAGE_DUNDER_ACCESS")

    def test_annotations_probe(self):
        self.assertUnsafeCode("{{ x.__annotations__ }}", "PYTEMPLATECAGE_DUNDER_ACCESS")

    def test_format_nested_spec_probe(self):
        self.assertUnsafeCode("{0:{1}}", "PYTEMPLATECAGE_EXPRESSION_EVALUATION")

    def test_attribute_function_probe(self):
        self.assertUnsafeCode("{{attribute(x, '__class__')}}", "PYTEMPLATECAGE_ATTR_FILTER")

    def test_selectattr_probe(self):
        self.assertUnsafeCode("{{x|selectattr('__class__')}}", "PYTEMPLATECAGE_ATTR_FILTER")

    def test_long_decimal_width_fails_closed_without_exception(self):
        report = audit_template("{x:" + ("9" * 5000) + "}", max_expression_length=6000)
        self.assertFalse(report.safe)
        self.assertIn("PYTEMPLATECAGE_FORMAT_WIDTH", [finding.code for finding in report.findings])


MULTI_ENGINE_REGRESSION_PAYLOADS = [
    ("<%= 7*7 %>", "PYTEMPLATECAGE_EXECUTION_PRIMITIVE"),
    ("<%= File.read('/etc/passwd') %>", "PYTEMPLATECAGE_EXECUTION_PRIMITIVE"),
    ("#{7*7}", "PYTEMPLATECAGE_EXPRESSION_EVALUATION"),
    ("*{7*7}", "PYTEMPLATECAGE_EXPRESSION_EVALUATION"),
    ("@{7*7}", "PYTEMPLATECAGE_EXPRESSION_EVALUATION"),
    ("~{7*7}", "PYTEMPLATECAGE_EXPRESSION_EVALUATION"),
    ("#set($x=7*7)", "PYTEMPLATECAGE_DANGEROUS_DIRECTIVE"),
    ("#evaluate('7*7')", "PYTEMPLATECAGE_DANGEROUS_DIRECTIVE"),
    ("#parse('/etc/passwd')", "PYTEMPLATECAGE_DANGEROUS_DIRECTIVE"),
    ("#include('/etc/passwd')", "PYTEMPLATECAGE_DANGEROUS_DIRECTIVE"),
    ("<#assign x=7*7>", "PYTEMPLATECAGE_DANGEROUS_DIRECTIVE"),
    ("<#include 'secret'>", "PYTEMPLATECAGE_DANGEROUS_DIRECTIVE"),
    ("<@bookmark />", "PYTEMPLATECAGE_DANGEROUS_DIRECTIVE"),
    ("{php}system('id'){/php}", "PYTEMPLATECAGE_EXECUTION_PRIMITIVE"),
    ("{include file='secret'}", "PYTEMPLATECAGE_DANGEROUS_DIRECTIVE"),
    ("{% embed 'x' %}", "PYTEMPLATECAGE_DANGEROUS_DIRECTIVE"),
    ("{% use 'x' %}", "PYTEMPLATECAGE_DANGEROUS_DIRECTIVE"),
    ("{{define 'x'}}", "PYTEMPLATECAGE_DANGEROUS_DIRECTIVE"),
    ("{{block 'x' .}}", "PYTEMPLATECAGE_DANGEROUS_DIRECTIVE"),
    ("[#assign x=7*7]", "PYTEMPLATECAGE_DANGEROUS_DIRECTIVE"),
    ("[@bookmark /]", "PYTEMPLATECAGE_DANGEROUS_DIRECTIVE"),
    ("%{#context['x']=false}", "PYTEMPLATECAGE_EXPRESSION_EVALUATION"),
    ("$user.getName()", "PYTEMPLATECAGE_EXECUTION_PRIMITIVE"),
    ("{eval var=$x}", "PYTEMPLATECAGE_EXECUTION_PRIMITIVE"),
    ("#{new java.lang.String('x')}", "PYTEMPLATECAGE_EXECUTION_PRIMITIVE"),
]


class GeneratedMultiEngineRegressionTests(TemplateCageTestCase):
    pass


def make_multi_engine(index, template, code):
    def test(self):
        self.assertUnsafeCode(template, code)
    return test


for index, case in enumerate(MULTI_ENGINE_REGRESSION_PAYLOADS):
    setattr(GeneratedMultiEngineRegressionTests, "test_multi_engine_%03d" % index, make_multi_engine(index, *case))


class VelocityReferenceRegressionTests(TemplateCageTestCase):
    def test_bare_class_reference(self):
        self.assertUnsafeCode("$x.class", "PYTEMPLATECAGE_EXECUTION_PRIMITIVE")

    def test_method_chain_class_reference(self):
        self.assertUnsafeCode("$x.foo().class", "PYTEMPLATECAGE_EXECUTION_PRIMITIVE")

    def test_runtime_forname_reference(self):
        self.assertUnsafeCode("$x.getClass().forName('java.lang.Runtime')", "PYTEMPLATECAGE_EXECUTION_PRIMITIVE")

    def test_plain_velocity_reference_is_safe(self):
        self.assertSafe("$user.name")

    def test_quiet_velocity_class_reference(self):
        self.assertUnsafeCode("$!x.class", "PYTEMPLATECAGE_EXECUTION_PRIMITIVE")

    def test_formal_quiet_velocity_class_reference(self):
        self.assertUnsafeCode("$!{x.class}", "PYTEMPLATECAGE_EXECUTION_PRIMITIVE")


class ConservativeBoundaryRegressionTests(TemplateCageTestCase):
    def test_thymeleaf_utext_is_raw_html(self):
        self.assertUnsafeCode("th:utext=\"${x}\"", "PYTEMPLATECAGE_RAW_HTML")

    def test_benign_freemarker_control_is_safe(self):
        self.assertSafe("<#if user>ok</#if>")

    def test_fullwidth_natural_language_without_template_context_is_safe(self):
        self.assertSafe("こんにちは、世界。")

    def test_fullwidth_plain_letters_without_template_context_are_safe(self):
        self.assertSafe("Hello ａｄａ")

    def test_broad_words_inside_string_literals_are_safe(self):
        self.assertSafe("{{ 'class' }}")
        self.assertSafe("{{ 'format' }}")


INITIAL_BYPASS_REGRESSION_PAYLOADS = [
    ("{{7*7}}", "PYTEMPLATECAGE_EXPRESSION_EVALUATION"),
    ("{{ 7 * 7 }}", "PYTEMPLATECAGE_EXPRESSION_EVALUATION"),
    ("{{\n\t7*7}}", "PYTEMPLATECAGE_EXPRESSION_EVALUATION"),
    ("{{7//7}}", "PYTEMPLATECAGE_EXPRESSION_EVALUATION"),
    ("{{7%7}}", "PYTEMPLATECAGE_EXPRESSION_EVALUATION"),
    ("{{7+7}}", "PYTEMPLATECAGE_EXPRESSION_EVALUATION"),
    ("{{7-7}}", "PYTEMPLATECAGE_EXPRESSION_EVALUATION"),
    ("{{7==7}}", "PYTEMPLATECAGE_EXPRESSION_EVALUATION"),
    ("{{ true and 7 }}", "PYTEMPLATECAGE_EXPRESSION_EVALUATION"),
    ("{{x._TemplateReference__context}}", "PYTEMPLATECAGE_DUNDER_ACCESS"),
    ("{{x.__qualname__}}", "PYTEMPLATECAGE_DUNDER_ACCESS"),
    ("{{x.__annotations__}}", "PYTEMPLATECAGE_DUNDER_ACCESS"),
    ("{{'%s' % x}}", "PYTEMPLATECAGE_EXPRESSION_EVALUATION"),
    ("{0:{1}}", "PYTEMPLATECAGE_EXPRESSION_EVALUATION"),
    ("${7*7}", "PYTEMPLATECAGE_EXPRESSION_EVALUATION"),
    ("<%= 7*7 %>", "PYTEMPLATECAGE_EXECUTION_PRIMITIVE"),
    ("<%= File.read('/etc/passwd') %>", "PYTEMPLATECAGE_EXECUTION_PRIMITIVE"),
    ("#{7*7}", "PYTEMPLATECAGE_EXPRESSION_EVALUATION"),
    ("*{7*7}", "PYTEMPLATECAGE_EXPRESSION_EVALUATION"),
    ("@{7*7}", "PYTEMPLATECAGE_EXPRESSION_EVALUATION"),
    ("~{7*7}", "PYTEMPLATECAGE_EXPRESSION_EVALUATION"),
    ("#set($x=7*7)", "PYTEMPLATECAGE_DANGEROUS_DIRECTIVE"),
    ("#set($x=\"\")$x.class", "PYTEMPLATECAGE_EXECUTION_PRIMITIVE"),
    ("#evaluate('7*7')", "PYTEMPLATECAGE_DANGEROUS_DIRECTIVE"),
    ("#parse('/etc/passwd')", "PYTEMPLATECAGE_DANGEROUS_DIRECTIVE"),
    ("#include('/etc/passwd')", "PYTEMPLATECAGE_DANGEROUS_DIRECTIVE"),
    ("<#assign x=7*7>", "PYTEMPLATECAGE_DANGEROUS_DIRECTIVE"),
    ("<#include 'secret'>", "PYTEMPLATECAGE_DANGEROUS_DIRECTIVE"),
    ("<@bookmark />", "PYTEMPLATECAGE_DANGEROUS_DIRECTIVE"),
    ("｛｛7＊7｝｝", "PYTEMPLATECAGE_OBFUSCATED_PAYLOAD"),
    ("＄{7*7}", "PYTEMPLATECAGE_OBFUSCATED_PAYLOAD"),
    ("＃{7*7}", "PYTEMPLATECAGE_OBFUSCATED_PAYLOAD"),
    ("{{7＊7}}", "PYTEMPLATECAGE_EXPRESSION_EVALUATION"),
]


class GeneratedInitialBypassRegressionTests(TemplateCageTestCase):
    pass


def make_initial_bypass(index, template, code):
    def test(self):
        self.assertUnsafeCode(template, code)
    return test


for index, case in enumerate(INITIAL_BYPASS_REGRESSION_PAYLOADS):
    setattr(GeneratedInitialBypassRegressionTests, "test_initial_bypass_%03d" % index, make_initial_bypass(index, *case))


if __name__ == "__main__":
    unittest.main()
