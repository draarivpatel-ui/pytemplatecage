# pytemplatecage

[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/draarivpatel-ui/pytemplatecage/badge)](https://scorecard.dev/viewer/?uri=github.com/draarivpatel-ui/pytemplatecage)

`pytemplatecage` is a zero-dependency Python library for auditing untrusted
template text for Server-Side Template Injection and for rendering a small,
data-only, safe template language without `eval`, `exec`, or attribute access.
It supports Python 3.9 through 3.13 and uses only the standard library.

The package is designed for email builders, notification systems, webhook
payload templates, report generators, AI prompt pipelines, and applications
that accept template-like text before passing it to Jinja2, Django templates,
Mako, Tornado templates, JavaScript template engines, or Python `str.format`.

## Security model

Template syntax is a security boundary when any part of the template is
attacker controlled. A payload such as `{{ user.__class__.__mro__[1] }}` is not
a harmless variable lookup in a capable template engine. It can be the first
step in a Python object graph traversal that reaches file access, command
execution, or application configuration. JavaScript template engines have a
parallel risk through constructors, prototypes, `process`, and `require`.

`pytemplatecage` uses two separate layers:

1. `audit_template` inspects untrusted text before another engine sees it. The
   iterative scanner recognizes Jinja2, Django, Nunjucks, Twig, Mustache,
   Handlebars, Mako, EJS, ERB, Freemarker, Velocity, Thymeleaf, Pug, Smarty,
   Go template, and Python format-string constructs.
   It detects dunder traversal, sandbox escape objects, reflection primitives,
   server-side code tags, include and inheritance directives, raw HTML output,
   encoded or concatenated payload fragments, request parameter smuggling,
   resource exhaustion, malformed structure, and Python format-field traversal.
2. `compile_template` and `render_template` provide a safe alternative when the
   application does not need a full template programming language. The renderer
   implements a bounded Mustache subset using strict exact-dict key lookup. It
   never calls `eval`, `exec`, `getattr`, arbitrary methods, or user objects.
   Underscore-prefixed path segments are rejected at compile time.

The audit layer is conservative. It is meant to stop hostile templates before
they reach a powerful engine, not to prove that every unusual but harmless
construct is valid in every dialect. Applications can use the safe renderer for
data-only use cases and reserve powerful engines for trusted templates.

## Install

```console
python -m pip install pytemplatecage
```

For local development:

```console
python -m pip install .
```

## Auditing templates

```python
from pytemplatecage import audit_template, is_safe_template, validate_template

payload = "{{ ''.__class__.__mro__[1].__subclasses__() }}"
report = audit_template(payload)
print(report.safe)
print([finding.code for finding in report.findings])

assert not is_safe_template(payload)

try:
    validate_template(payload)
except Exception as error:
    print(error)
```

`audit_template` accepts `str`, `bytes`, `bytearray`, or a contiguous byte
`memoryview`. Bytes-like input length is checked before copying. Text must be
strict UTF-8. NUL bytes, disallowed C0 and C1 controls, Unicode format
characters, bidirectional controls, U+2028, and U+2029 are rejected.

A report contains immutable findings and measurements:

```python
report = audit_template("Hello {{ user.name }}")
print(report.safe)
print(report.stats.to_dict())
```

High and critical findings make a report unsafe. Reaching `max_findings` fails
closed even if the retained findings do not include every suppressed finding.
`max_findings=0` is valid and fails closed on the first finding.

## Detected SSTI and escape surfaces

The auditor has explicit coverage for these classes of attack:

- Python dunder and object graph traversal, including `__class__`, `__mro__`,
  `__base__`, `__bases__`, `__subclasses__`, `__globals__`, `__builtins__`,
  `__import__`, `__init__`, `__dict__`, `__code__`, `__closure__`, `__func__`,
  `__self__`, `__module__`, `__loader__`, `__spec__`, `__reduce__`, and
  `__getattribute__`.
- Jinja2 and Django sandbox escape objects such as `cycler`, `joiner`,
  `namespace`, `lipsum`, `self`, `request`, `config`, `url_for`, and
  `get_flashed_messages`.
- Reflection and execution primitives such as `eval`, `exec`, `compile`,
  `open(`, `os.popen`, `subprocess`, `getattr`, `setattr`, `delattr`, and
  `importlib`.
- JavaScript escape tokens such as `constructor`, `__proto__`, `prototype`,
  `globalThis`, `process`, `mainModule`, `require`, `Function`, `Reflect`,
  `Proxy`, and `child_process`.
- String concatenation and adjacent string reassembly such as
  `'__cla' + 'ss__'` and `'__cla' ~ 'ss__'`.
- Hexadecimal, Unicode, and octal string escapes such as
  `"\x5f\x5fclass\x5f\x5f"` and `"\u005f\u005fglobals\u005f\u005f"`.
- Jinja `attr()` and `|attr(...)` attribute traversal filters.
- `request.args` and `request.values` parameter smuggling.
- Python format-string traversal such as `{0.__class__.__mro__[1]}` and
  `{user[password]}`.
- Include, inheritance, macro, import, assignment, call, raw-block, and engine
  load directives.
- Mako and EJS server-side code tags, including `<% ... %>` and `<%! ... %>`.
- Mustache and Handlebars partials such as `{{> partial }}` and delimiter
  mutation blocks.
- Freemarker `<#...>` and `[#...]` directives, `<@...>` and `[@...]` macro
  calls, Velocity `#set`, `#evaluate`, `#parse`, `#include`, method calls, and
  bare class or runtime references such as `$x.class`.
- Thymeleaf, Pug, OGNL, and expression-language braces such as `#{...}`,
  `*{...}`, `@{...}`, `~{...}`, and `%{...}`, plus unescaped `th:utext`.
- Smarty `{php}` and `{eval}` code directives.
- Fullwidth Unicode forms of ASCII template delimiters and operators, which can
  become active syntax if a downstream pipeline applies compatibility
  normalization.
- Arithmetic, concatenation, comparison, and boolean operator expressions that
  prove template evaluation, including canonical probes such as `{{7*7}}`.
- Raw HTML output through `{{{ ... }}}`, `{{& ... }}`, `|safe`, `|raw`,
  `{% autoescape false %}`, and `<%- ... %>` when the selected policy treats
  output as HTML.

Resource bounds cover input bytes, tag count, expression length, structural
nesting, loop nesting, format width and precision, render iterations, output
bytes, and finding count. Scanning is iterative and does not use recursive
regular expressions.

## Safe rendering

The safe renderer supports a deliberately small Mustache subset:

```python
from pytemplatecage import render_template

source = """
Hello {{ user.name | trim | upper }}
{{#if user.admin}}Admin access is enabled{{else}}Standard access{{/if}}
{{#each user.roles}}{{ this }}{{/each}}
"""

result = render_template(source, {
    "user": {
        "name": "  ada  ",
        "admin": False,
        "roles": ["reader", "editor"],
    }
})
print(result.text)
print(result.stats.to_dict())
```

Supported constructs:

- `{{ user.name }}` exact-dict mapping lookup
- `{{ items.0 }}` sequence lookup with numeric path segments
- `{{ this }}` inside a loop
- `{{ root.user.name }}` explicit root lookup
- `{{#if path}}...{{else}}...{{/if}}`
- `{{#unless path}}...{{/unless}}`
- `{{#each items}}...{{else}}...{{/each}}`
- `{{! comment }}`

Supported filters:

| Filter | Behavior |
| --- | --- |
| `upper` | uppercase scalar text |
| `lower` | lowercase scalar text |
| `trim` | remove leading and trailing whitespace |
| `default:'value'` | use a fallback for missing, null, or empty values |
| `truncate:20` | bound displayed length and use ASCII dots for truncation |
| `escape_html` | HTML escape the filtered scalar value |
| `escape_url` | percent encode the filtered scalar value |

Values are data-only. Exact strings, integers, floats, booleans, and `None`
can be rendered. Exact lists and tuples can be iterated. Exact dicts can be
indexed by public string keys. Mapping keys must themselves be exact strings or
integers, and prototype escape segments such as `constructor` and `prototype`
are rejected at compile time. Other objects, including mapping subclasses, are
treated as missing values rather than invoked. Callable objects are never
called. The top-level render data value must be an exact dict.

Interpolation is automatically escaped according to policy:

- `html` escapes `&`, `<`, `>`, double quote, and apostrophe.
- `text` emits scalar text without HTML escaping.
- `json` escapes strings for embedding inside a JSON string literal and also
  encodes `&`, `<`, and `>` as Unicode escapes so embedded JSON text cannot
  close an HTML script element.

The renderer is not a general Mustache implementation. Partials, delimiter
mutation, raw output, lambdas, arbitrary sections, and dynamic filters are
intentionally unsupported. Scalar values and intermediate filter expansions
larger than the configured output budget fail closed instead of being copied or
repeatedly expanded before the final output check.

## Safe format strings

`safe_format` is a bounded replacement for `str.format_map` for simple fields
in an exact dict:

```python
from pytemplatecage import safe_format

print(safe_format("Hello {name}", {"name": "Ada"}))
print(safe_format("{name:{width}}", {"name": "Ada", "width": 8}))
```

It supports escaped braces, simple exact-dict string or integer keys, `!s`,
`!r`, `!a`, ordinary format specifications, and simple nested width fields. It
rejects `.attribute` traversal, `[index]` traversal, private field names,
unsupported objects,
oversized widths, oversized precision, deep or malformed replacement fields,
field count, replacement value size, resolved nested specification size, and
output expansion beyond policy. It does not implement automatic field numbering
because explicit mapping keys are safer and clearer.

## Policies and presets

The immutable `TemplatePolicy` controls input and output limits:

```python
from pytemplatecage import TemplatePolicy, render_template

policy = TemplatePolicy(
    max_bytes=128 * 1024,
    max_tags=500,
    max_nesting_depth=8,
    max_expression_length=384,
    max_loop_depth=3,
    max_iterations=300,
    max_output_bytes=128 * 1024,
    max_findings=128,
)
result = render_template("Hello {{ name }}", {"name": "Ada"}, policy=policy)
```

Named presets:

| Preset | Intended use | Important behavior |
| --- | --- | --- |
| `strict` | default untrusted templates | HTML escaping, raw output flagged, tight bounds |
| `email` | HTML email and notification templates | HTML escaping, tighter tag, loop, iteration, and output caps |
| `notification` | plain text notifications | text mode, raw HTML findings disabled, small output caps |
| `audit` | forensic inspection of larger templates | broad bounds while retaining hard caps and raw HTML detection |

Use `get_policy(name)` to retrieve a preset or pass `preset="email"` to an API.
A custom policy and a preset cannot be passed at the same time. Keyword
overrides create a new immutable policy and never mutate the preset.

## Immutability and object safety

Policies, compiled templates, findings, audit reports, render results, and
statistics are tuple-backed immutable public objects. Normal assignment and
direct `object.__setattr__` writes cannot replace fields or add shadow fields.
Public containers are tuples, frozensets, strings, numbers, booleans, or other
immutable objects. The library never mutates caller-owned render data or format
mappings.

## Command line

```console
pytemplatecage audit template.tpl
pytemplatecage audit template.tpl --json
pytemplatecage render template.tpl --data '{"name":"Ada"}'
pytemplatecage render template.tpl --data @data.json --policy email
pytemplatecage extract-vars template.tpl --json
cat template.tpl | pytemplatecage audit - --json
```

Input is read with a hard byte cap and strict UTF-8 decoding. At most one
trailing line feed is removed. Other leading or trailing whitespace is preserved
so hostile whitespace cannot be hidden by normalization.

Exit codes:

- `0`: audit input is safe, or render and extraction succeeded
- `1`: audit input is unsafe, or the template violates the safe language
- `2`: command-line usage, input, policy, or data loading error

Human-facing output is terminal-neutralized. ANSI controls, C0 and C1 controls,
Unicode format characters, U+2028, and U+2029 are printed as escapes. JSON
output is ASCII escaped and deterministic.

## Deployment guidance

`pytemplatecage` is a defense layer, not a complete application security
program. Use it with these practices:

- Prefer the safe renderer for data-only user customization.
- Audit before storing templates and again before rendering if storage is not
  fully trusted.
- Treat high and critical findings as security signals even when a template
  is not rendered.
- Keep powerful engines such as Jinja2 in sandboxed configurations and never
  expose engine globals to untrusted templates.
- Use output encoding appropriate to the final context in addition to template
  validation.
- Put resource limits around every stage that expands attacker-controlled
  content.
- Do not render partial output after a security exception.
- Keep secrets, credentials, and private object graphs out of render contexts.

The audit does not execute templates and does not use the real parser of every
engine it recognizes. Engine-specific behavior can differ. For the highest
assurance, render data-only templates with `pytemplatecage` itself instead of
feeding attacker-controlled text to a powerful engine.

## Examples

```console
PYTHONPATH=src python3 examples/audit_templates.py
PYTHONPATH=src python3 examples/render_email.py
PYTHONPATH=src python3 examples/safe_formatting.py
```

## Test and build

```console
PYTHONPATH=src python3 -m unittest discover -s tests
python3 -m build
python3 scripts/check_dist.py dist
```

The package has no runtime dependencies. Building requires only a PEP 517
front end and setuptools.
