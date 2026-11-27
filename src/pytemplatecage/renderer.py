"""Zero-evaluation sandboxed Mustache-subset renderer."""
from __future__ import annotations

import html
import json
import unicodedata
from collections import namedtuple
from typing import Any, Iterable, List, Optional, Sequence, Tuple
from urllib.parse import quote

from ._input import coerce_text
from .errors import ERROR_CODES, TemplateCageError
from .policy import TemplatePolicy, normalize_policy

_MISSING = object()
_SAFE_SCALARS = (str, int, float, bool)

_RenderStatsBase = namedtuple("TemplateRenderStats", ("output_bytes", "iterations", "variable_count", "max_depth"))


class TemplateRenderStats(_RenderStatsBase):
    """Immutable render measurements."""

    __slots__ = ()

    def __new__(cls, output_bytes: int, iterations: int, variable_count: int, max_depth: int) -> "TemplateRenderStats":
        values = (output_bytes, iterations, variable_count, max_depth)
        for value in values:
            if type(value) is not int or value < 0:
                raise ValueError("render statistics must be non-negative integers")
        return tuple.__new__(cls, values)

    def to_dict(self) -> dict:
        return self._asdict()


_RenderResultBase = namedtuple("TemplateRenderResult", ("text", "stats"))


class TemplateRenderResult(_RenderResultBase):
    """Immutable rendered output plus security-relevant measurements."""

    __slots__ = ()

    def __new__(cls, text: str, stats: TemplateRenderStats) -> "TemplateRenderResult":
        if type(text) is not str or type(stats) is not TemplateRenderStats:
            raise ValueError("invalid render result")
        return tuple.__new__(cls, (text, stats))

    def __str__(self) -> str:
        return self.text

    def to_dict(self) -> dict:
        return {"text": self.text, "stats": self.stats.to_dict()}


_CompiledBase = namedtuple(
    "CompiledTemplate",
    ("nodes", "variables", "policy", "source_bytes", "max_depth", "max_loop_depth"),
)


class CompiledTemplate(_CompiledBase):
    """Immutable compiled safe-template program."""

    __slots__ = ()

    def __new__(
        cls,
        nodes: Iterable[tuple],
        variables: Iterable[str],
        policy: TemplatePolicy,
        source_bytes: int,
        max_depth: int,
        max_loop_depth: int,
    ) -> "CompiledTemplate":
        frozen_nodes = tuple(nodes)
        _validate_node_tree(frozen_nodes)
        frozen_variables = tuple(variables)
        for variable in frozen_variables:
            if type(variable) is not str:
                raise ValueError("compiled template variables must be strings")
        if type(policy) is not TemplatePolicy:
            raise ValueError("compiled template policy must be a TemplatePolicy")
        for value in (source_bytes, max_depth, max_loop_depth):
            if type(value) is not int or value < 0:
                raise ValueError("compiled template measurements must be non-negative integers")
        return tuple.__new__(cls, (frozen_nodes, frozen_variables, policy, source_bytes, max_depth, max_loop_depth))

    def render(self, data: dict) -> TemplateRenderResult:
        return _render_compiled(self, data)

    def to_dict(self) -> dict:
        return {
            "variables": list(self.variables),
            "policy": self.policy.to_dict(),
            "source_bytes": self.source_bytes,
            "max_depth": self.max_depth,
            "max_loop_depth": self.max_loop_depth,
        }


def _validate_node_tree(nodes: Tuple[tuple, ...]) -> None:
    pending = [nodes]
    while pending:
        current = pending.pop()
        if type(current) is not tuple:
            raise ValueError("compiled node children must be tuples")
        for node in current:
            if type(node) is not tuple or len(node) < 2 or type(node[0]) is not str:
                raise ValueError("compiled nodes must be immutable tuples")
            kind = node[0]
            if kind == "text":
                if len(node) != 3 or type(node[1]) is not str or type(node[2]) is not int:
                    raise ValueError("invalid compiled text node")
            elif kind == "var":
                if len(node) != 4 or type(node[1]) is not tuple or type(node[2]) is not tuple or type(node[3]) is not int:
                    raise ValueError("invalid compiled variable node")
                for segment in node[1]:
                    if type(segment) is not str:
                        raise ValueError("compiled variable paths must contain strings")
                for filter_item in node[2]:
                    if type(filter_item) is not tuple or len(filter_item) != 2 or type(filter_item[0]) is not str:
                        raise ValueError("compiled filters must be immutable pairs")
                    if filter_item[1] is not None and type(filter_item[1]) not in (str, int, bool):
                        raise ValueError("compiled filter arguments must be immutable scalars")
            elif kind in ("if", "unless", "each"):
                if len(node) != 5 or type(node[1]) is not tuple or type(node[4]) is not int:
                    raise ValueError("invalid compiled section node")
                for segment in node[1]:
                    if type(segment) is not str:
                        raise ValueError("compiled section paths must contain strings")
                pending.append(node[2])
                pending.append(node[3])
            else:
                raise ValueError("unknown compiled node kind")


def _template_error(code: str, detail: str, offset: int = 0) -> TemplateCageError:
    return TemplateCageError(code, detail, offset)


def _split_pipes(expression: str) -> List[str]:
    parts = []  # type: List[str]
    start = 0
    index = 0
    quote_character = None  # type: Optional[str]
    escaped = False
    while index < len(expression):
        character = expression[index]
        if quote_character is not None:
            if escaped:
                escaped = False
            elif character == "\\":
                escaped = True
            elif character == quote_character:
                quote_character = None
        else:
            if character in ("'", '"'):
                quote_character = character
            elif character == "|":
                parts.append(expression[start:index])
                start = index + 1
        index += 1
    if quote_character is not None:
        raise _template_error(ERROR_CODES["INVALID_TEMPLATE"], "unterminated quoted filter argument")
    parts.append(expression[start:])
    return parts


def _decode_quoted(value: str) -> str:
    if len(value) < 2 or value[0] not in ("'", '"') or value[-1] != value[0]:
        raise _template_error(ERROR_CODES["INVALID_TEMPLATE"], "filter string arguments must be quoted")
    body = value[1:-1]
    result = []  # type: List[str]
    index = 0
    escapes = {"n": "\n", "r": "\r", "t": "\t", "\\": "\\", "'": "'", '"': '"'}
    while index < len(body):
        if body[index] != "\\":
            result.append(body[index])
            index += 1
            continue
        if index + 1 >= len(body):
            raise _template_error(ERROR_CODES["INVALID_TEMPLATE"], "trailing escape in filter argument")
        marker = body[index + 1]
        if marker in escapes:
            result.append(escapes[marker])
            index += 2
        elif marker == "u" and index + 5 < len(body):
            digits = body[index + 2:index + 6]
            if all(character in "0123456789abcdefABCDEF" for character in digits):
                codepoint = int(digits, 16)
                decoded = chr(codepoint)
                if (0xD800 <= codepoint <= 0xDFFF or codepoint == 0 or (codepoint < 0x20 and decoded not in ("\n", "\r", "\t")) or 0x7F <= codepoint <= 0x9F or unicodedata.category(decoded) == "Cf" or codepoint in (0x2028, 0x2029)):
                    raise _template_error(ERROR_CODES["INVALID_TEMPLATE"], "unicode escape decodes to a disallowed control or format character")
                result.append(decoded)
                index += 6
            else:
                raise _template_error(ERROR_CODES["INVALID_TEMPLATE"], "invalid unicode escape in filter argument")
        else:
            raise _template_error(ERROR_CODES["INVALID_TEMPLATE"], "unsupported escape in filter argument")
    return "".join(result)


def _parse_filter_argument(raw: str) -> Any:
    value = raw.strip()
    if not value:
        raise _template_error(ERROR_CODES["INVALID_TEMPLATE"], "empty filter argument")
    if value[0] in ("'", '"'):
        return _decode_quoted(value)
    lowered = value.lower()
    if lowered == "true":
        return True
    if lowered == "false":
        return False
    if lowered in ("none", "null"):
        return None
    if value.isdigit():
        normalized = value.lstrip("0") or "0"
        if len(normalized) > 6:
            raise _template_error(ERROR_CODES["INVALID_TEMPLATE"], "numeric filter argument is too large")
        number = int(normalized)
        if number > 100000:
            raise _template_error(ERROR_CODES["INVALID_TEMPLATE"], "numeric filter argument is too large")
        return number
    raise _template_error(ERROR_CODES["INVALID_TEMPLATE"], "filter arguments must be quoted strings, numbers, true, false, or null")


def _validate_segment(segment: str) -> None:
    if not segment or not segment.isascii():
        raise _template_error(ERROR_CODES["INVALID_TEMPLATE"], "variable path segments must be non-empty ASCII")
    if segment.startswith("_"):
        raise _template_error(ERROR_CODES["DUNDER_ACCESS"], "variable path segments must not start with an underscore")
    if segment.lower() in ("constructor", "prototype"):
        raise _template_error(ERROR_CODES["JS_ESCAPE"], "variable path segments must not reference prototype escape keys")
    for character in segment:
        if not (character.isalnum() or character == "_"):
            raise _template_error(ERROR_CODES["INVALID_TEMPLATE"], "variable path segments may contain only letters, digits, and underscores")


def _parse_path(raw: str) -> Tuple[str, ...]:
    value = raw.strip()
    if value in ("this", "."):
        return ("this",)
    if not value:
        raise _template_error(ERROR_CODES["INVALID_TEMPLATE"], "empty variable path")
    parts = tuple(value.split("."))
    for part in parts:
        _validate_segment(part)
    return parts


def _parse_variable(expression: str, offset: int, policy: TemplatePolicy) -> tuple:
    parts = _split_pipes(expression)
    if not parts or not parts[0].strip():
        raise _template_error(ERROR_CODES["INVALID_TEMPLATE"], "empty interpolation expression", offset)
    path = _parse_path(parts[0])
    filters = []  # type: List[Tuple[str, Any]]
    for raw_filter in parts[1:]:
        item = raw_filter.strip()
        if not item:
            raise _template_error(ERROR_CODES["INVALID_TEMPLATE"], "empty filter in interpolation", offset)
        if ":" in item:
            name, raw_argument = item.split(":", 1)
            name = name.strip().lower()
            argument = _parse_filter_argument(raw_argument)
        else:
            name = item.strip().lower()
            argument = None
        if not name.isidentifier() or name.startswith("_"):
            raise _template_error(ERROR_CODES["INVALID_TEMPLATE"], "invalid filter name", offset)
        if name not in policy.allowed_filters:
            raise _template_error(ERROR_CODES["INVALID_TEMPLATE"], "filter is not enabled by policy: " + name, offset)
        if name in ("upper", "lower", "trim", "escape_html", "escape_url") and argument is not None:
            raise _template_error(ERROR_CODES["INVALID_TEMPLATE"], "filter does not accept an argument: " + name, offset)
        if name == "truncate" and type(argument) is not int:
            raise _template_error(ERROR_CODES["INVALID_TEMPLATE"], "truncate requires a numeric argument", offset)
        if name == "truncate" and argument < 1:
            raise _template_error(ERROR_CODES["INVALID_TEMPLATE"], "truncate requires a positive length", offset)
        filters.append((name, argument))
    return ("var", path, tuple(filters), offset)


def _find_mustache_close(text: str, start: int) -> int:
    quote_character = None  # type: Optional[str]
    escaped = False
    index = start
    while index < len(text) - 1:
        character = text[index]
        if quote_character is not None:
            if escaped:
                escaped = False
            elif character == "\\":
                escaped = True
            elif character == quote_character:
                quote_character = None
        else:
            if character in ("'", '"'):
                quote_character = character
            elif text.startswith("}}", index):
                return index
        index += 1
    return -1


def _lex_render_template(text: str, policy: TemplatePolicy) -> List[tuple]:
    tokens = []  # type: List[tuple]
    cursor = 0
    index = 0
    tag_count = 0
    while index < len(text):
        start = text.find("{{", index)
        if start < 0:
            break
        if start > cursor:
            tokens.append(("text", text[cursor:start], cursor))
        tag_count += 1
        if tag_count > policy.max_tags:
            raise _template_error(ERROR_CODES["MAX_TAGS"], "template tag count exceeds max_tags", start)
        if text.startswith("{{{", start):
            raise _template_error(ERROR_CODES["RAW_HTML"], "raw triple interpolation is not supported by the safe renderer", start)
        close = _find_mustache_close(text, start + 2)
        if close < 0:
            raise _template_error(ERROR_CODES["UNTERMINATED_TAG"], "template tag is unterminated", start)
        inner = text[start + 2:close]
        if len(inner) > policy.max_expression_length:
            raise _template_error(ERROR_CODES["MAX_EXPRESSION_LENGTH"], "template expression exceeds max_expression_length", start)
        tokens.append(("tag", inner, start))
        index = close + 2
        cursor = index
    if cursor < len(text):
        tokens.append(("text", text[cursor:], cursor))
    return tokens


def _parse_section_open(inner: str, offset: int) -> Tuple[str, Tuple[str, ...]]:
    body = inner.strip()[1:].strip()
    if not body:
        raise _template_error(ERROR_CODES["INVALID_TEMPLATE"], "empty section opener", offset)
    pieces = body.split(None, 1)
    kind = pieces[0].lower()
    if kind not in ("if", "unless", "each"):
        raise _template_error(ERROR_CODES["INVALID_TEMPLATE"], "unsupported safe-renderer section: " + kind, offset)
    if len(pieces) != 2 or not pieces[1].strip():
        raise _template_error(ERROR_CODES["INVALID_TEMPLATE"], "section requires exactly one variable path", offset)
    extra = pieces[1].strip().split()
    if len(extra) != 1:
        raise _template_error(ERROR_CODES["INVALID_TEMPLATE"], "section requires exactly one variable path", offset)
    return kind, _parse_path(extra[0])


def compile_template(
    source: Any,
    *,
    policy: Optional[TemplatePolicy] = None,
    preset: Optional[str] = None,
    **overrides: Any,
) -> CompiledTemplate:
    """Compile a data-only Mustache subset into immutable nodes."""

    resolved_policy = normalize_policy(policy, preset, **overrides)
    text, input_bytes = coerce_text(source, resolved_policy.max_bytes)
    tokens = _lex_render_template(text, resolved_policy)

    root = []  # type: List[tuple]
    stack = []  # type: List[dict]
    max_depth = 0
    max_loop_depth = 0

    def current_children() -> List[tuple]:
        if not stack:
            return root
        frame = stack[-1]
        return frame["else_children"] if frame["in_else"] else frame["children"]

    for token_kind, value, offset in tokens:
        if token_kind == "text":
            if value:
                current_children().append(("text", value, offset))
            continue
        inner = value.strip()
        if not inner:
            raise _template_error(ERROR_CODES["INVALID_TEMPLATE"], "empty template tag", offset)
        if inner.startswith("!"):
            continue
        if inner.startswith(">") or inner.startswith("="):
            raise _template_error(ERROR_CODES["PARTIAL_INCLUDE"], "partials and delimiter mutation are not supported", offset)
        if inner.startswith("&"):
            raise _template_error(ERROR_CODES["RAW_HTML"], "raw ampersand interpolation is not supported", offset)
        if inner.startswith("#"):
            kind, path = _parse_section_open(inner, offset)
            depth = len(stack) + 1
            if depth > resolved_policy.max_nesting_depth:
                raise _template_error(ERROR_CODES["MAX_NESTING_DEPTH"], "template nesting exceeds max_nesting_depth", offset)
            loop_depth = sum(1 for frame in stack if frame["kind"] == "each") + (1 if kind == "each" else 0)
            if loop_depth > resolved_policy.max_loop_depth:
                raise _template_error(ERROR_CODES["MAX_LOOP_DEPTH"], "template loop nesting exceeds max_loop_depth", offset)
            max_depth = max(max_depth, depth)
            max_loop_depth = max(max_loop_depth, loop_depth)
            stack.append({
                "kind": kind,
                "path": path,
                "children": [],
                "else_children": [],
                "in_else": False,
                "offset": offset,
            })
            continue
        if inner == "else":
            if not stack:
                raise _template_error(ERROR_CODES["UNBALANCED_BLOCK"], "else outside a section", offset)
            frame = stack[-1]
            if frame["in_else"]:
                raise _template_error(ERROR_CODES["UNBALANCED_BLOCK"], "duplicate else in a section", offset)
            frame["in_else"] = True
            continue
        if inner.startswith("/"):
            name = inner[1:].strip().lower()
            if not stack or stack[-1]["kind"] != name:
                raise _template_error(ERROR_CODES["UNBALANCED_BLOCK"], "section close without a matching opener", offset)
            frame = stack.pop()
            node = (
                frame["kind"],
                frame["path"],
                tuple(frame["children"]),
                tuple(frame["else_children"]),
                frame["offset"],
            )
            current_children().append(node)
            continue
        current_children().append(_parse_variable(inner, offset, resolved_policy))

    if stack:
        raise _template_error(ERROR_CODES["UNBALANCED_BLOCK"], "template section is not closed", stack[-1]["offset"])

    variables = set()  # type: set
    pending = [tuple(root)]
    while pending:
        nodes = pending.pop()
        for node in nodes:
            kind = node[0]
            if kind == "var":
                path = node[1]
                if path != ("this",):
                    variables.add(".".join(path))
            elif kind in ("if", "unless", "each"):
                path = node[1]
                if path != ("this",):
                    variables.add(".".join(path))
                pending.append(node[2])
                pending.append(node[3])
    frozen_nodes = tuple(root)
    return CompiledTemplate(
        frozen_nodes,
        tuple(sorted(variables)),
        resolved_policy,
        input_bytes,
        max_depth,
        max_loop_depth,
    )


def _validate_mapping_keys(mapping: dict) -> None:
    for key in mapping:
        if type(key) not in (str, int):
            raise _template_error(ERROR_CODES["UNSAFE_VALUE"], "mapping keys must be exact strings or integers")


def _mapping_lookup(value: Any, segment: str, validated_mappings: Optional[set] = None) -> Any:
    if segment.startswith("_"):
        return _MISSING
    if type(value) is dict:
        identifier = id(value)
        if validated_mappings is None or identifier not in validated_mappings:
            _validate_mapping_keys(value)
            if validated_mappings is not None:
                validated_mappings.add(identifier)
        try:
            return value[segment]
        except KeyError:
            return _MISSING
        except Exception as error:
            raise _template_error(ERROR_CODES["UNSAFE_VALUE"], "mapping lookup failed for key " + segment) from error
    if type(value) in (list, tuple) and segment.isdigit():
        normalized = segment.lstrip("0") or "0"
        if len(normalized) > 10:
            return _MISSING
        index = int(normalized)
        if index < len(value):
            return value[index]
    return _MISSING


def _lookup_path(path: Tuple[str, ...], contexts: Sequence[Any], validated_mappings: Optional[set] = None) -> Any:
    if not contexts:
        return _MISSING
    if path == ("this",):
        return contexts[-1]
    if path[0] == "this":
        value = contexts[-1]
        remaining = path[1:]
    elif path[0] == "root":
        if len(path) == 1:
            return contexts[0]
        value = contexts[0]
        remaining = path[1:]
    else:
        value = _MISSING
        for context in reversed(contexts):
            candidate = _mapping_lookup(context, path[0], validated_mappings)
            if candidate is not _MISSING:
                value = candidate
                break
        if value is _MISSING:
            return _MISSING
        remaining = path[1:]
    for segment in remaining:
        value = _mapping_lookup(value, segment, validated_mappings)
        if value is _MISSING:
            return _MISSING
    return value


def _truthy(value: Any) -> bool:
    if value is _MISSING or value is None:
        return False
    exact = type(value)
    if exact is bool:
        return value
    if exact in (int, float):
        return value != 0
    if exact is str:
        return len(value) > 0
    if exact in (list, tuple):
        return len(value) > 0
    if type(value) is dict:
        return len(value) > 0
    return False


def _scalar_text(value: Any) -> Any:
    exact = type(value)
    if value is None:
        return ""
    if exact is bool:
        return "true" if value else "false"
    if exact is int and value.bit_length() > 13600:
        raise _template_error(ERROR_CODES["UNSAFE_VALUE"], "integer values are too large")
    if exact in _SAFE_SCALARS:
        return str(value)
    return _MISSING


def _html_escape_once(value: str) -> str:
    return html.escape(value, quote=True)


def _apply_filters(value: Any, filters: Tuple[Tuple[str, Any], ...], max_intermediate_chars: int) -> Tuple[str, bool]:
    missing = value is _MISSING
    current = value
    escaped_html = False
    for name, argument in filters:
        if name == "default":
            if missing or current is None or (type(current) is str and current == ""):
                current = argument
                missing = False
                escaped_html = False
            continue
        if missing:
            text = ""
        else:
            converted = _scalar_text(current)
            if converted is _MISSING:
                return "", False
            text = converted
            if len(text) > max_intermediate_chars:
                raise _template_error(ERROR_CODES["MAX_OUTPUT_BYTES"], "filter input exceeds the render output budget")
        if name == "upper":
            current = text.upper()
            escaped_html = False
        elif name == "lower":
            current = text.lower()
            escaped_html = False
        elif name == "trim":
            current = text.strip()
            escaped_html = False
        elif name == "truncate":
            limit = argument
            if len(text) > limit:
                current = text[:max(0, limit - 3)] + "..." if limit >= 3 else text[:limit]
            else:
                current = text
            escaped_html = False
        elif name == "escape_html":
            current = _html_escape_once(text)
            escaped_html = True
        elif name == "escape_url":
            try:
                current = quote(text, safe="")
            except UnicodeEncodeError as error:
                raise _template_error(ERROR_CODES["UNSAFE_VALUE"], "URL filter input must be valid Unicode") from error
            escaped_html = True
        else:
            raise _template_error(ERROR_CODES["INVALID_TEMPLATE"], "unknown render filter: " + name)
        missing = False
        if type(current) is str and len(current) > max_intermediate_chars:
            raise _template_error(ERROR_CODES["MAX_OUTPUT_BYTES"], "filter expansion exceeds the render output budget")
    if missing:
        return "", False
    converted = _scalar_text(current)
    if converted is _MISSING:
        return "", False
    if len(converted) > max_intermediate_chars:
        raise _template_error(ERROR_CODES["MAX_OUTPUT_BYTES"], "filter result exceeds the render output budget")
    return converted, escaped_html


def _escape_output(value: str, mode: str) -> str:
    if mode == "html":
        return _html_escape_once(value)
    if mode == "json":
        escaped = json.dumps(value, ensure_ascii=True)[1:-1]
        return escaped.replace("&", "\\u0026").replace("<", "\\u003c").replace(">", "\\u003e")
    return value


class _Frame(object):
    def __init__(self, nodes: Tuple[tuple, ...], kind: str = "normal", items: Optional[Any] = None) -> None:
        self.nodes = nodes
        self.kind = kind
        self.items = items
        self.index = 0
        self.item_index = 0


def _render_compiled(compiled: CompiledTemplate, data: dict) -> TemplateRenderResult:
    if type(data) is not dict:
        raise TemplateCageError(ERROR_CODES["INVALID_INPUT"], "render data must be an exact dict")
    policy = compiled.policy
    output = []  # type: List[str]
    output_bytes = 0
    iterations_left = policy.max_iterations
    _validate_mapping_keys(data)
    validated_mappings = {id(data)}  # type: set
    contexts = [data]
    frames = [_Frame(compiled.nodes)]

    def emit_chunk(chunk: str, output_bytes_before: int) -> int:
        if len(chunk) + output_bytes_before > policy.max_output_bytes:
            raise TemplateCageError(ERROR_CODES["MAX_OUTPUT_BYTES"], "render output exceeds max_output_bytes")
        try:
            return len(chunk.encode("utf-8"))
        except UnicodeEncodeError as error:
            raise TemplateCageError(ERROR_CODES["UNSAFE_VALUE"], "rendered scalar values must be valid Unicode") from error

    while frames:
        frame = frames[-1]
        if frame.index >= len(frame.nodes):
            if frame.kind == "each":
                frame.item_index += 1
                if frame.item_index < len(frame.items):
                    if iterations_left <= 0:
                        raise TemplateCageError(ERROR_CODES["MAX_ITERATIONS"], "render iteration budget exhausted")
                    iterations_left -= 1
                    contexts[-1] = frame.items[frame.item_index]
                    frame.index = 0
                    continue
                contexts.pop()
            frames.pop()
            continue

        node = frame.nodes[frame.index]
        frame.index += 1
        kind = node[0]
        if kind == "text":
            chunk = node[1]
        elif kind == "var":
            value = _lookup_path(node[1], contexts, validated_mappings)
            if value is _MISSING and policy.strict_variables:
                raise TemplateCageError(ERROR_CODES["MISSING_VARIABLE"], "missing variable: " + ".".join(node[1]), node[3])
            filtered, already_html_safe = _apply_filters(value, node[2], policy.max_output_bytes)
            if len(filtered) + output_bytes > policy.max_output_bytes:
                raise TemplateCageError(ERROR_CODES["MAX_OUTPUT_BYTES"], "render output exceeds max_output_bytes")
            if policy.escape_mode == "html" and already_html_safe:
                chunk = filtered
            else:
                chunk = _escape_output(filtered, policy.escape_mode)
        elif kind in ("if", "unless"):
            value = _lookup_path(node[1], contexts, validated_mappings)
            if value is _MISSING and policy.strict_variables:
                raise TemplateCageError(ERROR_CODES["MISSING_VARIABLE"], "missing variable: " + ".".join(node[1]), node[4])
            truth = _truthy(value)
            use_else = not truth if kind == "if" else truth
            frames.append(_Frame(node[3] if use_else else node[2]))
            continue
        elif kind == "each":
            value = _lookup_path(node[1], contexts, validated_mappings)
            if value is _MISSING and policy.strict_variables:
                raise TemplateCageError(ERROR_CODES["MISSING_VARIABLE"], "missing variable: " + ".".join(node[1]), node[4])
            if type(value) in (list, tuple) and len(value) > 0:
                if iterations_left <= 0:
                    raise TemplateCageError(ERROR_CODES["MAX_ITERATIONS"], "render iteration budget exhausted")
                iterations_left -= 1
                contexts.append(value[0])
                frames.append(_Frame(node[2], "each", value))
            else:
                frames.append(_Frame(node[3]))
            continue
        else:
            raise TemplateCageError(ERROR_CODES["INVALID_TEMPLATE"], "unknown compiled node")

        if chunk:
            output_bytes += emit_chunk(chunk, output_bytes)
            if output_bytes > policy.max_output_bytes:
                raise TemplateCageError(ERROR_CODES["MAX_OUTPUT_BYTES"], "render output exceeds max_output_bytes")
            output.append(chunk)

    text = "".join(output)
    stats = TemplateRenderStats(output_bytes, policy.max_iterations - iterations_left, len(compiled.variables), compiled.max_depth)
    return TemplateRenderResult(text, stats)


def render_template(
    source: Any,
    data: dict,
    *,
    policy: Optional[TemplatePolicy] = None,
    preset: Optional[str] = None,
    **overrides: Any,
) -> TemplateRenderResult:
    if type(source) is CompiledTemplate:
        if policy is not None or preset is not None or overrides:
            raise TemplateCageError(ERROR_CODES["INVALID_POLICY"], "a compiled template already owns its policy")
        compiled = source
    else:
        compiled = compile_template(source, policy=policy, preset=preset, **overrides)
    return compiled.render(data)


def extract_variables(source: Any, *, policy: Optional[TemplatePolicy] = None, preset: Optional[str] = None, **overrides: Any) -> Tuple[str, ...]:
    if type(source) is CompiledTemplate:
        if policy is not None or preset is not None or overrides:
            raise TemplateCageError(ERROR_CODES["INVALID_POLICY"], "a compiled template already owns its policy")
        return source.variables
    return compile_template(source, policy=policy, preset=preset, **overrides).variables


__all__ = (
    "CompiledTemplate",
    "TemplateRenderResult",
    "TemplateRenderStats",
    "compile_template",
    "extract_variables",
    "render_template",
)
