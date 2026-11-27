"""Safe bounded replacement for str.format_map."""
from __future__ import annotations

from collections.abc import Mapping
from typing import Any, List, Optional, Tuple

from ._input import coerce_text
from .errors import ERROR_CODES, TemplateCageError
from .policy import TemplatePolicy, normalize_policy

_SAFE_FORMAT_TYPES = (str, int, float, bool)


def _error(code: str, detail: str, offset: int = 0) -> TemplateCageError:
    return TemplateCageError(code, detail, offset)


def _split_field(field: str) -> Tuple[str, str, str]:
    depth = 0
    index = 0
    while index < len(field):
        character = field[index]
        if character == "{":
            depth += 1
        elif character == "}" and depth > 0:
            depth -= 1
        elif depth == 0 and character in ("!", ":"):
            name = field[:index]
            rest = field[index + 1:]
            if character == ":":
                return name, "", rest
            if len(rest) >= 2 and rest[1] == ":":
                return name, rest[:1], rest[2:]
            return name, rest, ""
        index += 1
    return field, "", ""


def _validate_name(name: str, offset: int) -> str:
    if not name:
        raise _error(ERROR_CODES["INVALID_TEMPLATE"], "empty replacement field names are not supported", offset)
    if "." in name or "[" in name or "]" in name:
        raise _error(ERROR_CODES["FORMAT_TRAVERSAL"], "attribute and index traversal are forbidden in format fields", offset)
    if name.startswith("_"):
        raise _error(ERROR_CODES["DUNDER_ACCESS"], "private replacement field names are forbidden", offset)
    if any(character.isspace() for character in name):
        raise _error(ERROR_CODES["INVALID_TEMPLATE"], "replacement field names must not contain whitespace", offset)
    return name


def _lookup(mapping: Mapping[Any, Any], name: str, offset: int) -> Any:
    try:
        return mapping[name]
    except KeyError:
        pass
    except Exception as error:
        raise _error(ERROR_CODES["UNSAFE_VALUE"], "mapping lookup failed for a replacement field", offset) from error
    if name.isdigit():
        try:
            return mapping[int(name)]
        except KeyError:
            pass
        except Exception as error:
            raise _error(ERROR_CODES["UNSAFE_VALUE"], "mapping lookup failed for a numeric replacement field", offset) from error
    raise _error(ERROR_CODES["MISSING_VARIABLE"], "missing replacement field: " + name, offset)


def _scalar_text(value: Any, offset: int) -> str:
    exact = type(value)
    if value is None or exact in _SAFE_FORMAT_TYPES:
        return str(value)
    raise _error(ERROR_CODES["UNSAFE_VALUE"], "replacement values must be exact str, int, float, bool, or None", offset)


def _resolve_nested_spec(spec: str, mapping: Mapping[Any, Any], offset: int) -> str:
    output = []  # type: List[str]
    index = 0
    while index < len(spec):
        character = spec[index]
        if character != "{":
            if character == "}":
                raise _error(ERROR_CODES["INVALID_TEMPLATE"], "unmatched closing brace in format spec", offset + index)
            output.append(character)
            index += 1
            continue
        close = spec.find("}", index + 1)
        if close < 0:
            raise _error(ERROR_CODES["UNTERMINATED_TAG"], "unterminated nested replacement field in format spec", offset + index)
        name = spec[index + 1:close]
        if "{" in name or "}" in name or "!" in name or ":" in name:
            raise _error(ERROR_CODES["INVALID_TEMPLATE"], "nested format fields must be simple names", offset + index)
        _validate_name(name, offset + index + 1)
        value = _lookup(mapping, name, offset + index + 1)
        output.append(_scalar_text(value, offset + index + 1))
        index = close + 1
    return "".join(output)


def _check_spec_bounds(spec: str, policy: TemplatePolicy, offset: int) -> None:
    index = 0
    seen_precision_dot = False
    while index < len(spec):
        character = spec[index]
        if character == ".":
            seen_precision_dot = True
            index += 1
            continue
        if not character.isdigit():
            index += 1
            continue
        end = index + 1
        while end < len(spec) and spec[end].isdigit():
            end += 1
        value = int(spec[index:end])
        if seen_precision_dot:
            if value > policy.max_format_precision:
                raise _error(ERROR_CODES["FORMAT_PRECISION"], "format precision exceeds max_format_precision", offset + index)
        elif value > policy.max_format_width:
            raise _error(ERROR_CODES["FORMAT_WIDTH"], "format width exceeds max_format_width", offset + index)
        index = end


def _convert_value(value: Any, conversion: str, offset: int) -> Any:
    if conversion == "":
        return value
    if conversion not in ("s", "r", "a"):
        raise _error(ERROR_CODES["INVALID_TEMPLATE"], "unsupported conversion: " + conversion, offset)
    if conversion == "s":
        return _scalar_text(value, offset)
    if conversion == "r":
        if value is None or type(value) in _SAFE_FORMAT_TYPES:
            return repr(value)
        raise _error(ERROR_CODES["UNSAFE_VALUE"], "replacement values must be exact scalar data", offset)
    if value is None or type(value) in _SAFE_FORMAT_TYPES:
        return ascii(value)
    raise _error(ERROR_CODES["UNSAFE_VALUE"], "replacement values must be exact scalar data", offset)


def safe_format(
    template: Any,
    mapping: Mapping[Any, Any],
    *,
    policy: Optional[TemplatePolicy] = None,
    preset: Optional[str] = None,
    **overrides: Any,
) -> str:
    """Safely format simple mapping fields without attribute or index traversal.

    Escaped double braces produce literal braces. Nested width fields are
    supported only as simple mapping names. Width, precision, input, field,
    and output sizes are all policy bounded before Python formatting runs.
    """

    resolved_policy = normalize_policy(policy, preset, **overrides)
    if not isinstance(mapping, Mapping):
        raise TemplateCageError(ERROR_CODES["INVALID_INPUT"], "safe_format mapping must be a mapping")
    text, _input_bytes = coerce_text(template, resolved_policy.max_bytes)
    output = []  # type: List[str]
    output_bytes = 0
    index = 0

    def append(chunk: str) -> None:
        nonlocal output_bytes
        if not chunk:
            return
        try:
            chunk_bytes = len(chunk.encode("utf-8"))
        except UnicodeEncodeError as error:
            raise _error(ERROR_CODES["UNSAFE_VALUE"], "format values must be valid Unicode") from error
        output_bytes += chunk_bytes
        if output_bytes > resolved_policy.max_output_bytes:
            raise _error(ERROR_CODES["MAX_OUTPUT_BYTES"], "safe_format output exceeds max_output_bytes")
        output.append(chunk)

    while index < len(text):
        character = text[index]
        if character == "{":
            if index + 1 < len(text) and text[index + 1] == "{":
                append("{")
                index += 2
                continue
            depth = 1
            cursor = index + 1
            while cursor < len(text) and depth > 0:
                if text[cursor] == "{":
                    depth += 1
                elif text[cursor] == "}":
                    depth -= 1
                cursor += 1
            if depth != 0:
                raise _error(ERROR_CODES["UNTERMINATED_TAG"], "unterminated replacement field", index)
            field = text[index + 1:cursor - 1]
            if len(field) > resolved_policy.max_expression_length:
                raise _error(ERROR_CODES["MAX_EXPRESSION_LENGTH"], "replacement field exceeds max_expression_length", index)
            name, conversion, raw_spec = _split_field(field)
            _validate_name(name, index + 1)
            spec = _resolve_nested_spec(raw_spec, mapping, index + 1 + len(name))
            _check_spec_bounds(spec, resolved_policy, index + 1 + len(name))
            value = _convert_value(_lookup(mapping, name, index + 1), conversion, index + 1)
            if type(value) not in _SAFE_FORMAT_TYPES and value is not None:
                raise _error(ERROR_CODES["UNSAFE_VALUE"], "replacement values must be exact scalar data", index + 1)
            try:
                rendered = format(value, spec)
            except (TypeError, ValueError, OverflowError) as error:
                raise _error(ERROR_CODES["INVALID_TEMPLATE"], "invalid format specification", index) from error
            append(rendered)
            index = cursor
            continue
        if character == "}":
            if index + 1 < len(text) and text[index + 1] == "}":
                append("}")
                index += 2
                continue
            raise _error(ERROR_CODES["INVALID_TEMPLATE"], "unmatched closing brace", index)
        append(character)
        index += 1
    return "".join(output)


__all__ = ("safe_format",)
