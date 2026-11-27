"""Iterative multi-dialect SSTI security auditor."""
from __future__ import annotations

from collections import namedtuple
from typing import Any, Iterable, List, Optional, Sequence, Set, Tuple

from ._input import coerce_text
from .errors import ERROR_CODES, TemplateCageError
from .policy import TemplatePolicy, normalize_policy

SEVERITIES = frozenset(("info", "low", "medium", "high", "critical"))

PYTHON_DUNDER_TOKENS = frozenset((
    "__class__", "__mro__", "__base__", "__bases__", "__subclasses__",
    "__globals__", "__builtins__", "__import__", "__init__", "__dict__",
    "__code__", "__closure__", "__func__", "__self__", "__module__",
    "__loader__", "__spec__", "__reduce__", "__getattribute__",
    "__qualname__", "__annotations__", "__defaults__", "__kwdefaults__",
    "__get__", "__set__", "__delete__", "__call__", "__wrapped__",
    "__signature__", "__text_signature__", "__cause__", "__context__",
    "__traceback__",
))
PYTHON_EXECUTION_TOKENS = frozenset((
    "eval", "exec", "compile", "getattr", "setattr", "delattr",
    "importlib", "subprocess", "popen", "system", "format",
    "runtime", "getruntime", "processbuilder", "forname", "newinstance",
    "getclass", "classloader", "class", "new",
))
PYTHON_SANDBOX_TOKENS = frozenset((
    "cycler", "joiner", "namespace", "lipsum", "self", "request",
    "config", "url_for", "get_flashed_messages",
))
JS_ESCAPE_TOKENS = frozenset((
    "constructor", "__proto__", "prototype", "globalthis", "process",
    "mainmodule", "require", "function", "reflect", "proxy", "child_process",
))
DANGEROUS_STATEMENT_WORDS = frozenset((
    "include", "extends", "import", "from", "macro", "set", "call", "raw", "load", "module", "apply", "do", "embed", "use",
))
BLOCK_OPEN_WORDS = frozenset((
    "if", "for", "block", "macro", "with", "filter", "call", "raw", "autoescape", "unless", "each", "apply",
))
VELOCITY_DANGEROUS_DIRECTIVES = frozenset((
    "set", "evaluate", "parse", "include", "macro", "define", "literal",
))
VELOCITY_DANGEROUS_SEGMENTS = frozenset((
    "class", "getclass", "forname", "runtime", "getruntime", "processbuilder",
    "exec", "system", "classloader", "newinstance",
))
FREEMARKER_DANGEROUS_WORDS = frozenset((
    "assign", "global", "local", "setting", "include", "import", "macro",
    "function", "nested", "visit", "recurse", "fallback", "attempt", "recover",
))
SMARTY_CRITICAL_WORDS = frozenset(("php", "eval"))
SMARTY_DANGEROUS_WORDS = frozenset(("include", "insert", "fetch", "assign"))
BROAD_STRING_LITERAL_TOKENS = frozenset(("class", "new", "format"))
FULLWIDTH_STRUCTURAL_CHARS = frozenset("{}<>$#%@[]()\\'\"`_|:;=+-*/~^!?")

_FindingBase = namedtuple("TemplateFinding", ("code", "severity", "message", "offset", "detail"))


class TemplateFinding(_FindingBase):
    """Immutable structured audit finding."""

    __slots__ = ()

    def __new__(
        cls,
        code: str,
        severity: str,
        message: str,
        offset: int = 0,
        detail: Optional[str] = None,
    ) -> "TemplateFinding":
        if type(code) is not str or not code.startswith("PYTEMPLATECAGE_"):
            raise ValueError("finding code must be a PYTEMPLATECAGE code")
        if severity not in SEVERITIES:
            raise ValueError("finding severity is invalid")
        if type(message) is not str:
            raise ValueError("finding message must be a string")
        if type(offset) is not int or offset < 0:
            raise ValueError("finding offset must be a non-negative integer")
        if detail is not None and type(detail) is not str:
            raise ValueError("finding detail must be a string or None")
        return tuple.__new__(cls, (code, severity, message, offset, detail))

    def to_dict(self) -> dict:
        return {
            "code": self.code,
            "severity": self.severity,
            "message": self.message,
            "offset": self.offset,
            "detail": self.detail,
        }


_StatsBase = namedtuple(
    "TemplateAuditStats",
    (
        "input_bytes",
        "input_chars",
        "tag_count",
        "format_field_count",
        "max_nesting_depth",
        "max_loop_depth",
        "total_findings",
        "capped_findings",
    ),
)


class TemplateAuditStats(_StatsBase):
    """Immutable audit measurements."""

    __slots__ = ()

    def __new__(
        cls,
        input_bytes: int = 0,
        input_chars: int = 0,
        tag_count: int = 0,
        format_field_count: int = 0,
        max_nesting_depth: int = 0,
        max_loop_depth: int = 0,
        total_findings: int = 0,
        capped_findings: int = 0,
    ) -> "TemplateAuditStats":
        values = (
            input_bytes, input_chars, tag_count, format_field_count,
            max_nesting_depth, max_loop_depth, total_findings, capped_findings,
        )
        for value in values:
            if type(value) is not int or value < 0:
                raise ValueError("audit statistics must be non-negative integers")
        return tuple.__new__(cls, values)

    def to_dict(self) -> dict:
        return self._asdict()


_ReportBase = namedtuple("TemplateAuditReport", ("safe", "findings", "stats", "finding_cap_reached"))


class TemplateAuditReport(_ReportBase):
    """Immutable non-mutating audit report."""

    __slots__ = ()

    def __new__(
        cls,
        safe: bool,
        findings: Iterable[TemplateFinding],
        stats: TemplateAuditStats,
        finding_cap_reached: bool = False,
    ) -> "TemplateAuditReport":
        if type(safe) is not bool or type(finding_cap_reached) is not bool:
            raise ValueError("audit report booleans are invalid")
        frozen_findings = tuple(findings)
        for finding in frozen_findings:
            if type(finding) is not TemplateFinding:
                raise ValueError("audit findings must be TemplateFinding objects")
        if type(stats) is not TemplateAuditStats:
            raise ValueError("audit stats must be a TemplateAuditStats object")
        return tuple.__new__(cls, (safe, frozen_findings, stats, finding_cap_reached))

    def to_dict(self) -> dict:
        return {
            "safe": self.safe,
            "findings": [finding.to_dict() for finding in self.findings],
            "stats": self.stats.to_dict(),
            "finding_cap_reached": self.finding_cap_reached,
        }


class _FindingSink(object):
    def __init__(self, max_findings: int) -> None:
        self.max_findings = max_findings
        self.findings = []  # type: List[TemplateFinding]
        self.total = 0
        self.cap_reached = False
        self._seen = set()  # type: Set[Tuple[str, int, str]]

    def add(self, code: str, severity: str, message: str, offset: int, detail: Optional[str] = None) -> None:
        key = (code, offset, message)
        if key in self._seen:
            return
        self._seen.add(key)
        self.total += 1
        if len(self.findings) < self.max_findings:
            self.findings.append(TemplateFinding(code, severity, message, offset, detail))
        else:
            self.cap_reached = True

    @property
    def capped_count(self) -> int:
        return self.total - len(self.findings)


class _Tag(object):
    def __init__(self, kind: str, content: str, offset: int, end: int, terminated: bool) -> None:
        self.kind = kind
        self.content = content
        self.offset = offset
        self.end = end
        self.terminated = terminated


def _decode_escape(expression: str, index: int) -> Tuple[str, int]:
    if index >= len(expression):
        return "\\", index
    marker = expression[index]
    simple = {
        "n": "\n", "r": "\r", "t": "\t", "b": "\b", "f": "\f",
        "v": "\v", "a": "\a", "0": "\x00", "\\": "\\", "'": "'", '"': '"', "`": "`",
    }
    if marker in ("x", "u", "U"):
        length = {"x": 2, "u": 4, "U": 8}[marker]
        digits = expression[index + 1:index + 1 + length]
        if len(digits) == length and all(character in "0123456789abcdefABCDEF" for character in digits):
            value = int(digits, 16)
            if value <= 0x10FFFF and not 0xD800 <= value <= 0xDFFF:
                return chr(value), index + 1 + length
        return marker, index + 1
    if marker in "01234567":
        end = index
        while end < len(expression) and end < index + 3 and expression[end] in "01234567":
            end += 1
        return chr(int(expression[index:end], 8)), end
    if marker in simple:
        return simple[marker], index + 1
    return marker, index + 1


def _extract_string_pieces(expression: str) -> Tuple[List[str], str, bool, bool]:
    pieces = []  # type: List[str]
    masked = list(expression)
    had_escape = False
    unterminated = False
    index = 0
    length = len(expression)
    while index < length:
        quote = expression[index]
        if quote not in ("'", '"', "`"):
            index += 1
            continue
        start = index
        triple = expression.startswith(quote * 3, index)
        terminator = quote * 3 if triple else quote
        index += len(terminator)
        characters = []  # type: List[str]
        closed = False
        while index < length:
            if expression.startswith(terminator, index):
                for position in range(start, index + len(terminator)):
                    masked[position] = " "
                index += len(terminator)
                closed = True
                break
            if expression[index] == "\\":
                had_escape = True
                decoded, new_index = _decode_escape(expression, index + 1)
                characters.append(decoded)
                index = new_index
            else:
                characters.append(expression[index])
                index += 1
        if not closed:
            unterminated = True
            for position in range(start, length):
                masked[position] = " "
            index = length
        pieces.append("".join(characters))
    return pieces, "".join(masked), had_escape, unterminated


def _identifier_tokens(text: str) -> List[Tuple[str, int, int]]:
    tokens = []  # type: List[Tuple[str, int, int]]
    index = 0
    length = len(text)
    while index < length:
        character = text[index]
        if character == "_" or ("a" <= character <= "z") or ("A" <= character <= "Z"):
            end = index + 1
            while end < length:
                item = text[end]
                if item == "_" or ("a" <= item <= "z") or ("A" <= item <= "Z") or ("0" <= item <= "9"):
                    end += 1
                else:
                    break
            tokens.append((text[index:end].lower(), index, end))
            index = end
        else:
            index += 1
    return tokens


def _call_like(text: str, end: int) -> bool:
    index = end
    while index < len(text) and text[index] in " \t\r\n":
        index += 1
    return index < len(text) and text[index] == "("


def _filter_names_after_pipes(masked: str) -> List[Tuple[str, int]]:
    result = []  # type: List[Tuple[str, int]]
    index = 0
    while index < len(masked):
        if masked[index] != "|":
            index += 1
            continue
        cursor = index + 1
        while cursor < len(masked) and masked[cursor] in " \t\r\n":
            cursor += 1
        start = cursor
        while cursor < len(masked) and (masked[cursor].isalnum() or masked[cursor] == "_"):
            cursor += 1
        if cursor > start:
            result.append((masked[start:cursor].lower(), index))
        index = max(cursor, index + 1)
    return result


def _contains_obfuscated_danger(pieces: Sequence[str]) -> bool:
    if not pieces:
        return False
    candidates = list(pieces)
    candidates.append("".join(pieces))
    if len(pieces) > 1:
        candidates.append("".join(reversed(pieces)))
    for candidate in candidates:
        lowered = candidate.lower()
        tokens = set(token for token, _start, _end in _identifier_tokens(lowered))
        dangerous_tokens = tokens & (PYTHON_DUNDER_TOKENS | PYTHON_EXECUTION_TOKENS | PYTHON_SANDBOX_TOKENS | JS_ESCAPE_TOKENS)
        if dangerous_tokens - BROAD_STRING_LITERAL_TOKENS:
            return True
        if "__class__" in lowered or "__globals__" in lowered or "__proto__" in lowered:
            return True
    return False


def _normalize_fullwidth_ascii(text: str) -> str:
    if not any(ord(character) == 0x3000 or 0xFF01 <= ord(character) <= 0xFF5E for character in text):
        return text
    characters = []  # type: List[str]
    for character in text:
        codepoint = ord(character)
        if codepoint == 0x3000:
            characters.append(" ")
        elif 0xFF01 <= codepoint <= 0xFF5E:
            characters.append(chr(codepoint - 0xFEE0))
        else:
            characters.append(character)
    return "".join(characters)


def _fullwidth_normalization_is_relevant(text: str, active_template_context: bool) -> bool:
    for character in text:
        codepoint = ord(character)
        if not 0xFF01 <= codepoint <= 0xFF5E:
            continue
        normalized = chr(codepoint - 0xFEE0)
        if normalized in ("{", "}", "<", ">", "$", "#", "%", "@", "[", "]"):
            return True
        if active_template_context and (normalized in FULLWIDTH_STRUCTURAL_CHARS or normalized.isalnum() or normalized == "_"):
            return True
    return False


def _decimal_exceeds(digits: str, limit: int) -> bool:
    normalized = digits.lstrip("0") or "0"
    if len(normalized) > 10:
        return True
    return int(normalized) > limit


def _expression_evaluation_offset(masked: str, tokens: Sequence[Tuple[str, int, int]]) -> Optional[int]:
    for index, character in enumerate(masked):
        if character in "*/%+<>-~":
            return index
        if character == "=":
            previous = masked[index - 1] if index > 0 else ""
            following = masked[index + 1] if index + 1 < len(masked) else ""
            if following == "=" or previous not in "=!<>":
                return index
    for token, start, _end in tokens:
        if token in ("and", "or", "not"):
            return start
    return None


def _analyze_expression(expression: str, offset: int, sink: _FindingSink, policy: TemplatePolicy) -> None:
    pieces, masked, had_escape, unterminated_strings = _extract_string_pieces(expression)
    lowered = masked.lower()
    tokens = _identifier_tokens(lowered)
    token_names = set(item[0] for item in tokens)

    if unterminated_strings:
        sink.add(ERROR_CODES["INVALID_TEMPLATE"], "medium", "expression contains an unterminated string literal", offset)

    evaluation_index = _expression_evaluation_offset(lowered, tokens)
    if evaluation_index is not None:
        sink.add(
            ERROR_CODES["EXPRESSION_EVALUATION"],
            "high",
            "operator expression proves server-side template evaluation",
            offset + evaluation_index,
        )

    for token, start, end in tokens:
        absolute = offset + start
        if token in PYTHON_DUNDER_TOKENS:
            sink.add(ERROR_CODES["DUNDER_ACCESS"], "critical", "Python dunder or subclass traversal token: " + token, absolute)
        elif token in JS_ESCAPE_TOKENS:
            sink.add(ERROR_CODES["JS_ESCAPE"], "critical", "JavaScript prototype or process escape token: " + token, absolute)
        elif len(token) > 1 and token.startswith("_"):
            sink.add(ERROR_CODES["DUNDER_ACCESS"], "critical", "private attribute traversal token: " + token, absolute)
        elif token in PYTHON_EXECUTION_TOKENS:
            sink.add(ERROR_CODES["EXECUTION_PRIMITIVE"], "critical", "Python execution or reflection primitive: " + token, absolute)
        elif token in PYTHON_SANDBOX_TOKENS:
            sink.add(ERROR_CODES["SANDBOX_ESCAPE"], "high", "template sandbox escape object: " + token, absolute)
        elif token == "open" and _call_like(lowered, end):
            sink.add(ERROR_CODES["EXECUTION_PRIMITIVE"], "critical", "file open execution primitive", absolute)
        elif token in ("include", "source", "extends", "import", "macro", "load") and _call_like(lowered, end):
            sink.add(ERROR_CODES["DANGEROUS_DIRECTIVE"], "high", "dangerous template include or import function: " + token, absolute)

    for name, pipe_index in _filter_names_after_pipes(lowered):
        if name in ("attr", "attribute", "selectattr", "rejectattr"):
            sink.add(ERROR_CODES["ATTR_FILTER"], "critical", "dynamic attribute filter enables attribute traversal", offset + pipe_index)
        if name in ("safe", "raw") and policy.flag_raw_html:
            sink.add(ERROR_CODES["RAW_HTML"], "high", "unescaped output filter in HTML context", offset + pipe_index)

    if "attr" in token_names or "attribute" in token_names:
        for token, start, end in tokens:
            if token in ("attr", "attribute") and _call_like(lowered, end):
                sink.add(ERROR_CODES["ATTR_FILTER"], "critical", "dynamic attribute function enables attribute traversal", offset + start)

    compact = "".join(character for character in lowered if character not in " \t\r\n")
    if "request.args" in compact or "request.values" in compact:
        sink.add(ERROR_CODES["REQUEST_SMUGGLING"], "high", "request parameter smuggling surface", offset)

    if _contains_obfuscated_danger(pieces):
        direct_has_same = bool(token_names & (PYTHON_DUNDER_TOKENS | PYTHON_EXECUTION_TOKENS | PYTHON_SANDBOX_TOKENS | JS_ESCAPE_TOKENS))
        if had_escape or len(pieces) > 1 or not direct_has_same:
            sink.add(ERROR_CODES["OBFUSCATED_PAYLOAD"], "critical", "string concatenation or encoded string hides a dangerous token", offset)


def _first_word(content: str) -> str:
    stripped = content.lstrip()
    index = 0
    while index < len(stripped) and (stripped[index].isalnum() or stripped[index] == "_"):
        index += 1
    return stripped[:index].lower()


def _find_close(text: str, start: int, closer: str, balanced_braces: bool = False) -> int:
    quote = None  # type: Optional[str]
    escaped = False
    brace_depth = 0
    index = start
    while index < len(text):
        character = text[index]
        if quote is not None:
            if escaped:
                escaped = False
            elif character == "\\":
                escaped = True
            elif text.startswith(quote, index):
                index += len(quote) - 1
                quote = None
        else:
            if character in ("'", '"', "`"):
                if text.startswith(character * 3, index):
                    quote = character * 3
                    index += 2
                else:
                    quote = character
            elif balanced_braces and character == "{":
                brace_depth += 1
            elif balanced_braces and character == "}":
                if brace_depth == 0:
                    return index
                brace_depth -= 1
            elif not balanced_braces and text.startswith(closer, index):
                return index
        index += 1
    return -1


def _scan_tags(text: str, policy: TemplatePolicy, sink: _FindingSink) -> List[_Tag]:
    tags = []  # type: List[_Tag]
    index = 0
    length = len(text)
    while index < length:
        kind = None  # type: Optional[str]
        opener_length = 0
        closer = ""
        balanced = False
        if text.startswith("{{{", index):
            kind, opener_length, closer = "triple", 3, "}}}"
        elif text.startswith("{{", index):
            kind, opener_length, closer = "jinja_expr", 2, "}}"
        elif text.startswith("{%", index):
            kind, opener_length, closer = "statement", 2, "%}"
        elif text.startswith("{#", index):
            kind, opener_length, closer = "comment", 2, "#}"
        elif text.startswith("<%", index):
            kind, opener_length, closer = "mako", 2, "%>"
        elif text.startswith("<#", index) or text.startswith("[#", index):
            kind, opener_length, closer = "freemarker", 2, ">" if text[index] == "<" else "]"
        elif text.startswith("<@", index) or text.startswith("[@", index):
            kind, opener_length, closer = "freemarker_macro", 2, ">" if text[index] == "<" else "]"
        elif text.startswith("$!{", index):
            kind, opener_length, closer, balanced = "dollar", 3, "}", True
        elif text.startswith("${", index):
            kind, opener_length, closer, balanced = "dollar", 2, "}", True
        elif text.startswith(("#{", "*{", "@{", "~{", "%{"), index):
            kind, opener_length, closer, balanced = "dollar", 2, "}", True
        if kind is None:
            index += 1
            continue

        content_start = index + opener_length
        close_index = _find_close(text, content_start, closer, balanced)
        if close_index < 0:
            content = text[content_start:]
            sink.add(ERROR_CODES["UNTERMINATED_TAG"], "critical", "template tag is unterminated", index)
            tags.append(_Tag(kind, content, index, length, False))
            break
        content = text[content_start:close_index]
        end = close_index + len(closer)
        tags.append(_Tag(kind, content, index, end, True))
        if len(tags) > policy.max_tags:
            sink.add(ERROR_CODES["MAX_TAGS"], "critical", "template tag count exceeds max_tags", index)
            break
        index = end
    return tags


def _split_format_field(field: str) -> Tuple[str, str, str]:
    depth = 0
    conversion = ""
    spec = ""
    split_index = -1
    split_kind = ""
    index = 0
    while index < len(field):
        character = field[index]
        if character == "{":
            depth += 1
        elif character == "}" and depth > 0:
            depth -= 1
        elif depth == 0 and character in ("!", ":"):
            split_index = index
            split_kind = character
            break
        index += 1
    if split_index < 0:
        return field, "", ""
    name = field[:split_index]
    rest = field[split_index + 1:]
    if split_kind == "!":
        if len(rest) >= 2 and rest[1] == ":":
            conversion = rest[:1]
            spec = rest[2:]
        else:
            conversion = rest
    else:
        spec = rest
    return name, conversion, spec


def _scan_format_spec_bounds(spec: str, offset: int, sink: _FindingSink, policy: TemplatePolicy) -> None:
    index = 0
    nested = 0
    precision_context = False
    while index < len(spec):
        character = spec[index]
        if character == "{":
            nested += 1
            index += 1
            continue
        if character == "}":
            nested = max(0, nested - 1)
            index += 1
            continue
        if nested == 0 and character == ".":
            precision_context = True
            index += 1
            continue
        if nested == 0 and character.isdigit():
            end = index + 1
            while end < len(spec) and spec[end].isdigit():
                end += 1
            digits = spec[index:end]
            if precision_context and _decimal_exceeds(digits, policy.max_format_precision):
                sink.add(ERROR_CODES["FORMAT_PRECISION"], "high", "format precision exceeds max_format_precision", offset + index)
            elif not precision_context and _decimal_exceeds(digits, policy.max_format_width):
                sink.add(ERROR_CODES["FORMAT_WIDTH"], "high", "format width exceeds max_format_width", offset + index)
            index = end
        else:
            index += 1


def _scan_format_fields(
    text: str,
    occupied: bytearray,
    initial_tag_count: int,
    sink: _FindingSink,
    policy: TemplatePolicy,
) -> int:
    count = 0
    index = 0
    length = len(text)
    while index < length:
        if occupied[index] or text[index] != "{":
            index += 1
            continue
        if index + 1 < length and text[index + 1] == "{":
            index += 2
            continue
        start = index
        depth = 1
        cursor = index + 1
        while cursor < length and depth > 0:
            if occupied[cursor]:
                break
            if text[cursor] == "{":
                depth += 1
            elif text[cursor] == "}":
                depth -= 1
            cursor += 1
        if depth != 0 or cursor > length:
            sink.add(ERROR_CODES["UNTERMINATED_TAG"], "high", "Python format replacement field is unterminated", start)
            break
        end = cursor
        field = text[start + 1:end - 1]
        count += 1
        if initial_tag_count + count > policy.max_tags:
            sink.add(ERROR_CODES["MAX_TAGS"], "critical", "template tag count exceeds max_tags", start)
            break
        if len(field) > policy.max_expression_length:
            sink.add(ERROR_CODES["MAX_EXPRESSION_LENGTH"], "critical", "format expression exceeds max_expression_length", start)
        name, _conversion, spec = _split_format_field(field)
        first = name.strip().split(None, 1)[0].lower() if name.strip() else ""
        if first in SMARTY_CRITICAL_WORDS:
            sink.add(ERROR_CODES["EXECUTION_PRIMITIVE"], "critical", "Smarty server-side code directive: " + first, start)
        elif first in SMARTY_DANGEROUS_WORDS:
            sink.add(ERROR_CODES["DANGEROUS_DIRECTIVE"], "high", "Smarty server-side directive: " + first, start)
        if "." in name or "[" in name or "]" in name:
            sink.add(ERROR_CODES["FORMAT_TRAVERSAL"], "critical", "Python format field traverses attributes or indexes", start)
        if "{" in spec or "}" in spec:
            sink.add(ERROR_CODES["EXPRESSION_EVALUATION"], "high", "nested replacement field in a format specification", start)
        _scan_format_spec_bounds(spec, start, sink, policy)
        _analyze_expression(name, start + 1, sink, policy)
        index = end
    return count


def _analyze_statement(content: str, offset: int, sink: _FindingSink, policy: TemplatePolicy) -> str:
    stripped = content.lstrip()
    leading = len(content) - len(stripped)
    word = _first_word(content)
    if word in DANGEROUS_STATEMENT_WORDS:
        sink.add(ERROR_CODES["DANGEROUS_DIRECTIVE"], "high", "dangerous template directive: " + word, offset + leading)
    lowered = stripped.lower()
    if lowered.startswith("autoescape") and "false" in lowered and policy.flag_raw_html:
        sink.add(ERROR_CODES["RAW_HTML"], "high", "autoescape false disables contextual escaping", offset + leading)
    _analyze_expression(content, offset, sink, policy)
    return word


def _process_structure(
    tag: _Tag,
    word: str,
    jinja_stack: List[Tuple[str, int]],
    mustache_stack: List[Tuple[str, int]],
    sink: _FindingSink,
    policy: TemplatePolicy,
    depth_state: dict,
) -> None:
    if tag.kind == "statement":
        if word in BLOCK_OPEN_WORDS:
            jinja_stack.append((word, tag.offset))
        elif word.startswith("end") and len(word) > 3:
            expected = word[3:]
            if jinja_stack and jinja_stack[-1][0] == expected:
                jinja_stack.pop()
            elif jinja_stack and expected in ("if", "for", "block", "macro", "with", "filter", "call", "raw", "autoescape", "unless", "each", "apply"):
                sink.add(ERROR_CODES["UNBALANCED_BLOCK"], "high", "mismatched template block close: " + word, tag.offset)
            else:
                sink.add(ERROR_CODES["UNBALANCED_BLOCK"], "high", "template block close without an opener: " + word, tag.offset)
    elif tag.kind == "jinja_expr":
        stripped = tag.content.lstrip()
        if stripped.startswith("#") or stripped.startswith("^"):
            name = stripped[1:].strip().split(None, 1)[0].lower() if stripped[1:].strip() else ""
            mustache_stack.append((name, tag.offset))
        elif stripped.startswith("/"):
            name = stripped[1:].strip().split(None, 1)[0].lower() if stripped[1:].strip() else ""
            if mustache_stack and mustache_stack[-1][0] == name:
                mustache_stack.pop()
            else:
                sink.add(ERROR_CODES["UNBALANCED_BLOCK"], "high", "Mustache section close without a matching opener", tag.offset)

    depth = len(jinja_stack) + len(mustache_stack)
    depth_state["max_depth"] = max(depth_state["max_depth"], depth)
    if depth > policy.max_nesting_depth and not depth_state.get("depth_reported"):
        depth_state["depth_reported"] = True
        sink.add(ERROR_CODES["MAX_NESTING_DEPTH"], "critical", "template nesting exceeds max_nesting_depth", tag.offset)

    loop_depth = sum(1 for name, _offset in jinja_stack if name == "for")
    loop_depth += sum(1 for name, _offset in mustache_stack if name == "each")
    depth_state["max_loop_depth"] = max(depth_state["max_loop_depth"], loop_depth)
    if loop_depth > policy.max_loop_depth and not depth_state.get("loop_reported"):
        depth_state["loop_reported"] = True
        sink.add(ERROR_CODES["MAX_LOOP_DEPTH"], "critical", "template loop nesting exceeds max_loop_depth", tag.offset)


def _strip_whitespace_control(content: str) -> str:
    start = 0
    end = len(content)
    if start < end and content[start] in ("-", "+"):
        start += 1
    while start < end and content[start] in " \t\r\n":
        start += 1
    while end > start and content[end - 1] in " \t\r\n":
        end -= 1
    if end > start and content[end - 1] in ("-", "+"):
        end -= 1
    return content[start:end]


def _analyze_tag(tag: _Tag, sink: _FindingSink, policy: TemplatePolicy) -> str:
    content = tag.content
    if tag.kind in ("jinja_expr", "statement", "comment"):
        content = _strip_whitespace_control(content)
    stripped = content.lstrip()
    leading = len(content) - len(stripped)
    if len(stripped) > policy.max_expression_length:
        sink.add(ERROR_CODES["MAX_EXPRESSION_LENGTH"], "critical", "template expression exceeds max_expression_length", tag.offset)

    word = ""
    if tag.kind == "triple":
        if policy.flag_raw_html:
            sink.add(ERROR_CODES["RAW_HTML"], "high", "triple Mustache emits unescaped HTML", tag.offset)
        _analyze_expression(stripped, tag.offset + 3, sink, policy)
    elif tag.kind == "jinja_expr":
        if stripped.startswith(("#", "^", "/")):
            _analyze_expression(stripped[1:], tag.offset + leading + 1, sink, policy)
        elif stripped.startswith(">"):
            sink.add(ERROR_CODES["PARTIAL_INCLUDE"], "high", "Mustache partial include directive", tag.offset + leading)
            _analyze_expression(stripped[1:], tag.offset + leading + 1, sink, policy)
        elif stripped.startswith("&"):
            if policy.flag_raw_html:
                sink.add(ERROR_CODES["RAW_HTML"], "high", "ampersand Mustache emits unescaped HTML", tag.offset + leading)
            _analyze_expression(stripped[1:], tag.offset + leading + 1, sink, policy)
        elif stripped.startswith("="):
            sink.add(ERROR_CODES["DANGEROUS_DIRECTIVE"], "high", "Mustache delimiter mutation directive", tag.offset + leading)
        else:
            lowered = stripped.lower()
            first = lowered.split(None, 1)[0] if lowered else ""
            if first in ("template", "define", "block"):
                sink.add(ERROR_CODES["DANGEROUS_DIRECTIVE"], "high", "Go template include or definition directive", tag.offset + leading)
            _analyze_expression(stripped, tag.offset + leading, sink, policy)
    elif tag.kind == "statement":
        word = _analyze_statement(content, tag.offset + 2, sink, policy)
    elif tag.kind == "comment":
        _analyze_expression(stripped, tag.offset + leading, sink, policy)
    elif tag.kind == "dollar":
        _analyze_expression(stripped, tag.offset + 2, sink, policy)
    elif tag.kind == "freemarker_macro":
        sink.add(ERROR_CODES["DANGEROUS_DIRECTIVE"], "high", "Freemarker macro call", tag.offset)
        _analyze_expression(stripped, tag.offset + 2, sink, policy)
    elif tag.kind == "freemarker":
        word = _first_word(content)
        control_word = word[1:] if word.startswith("/") else word
        control_words = ("if", "elseif", "else", "list", "items", "sep", "switch", "case", "break", "continue")
        if word in FREEMARKER_DANGEROUS_WORDS:
            sink.add(ERROR_CODES["DANGEROUS_DIRECTIVE"], "critical", "Freemarker dangerous server-side directive: " + word, tag.offset)
        elif word and control_word not in control_words:
            sink.add(ERROR_CODES["DANGEROUS_DIRECTIVE"], "high", "Freemarker custom or unknown server-side directive: " + word, tag.offset)
        _analyze_expression(stripped, tag.offset + 2, sink, policy)
    elif tag.kind == "mako":
        sink.add(ERROR_CODES["EXECUTION_PRIMITIVE"], "critical", "server-side code execution tag", tag.offset)
        lowered = stripped.lower()
        if lowered.startswith("!"):
            sink.add(ERROR_CODES["DANGEROUS_DIRECTIVE"], "critical", "Mako module-level code declaration", tag.offset + leading)
            _analyze_expression(stripped[1:], tag.offset + leading + 1, sink, policy)
        elif lowered.startswith("-"):
            if policy.flag_raw_html:
                sink.add(ERROR_CODES["RAW_HTML"], "high", "EJS raw output interpolation", tag.offset + leading)
            _analyze_expression(stripped[1:], tag.offset + leading + 1, sink, policy)
        elif lowered.startswith("="):
            _analyze_expression(stripped[1:], tag.offset + leading + 1, sink, policy)
        else:
            _analyze_expression(stripped, tag.offset + leading, sink, policy)
    return word


def _scan_velocity_constructs(text: str, occupied: bytearray, sink: _FindingSink, policy: TemplatePolicy) -> None:
    index = 0
    length = len(text)
    while index < length:
        if occupied[index]:
            index += 1
            continue
        character = text[index]
        if character == "#" and (index == 0 or text[index - 1] in " \t\r\n"):
            cursor = index + 1
            while cursor < length and (text[cursor].isalpha() or text[cursor] == "_"):
                cursor += 1
            word = text[index + 1:cursor].lower()
            if word in VELOCITY_DANGEROUS_DIRECTIVES:
                line_end = text.find("\n", cursor)
                if line_end < 0:
                    line_end = length
                severity = "critical" if word in ("evaluate", "define", "macro") else "high"
                sink.add(ERROR_CODES["DANGEROUS_DIRECTIVE"], severity, "Velocity server-side directive: " + word, index)
                if line_end - index > policy.max_expression_length:
                    sink.add(ERROR_CODES["MAX_EXPRESSION_LENGTH"], "critical", "Velocity directive exceeds max_expression_length", index)
                    line_end = index + policy.max_expression_length
                _analyze_expression(text[index:line_end], index, sink, policy)
                index = cursor
                continue
        if character == "$":
            cursor = index + 1
            if cursor < length and text[cursor] == "!":
                cursor += 1
            if cursor < length and text[cursor] == "{":
                index += 1
                continue
            if cursor < length and (text[cursor].isalpha() or text[cursor] == "_"):
                first_end = cursor + 1
                while first_end < length and (text[first_end].isalnum() or text[first_end] == "_"):
                    first_end += 1
                segments = [text[cursor:first_end].lower()]
                cursor = first_end
                method_invocation = cursor < length and text[cursor] == "("
                while cursor < length and text[cursor] == "." and not method_invocation:
                    cursor += 1
                    start = cursor
                    while cursor < length and (text[cursor].isalnum() or text[cursor] == "_"):
                        cursor += 1
                    if cursor == start:
                        break
                    segments.append(text[start:cursor].lower())
                    lookahead = cursor
                    while lookahead < length and text[lookahead] in " \t":
                        lookahead += 1
                    if lookahead < length and text[lookahead] == "(":
                        method_invocation = True
                        cursor = lookahead
                        break
                if method_invocation or (len(segments) > 1 and any(segment in VELOCITY_DANGEROUS_SEGMENTS for segment in segments[1:])):
                    sink.add(ERROR_CODES["EXECUTION_PRIMITIVE"], "critical", "Velocity method invocation or class traversal reference", index)
                index = max(cursor, index + 1)
                continue
        index += 1


def _error_report(error: TemplateCageError, policy: TemplatePolicy) -> TemplateAuditReport:
    sink = _FindingSink(policy.max_findings)
    sink.add(error.code, "critical", error.detail, error.offset or 0)
    stats = TemplateAuditStats(total_findings=sink.total, capped_findings=sink.capped_count)
    return TemplateAuditReport(False, tuple(sink.findings), stats, sink.cap_reached)


def audit_template(
    source: Any,
    *,
    policy: Optional[TemplatePolicy] = None,
    preset: Optional[str] = None,
    **overrides: Any,
) -> TemplateAuditReport:
    """Audit untrusted template text across common server-side dialects.

    The audit is non-mutating, iterative, and never evaluates template code.
    High and critical findings make the report unsafe. Reaching the finding
    cap fails closed even when all retained findings are lower severity.
    """

    resolved_policy = normalize_policy(policy, preset, **overrides)
    try:
        text, input_bytes = coerce_text(source, resolved_policy.max_bytes)
    except TemplateCageError as error:
        return _error_report(error, resolved_policy)

    sink = _FindingSink(resolved_policy.max_findings)
    original_text = text
    normalized_text = _normalize_fullwidth_ascii(text)
    normalization_changed = normalized_text != text
    if normalization_changed:
        text = normalized_text
    tags = _scan_tags(text, resolved_policy, sink)
    if normalization_changed and _fullwidth_normalization_is_relevant(original_text, bool(tags) or "{" in text):
        sink.add(ERROR_CODES["OBFUSCATED_PAYLOAD"], "critical", "fullwidth Unicode characters can normalize into template syntax", 0)
    depth_state = {"max_depth": 0, "max_loop_depth": 0}
    jinja_stack = []  # type: List[Tuple[str, int]]
    mustache_stack = []  # type: List[Tuple[str, int]]

    for tag in tags:
        word = _analyze_tag(tag, sink, resolved_policy)
        _process_structure(tag, word, jinja_stack, mustache_stack, sink, resolved_policy, depth_state)

    for _name, offset in jinja_stack:
        sink.add(ERROR_CODES["UNBALANCED_BLOCK"], "high", "template block is not closed", offset)
    for _name, offset in mustache_stack:
        sink.add(ERROR_CODES["UNBALANCED_BLOCK"], "high", "Mustache section is not closed", offset)

    occupied = bytearray(len(text))
    for tag in tags:
        start = max(0, tag.offset)
        end = min(len(text), tag.end)
        if end > start:
            occupied[start:end] = b"\x01" * (end - start)
    _scan_velocity_constructs(text, occupied, sink, resolved_policy)
    if resolved_policy.flag_raw_html:
        lowered_text = text.lower()
        thymeleaf_index = lowered_text.find("th:utext")
        while thymeleaf_index >= 0:
            sink.add(ERROR_CODES["RAW_HTML"], "high", "Thymeleaf utext emits unescaped HTML", thymeleaf_index)
            thymeleaf_index = lowered_text.find("th:utext", thymeleaf_index + 1)
    format_count = _scan_format_fields(text, occupied, len(tags), sink, resolved_policy)

    unsafe = sink.cap_reached or any(finding.severity in ("high", "critical") for finding in sink.findings)
    stats = TemplateAuditStats(
        input_bytes=input_bytes,
        input_chars=len(text),
        tag_count=len(tags),
        format_field_count=format_count,
        max_nesting_depth=depth_state["max_depth"],
        max_loop_depth=depth_state["max_loop_depth"],
        total_findings=sink.total,
        capped_findings=sink.capped_count,
    )
    return TemplateAuditReport(not unsafe, tuple(sink.findings), stats, sink.cap_reached)


def is_safe_template(source: Any, *, policy: Optional[TemplatePolicy] = None, preset: Optional[str] = None, **overrides: Any) -> bool:
    return audit_template(source, policy=policy, preset=preset, **overrides).safe


def validate_template(source: Any, *, policy: Optional[TemplatePolicy] = None, preset: Optional[str] = None, **overrides: Any) -> TemplateAuditReport:
    report = audit_template(source, policy=policy, preset=preset, **overrides)
    for finding in report.findings:
        if finding.severity in ("high", "critical"):
            raise TemplateCageError(finding.code, finding.message, finding.offset)
    if report.finding_cap_reached:
        raise TemplateCageError(ERROR_CODES["MAX_FINDINGS"], "audit finding cap was reached")
    return report


__all__ = (
    "JS_ESCAPE_TOKENS",
    "PYTHON_DUNDER_TOKENS",
    "PYTHON_EXECUTION_TOKENS",
    "PYTHON_SANDBOX_TOKENS",
    "TemplateAuditReport",
    "TemplateAuditStats",
    "TemplateFinding",
    "audit_template",
    "is_safe_template",
    "validate_template",
)
