"""Command line interface for pytemplatecage."""
from __future__ import annotations

import argparse
import json
import sys
import unicodedata
from typing import Any, List, Optional

from . import __version__
from .audit import audit_template
from .errors import ERROR_CODES, TemplateCageError
from .policy import get_policy
from .renderer import compile_template, extract_variables, render_template

_MAX_CLI_INPUT_BYTES = 1048576
_MAX_CLI_DATA_BYTES = 1048576


def neutralize_terminal(text: str) -> str:
    """Make untrusted text safe to print in a terminal."""
    output = []  # type: List[str]
    for character in text:
        codepoint = ord(character)
        if character == "\n":
            output.append("\\n")
        elif character == "\r":
            output.append("\\r")
        elif character == "\t":
            output.append("\\t")
        elif codepoint < 0x20 or 0x7F <= codepoint <= 0x9F or unicodedata.category(character) == "Cf" or codepoint in (0x2028, 0x2029):
            if codepoint <= 0xFF:
                output.append("\\x" + format(codepoint, "02x"))
            elif codepoint <= 0xFFFF:
                output.append("\\u" + format(codepoint, "04x"))
            else:
                output.append("\\U" + format(codepoint, "08x"))
        else:
            output.append(character)
    return "".join(output)


def _read_limited_bytes(path: str, limit: int) -> bytes:
    if path == "-":
        return sys.stdin.buffer.read(limit + 1)
    try:
        with open(path, "rb") as handle:
            return handle.read(limit + 1)
    except OSError as error:
        raise TemplateCageError(ERROR_CODES["CLI_INPUT"], "cannot read input file") from error


def _read_text(path: str, limit: int = _MAX_CLI_INPUT_BYTES) -> str:
    data = _read_limited_bytes(path, limit)
    if len(data) > limit:
        raise TemplateCageError(ERROR_CODES["MAX_BYTES"], "input exceeds the CLI byte limit")
    try:
        text = data.decode("utf-8", "strict")
    except UnicodeDecodeError as error:
        raise TemplateCageError(ERROR_CODES["CLI_INPUT"], "input is not strict UTF-8", error.start) from error
    if text.endswith("\n"):
        text = text[:-1]
    return text


def _load_data(value: Optional[str]) -> dict:
    if value is None:
        return {}
    raw = value
    if value.startswith("@"):
        raw = _read_text(value[1:], _MAX_CLI_DATA_BYTES)
    try:
        raw_bytes = len(raw.encode("utf-8"))
    except UnicodeEncodeError as error:
        raise TemplateCageError(ERROR_CODES["CLI_INPUT"], "--data must be valid Unicode") from error
    if len(raw) > _MAX_CLI_DATA_BYTES or raw_bytes > _MAX_CLI_DATA_BYTES:
        raise TemplateCageError(ERROR_CODES["MAX_BYTES"], "--data exceeds the CLI byte limit")
    try:
        data = json.loads(raw)
    except (TypeError, ValueError, RecursionError) as error:
        raise TemplateCageError(ERROR_CODES["CLI_INPUT"], "--data must be a bounded JSON object or @path containing one") from error
    if type(data) is not dict:
        raise TemplateCageError(ERROR_CODES["CLI_INPUT"], "--data must decode to a JSON object")
    return data


def _json_print(value: Any) -> None:
    print(json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":")))


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="pytemplatecage", description="Audit and render data-only templates safely")
    parser.add_argument("--version", action="version", version="pytemplatecage " + __version__)
    subparsers = parser.add_subparsers(dest="command", required=True)

    audit_parser = subparsers.add_parser("audit", help="audit a template for SSTI and XSS surfaces")
    audit_parser.add_argument("input", help="template file, or - for stdin")
    audit_parser.add_argument("--policy", default="strict", help="strict, email, notification, or audit")
    audit_parser.add_argument("--json", action="store_true", help="emit machine readable JSON")

    render_parser = subparsers.add_parser("render", help="render a data-only safe template")
    render_parser.add_argument("input", help="template file, or - for stdin")
    render_parser.add_argument("--data", help="JSON object or @path containing one")
    render_parser.add_argument("--policy", default="strict", help="strict, email, notification, or audit")
    render_parser.add_argument("--json", action="store_true", help="emit machine readable JSON")

    vars_parser = subparsers.add_parser("extract-vars", help="list variables used by a safe template")
    vars_parser.add_argument("input", help="template file, or - for stdin")
    vars_parser.add_argument("--policy", default="strict", help="strict, email, notification, or audit")
    vars_parser.add_argument("--json", action="store_true", help="emit machine readable JSON")
    return parser


def _policy(name: str) -> Any:
    return get_policy(name)


def _command_audit(args: argparse.Namespace) -> int:
    source = _read_text(args.input)
    report = audit_template(source, policy=_policy(args.policy))
    if args.json:
        _json_print(report.to_dict())
    else:
        print("safe" if report.safe else "unsafe")
        for finding in report.findings:
            line = finding.severity + " " + finding.code + " @" + str(finding.offset) + " " + finding.message
            print(neutralize_terminal(line))
    return 0 if report.safe else 1


def _command_render(args: argparse.Namespace) -> int:
    source = _read_text(args.input)
    data = _load_data(args.data)
    result = render_template(source, data, policy=_policy(args.policy))
    if args.json:
        _json_print(result.to_dict())
    else:
        rendered = neutralize_terminal(result.text)
        output_stream = getattr(sys.stdout, "buffer", None)
        if output_stream is None:
            sys.stdout.write(rendered)
            if result.text:
                sys.stdout.write("\n")
        else:
            output_stream.write(rendered.encode("utf-8"))
            if result.text:
                output_stream.write(b"\n")
    return 0


def _command_extract_vars(args: argparse.Namespace) -> int:
    source = _read_text(args.input)
    variables = extract_variables(source, policy=_policy(args.policy))
    if args.json:
        _json_print({"variables": list(variables)})
    else:
        for variable in variables:
            print(neutralize_terminal(variable))
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "audit":
            return _command_audit(args)
        if args.command == "render":
            return _command_render(args)
        if args.command == "extract-vars":
            return _command_extract_vars(args)
    except TemplateCageError as error:
        print(neutralize_terminal(error.code + ": " + error.detail), file=sys.stderr)
        if error.code in (ERROR_CODES["CLI_INPUT"], ERROR_CODES["MAX_BYTES"], ERROR_CODES["INVALID_POLICY"]):
            return 2
        return 1
    except BrokenPipeError:
        return 0
    parser.error("unknown command")
    return 2


__all__ = ("main", "neutralize_terminal")
