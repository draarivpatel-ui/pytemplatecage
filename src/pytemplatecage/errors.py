"""Typed errors exposed by pytemplatecage."""
from __future__ import annotations

from typing import Optional, Tuple


PYTEMPLATECAGE_ERROR_CODES = {
    "INVALID_INPUT": "PYTEMPLATECAGE_INVALID_INPUT",
    "INVALID_POLICY": "PYTEMPLATECAGE_INVALID_POLICY",
    "INVALID_TEMPLATE": "PYTEMPLATECAGE_INVALID_TEMPLATE",
    "MAX_BYTES": "PYTEMPLATECAGE_MAX_BYTES",
    "MAX_TAGS": "PYTEMPLATECAGE_MAX_TAGS",
    "MAX_NESTING_DEPTH": "PYTEMPLATECAGE_MAX_NESTING_DEPTH",
    "MAX_EXPRESSION_LENGTH": "PYTEMPLATECAGE_MAX_EXPRESSION_LENGTH",
    "MAX_LOOP_DEPTH": "PYTEMPLATECAGE_MAX_LOOP_DEPTH",
    "MAX_ITERATIONS": "PYTEMPLATECAGE_MAX_ITERATIONS",
    "MAX_OUTPUT_BYTES": "PYTEMPLATECAGE_MAX_OUTPUT_BYTES",
    "MAX_FINDINGS": "PYTEMPLATECAGE_MAX_FINDINGS",
    "UNTERMINATED_TAG": "PYTEMPLATECAGE_UNTERMINATED_TAG",
    "UNBALANCED_BLOCK": "PYTEMPLATECAGE_UNBALANCED_BLOCK",
    "DUNDER_ACCESS": "PYTEMPLATECAGE_DUNDER_ACCESS",
    "EXECUTION_PRIMITIVE": "PYTEMPLATECAGE_EXECUTION_PRIMITIVE",
    "SANDBOX_ESCAPE": "PYTEMPLATECAGE_SANDBOX_ESCAPE",
    "JS_ESCAPE": "PYTEMPLATECAGE_JS_ESCAPE",
    "ATTR_FILTER": "PYTEMPLATECAGE_ATTR_FILTER",
    "REQUEST_SMUGGLING": "PYTEMPLATECAGE_REQUEST_SMUGGLING",
    "OBFUSCATED_PAYLOAD": "PYTEMPLATECAGE_OBFUSCATED_PAYLOAD",
    "DANGEROUS_DIRECTIVE": "PYTEMPLATECAGE_DANGEROUS_DIRECTIVE",
    "RAW_HTML": "PYTEMPLATECAGE_RAW_HTML",
    "FORMAT_TRAVERSAL": "PYTEMPLATECAGE_FORMAT_TRAVERSAL",
    "FORMAT_WIDTH": "PYTEMPLATECAGE_FORMAT_WIDTH",
    "FORMAT_PRECISION": "PYTEMPLATECAGE_FORMAT_PRECISION",
    "EXPRESSION_EVALUATION": "PYTEMPLATECAGE_EXPRESSION_EVALUATION",
    "UNSAFE_VALUE": "PYTEMPLATECAGE_UNSAFE_VALUE",
    "MISSING_VARIABLE": "PYTEMPLATECAGE_MISSING_VARIABLE",
    "PARTIAL_INCLUDE": "PYTEMPLATECAGE_PARTIAL_INCLUDE",
    "CLI_INPUT": "PYTEMPLATECAGE_CLI_INPUT",
}

ERROR_CODES = PYTEMPLATECAGE_ERROR_CODES


class TemplateCageError(ValueError):
    """A typed pytemplatecage failure with a stable machine readable code."""

    def __init__(self, code: str, detail: str, offset: Optional[int] = None) -> None:
        if type(code) is not str or not code.startswith("PYTEMPLATECAGE_"):
            raise ValueError("error code must be a PYTEMPLATECAGE code")
        if type(detail) is not str:
            raise ValueError("error detail must be a string")
        if offset is not None and (type(offset) is not int or offset < 0):
            raise ValueError("error offset must be a non-negative integer")
        self.code = code
        self.detail = detail
        self.offset = offset
        if offset is None:
            message = code + ": " + detail
        else:
            message = code + " at offset " + str(offset) + ": " + detail
        super().__init__(message)

    def to_dict(self) -> dict:
        return {"code": self.code, "detail": self.detail, "offset": self.offset}


class FrozenInstanceError(AttributeError):
    """Raised when code attempts to mutate an immutable public object."""


__all__: Tuple[str, ...] = (
    "ERROR_CODES",
    "FrozenInstanceError",
    "PYTEMPLATECAGE_ERROR_CODES",
    "TemplateCageError",
)
