"""Immutable policy objects and named presets."""
from __future__ import annotations

from collections import namedtuple
from typing import Any, FrozenSet, Iterable, Optional, Tuple

from .errors import ERROR_CODES, TemplateCageError

DEFAULT_FILTERS = frozenset(("upper", "lower", "trim", "default", "truncate", "escape_html", "escape_url"))
ESCAPE_MODES = frozenset(("html", "text", "json"))

_POLICY_FIELDS = (
    "max_bytes",
    "max_tags",
    "max_nesting_depth",
    "max_expression_length",
    "max_loop_depth",
    "max_iterations",
    "max_output_bytes",
    "max_findings",
    "max_format_width",
    "max_format_precision",
    "allowed_filters",
    "escape_mode",
    "flag_raw_html",
    "strict_variables",
)
_PolicyBase = namedtuple("TemplatePolicy", _POLICY_FIELDS)


def _invalid_policy(field: str, detail: str) -> TemplateCageError:
    return TemplateCageError(ERROR_CODES["INVALID_POLICY"], field + ": " + detail)


def _validate_int(name: str, value: Any) -> int:
    if type(value) is not int or value < 0 or value > 4294967295:
        raise _invalid_policy(name, "must be an integer between 0 and 4294967295")
    return value


def _validate_bool(name: str, value: Any) -> bool:
    if type(value) is not bool:
        raise _invalid_policy(name, "must be a boolean")
    return value


def _validate_filters(value: Iterable[str]) -> FrozenSet[str]:
    if isinstance(value, str):
        raw_items = (value,)
    else:
        try:
            raw_items = tuple(value)
        except TypeError:
            raise _invalid_policy("allowed_filters", "must be an iterable of strings")
    filters = []
    for item in raw_items:
        if type(item) is not str or not item.isascii() or not item.isidentifier() or item.startswith("_"):
            raise _invalid_policy("allowed_filters", "entries must be public ASCII identifiers")
        if item not in DEFAULT_FILTERS:
            raise _invalid_policy("allowed_filters", "cannot enable a filter outside the built-in safe allowlist")
        filters.append(item)
    return frozenset(filters)


class TemplatePolicy(_PolicyBase):
    """Immutable validation, audit, rendering, and formatting limits."""

    __slots__ = ()

    def __new__(
        cls,
        max_bytes: int = 262144,
        max_tags: int = 1000,
        max_nesting_depth: int = 12,
        max_expression_length: int = 512,
        max_loop_depth: int = 4,
        max_iterations: int = 1000,
        max_output_bytes: int = 262144,
        max_findings: int = 256,
        max_format_width: int = 200,
        max_format_precision: int = 200,
        allowed_filters: Iterable[str] = DEFAULT_FILTERS,
        escape_mode: str = "html",
        flag_raw_html: bool = True,
        strict_variables: bool = False,
    ) -> "TemplatePolicy":
        values = (
            _validate_int("max_bytes", max_bytes),
            _validate_int("max_tags", max_tags),
            _validate_int("max_nesting_depth", max_nesting_depth),
            _validate_int("max_expression_length", max_expression_length),
            _validate_int("max_loop_depth", max_loop_depth),
            _validate_int("max_iterations", max_iterations),
            _validate_int("max_output_bytes", max_output_bytes),
            _validate_int("max_findings", max_findings),
            _validate_int("max_format_width", max_format_width),
            _validate_int("max_format_precision", max_format_precision),
            _validate_filters(allowed_filters),
            escape_mode,
            _validate_bool("flag_raw_html", flag_raw_html),
            _validate_bool("strict_variables", strict_variables),
        )
        if escape_mode not in ESCAPE_MODES:
            raise _invalid_policy("escape_mode", "must be html, text, or json")
        return tuple.__new__(cls, values)

    def _replace(self, **changes: Any) -> "TemplatePolicy":
        values = self._asdict()
        for name in changes:
            if name not in _POLICY_FIELDS:
                raise _invalid_policy(name, "unknown policy field")
        values.update(changes)
        return type(self)(**values)

    def replace(self, **changes: Any) -> "TemplatePolicy":
        return self._replace(**changes)

    def to_dict(self) -> dict:
        result = self._asdict()
        result["allowed_filters"] = sorted(self.allowed_filters)
        return result


STRICT_POLICY = TemplatePolicy()
EMAIL_POLICY = TemplatePolicy(
    max_bytes=131072,
    max_tags=500,
    max_nesting_depth=8,
    max_expression_length=384,
    max_loop_depth=3,
    max_iterations=400,
    max_output_bytes=131072,
    max_findings=128,
    escape_mode="html",
    flag_raw_html=True,
)
NOTIFICATION_POLICY = TemplatePolicy(
    max_bytes=65536,
    max_tags=300,
    max_nesting_depth=6,
    max_expression_length=256,
    max_loop_depth=2,
    max_iterations=200,
    max_output_bytes=65536,
    max_findings=96,
    escape_mode="text",
    flag_raw_html=False,
)
AUDIT_POLICY = TemplatePolicy(
    max_bytes=1048576,
    max_tags=5000,
    max_nesting_depth=32,
    max_expression_length=2048,
    max_loop_depth=8,
    max_iterations=5000,
    max_output_bytes=1048576,
    max_findings=1000,
    escape_mode="html",
    flag_raw_html=True,
)

_PRESETS = {
    "strict": STRICT_POLICY,
    "email": EMAIL_POLICY,
    "notification": NOTIFICATION_POLICY,
    "audit": AUDIT_POLICY,
}


def get_policy(name: str) -> TemplatePolicy:
    if type(name) is not str:
        raise TemplateCageError(ERROR_CODES["INVALID_POLICY"], "preset name must be a string")
    key = name.strip().lower()
    if key not in _PRESETS:
        raise TemplateCageError(ERROR_CODES["INVALID_POLICY"], "unknown policy preset: " + key)
    return _PRESETS[key]


def normalize_policy(
    policy: Optional[TemplatePolicy] = None,
    preset: Optional[str] = None,
    **overrides: Any,
) -> TemplatePolicy:
    if policy is not None and preset is not None:
        raise TemplateCageError(ERROR_CODES["INVALID_POLICY"], "pass either policy or preset, not both")
    if policy is None:
        base = get_policy(preset) if preset is not None else STRICT_POLICY
    elif type(policy) is TemplatePolicy:
        base = policy
    else:
        raise TemplateCageError(ERROR_CODES["INVALID_POLICY"], "policy must be a TemplatePolicy")
    if overrides:
        return base.replace(**overrides)
    return base


__all__: Tuple[str, ...] = (
    "AUDIT_POLICY",
    "DEFAULT_FILTERS",
    "EMAIL_POLICY",
    "NOTIFICATION_POLICY",
    "STRICT_POLICY",
    "TemplatePolicy",
    "get_policy",
    "normalize_policy",
)
