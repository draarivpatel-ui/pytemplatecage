"""Zero-dependency SSTI firewall and safe data-only template renderer."""
from __future__ import annotations

from .audit import (
    TemplateAuditReport,
    TemplateAuditStats,
    TemplateFinding,
    audit_template,
    is_safe_template,
    validate_template,
)
from .errors import ERROR_CODES, PYTEMPLATECAGE_ERROR_CODES, FrozenInstanceError, TemplateCageError
from .policy import (
    AUDIT_POLICY,
    DEFAULT_FILTERS,
    EMAIL_POLICY,
    NOTIFICATION_POLICY,
    STRICT_POLICY,
    TemplatePolicy,
    get_policy,
    normalize_policy,
)
from .renderer import (
    CompiledTemplate,
    TemplateRenderResult,
    TemplateRenderStats,
    compile_template,
    extract_variables,
    render_template,
)
from .safe_format import safe_format

__version__ = "1.0.0"
PYTEMPLATECAGE_VERSION = __version__

__all__ = (
    "AUDIT_POLICY",
    "DEFAULT_FILTERS",
    "EMAIL_POLICY",
    "ERROR_CODES",
    "NOTIFICATION_POLICY",
    "PYTEMPLATECAGE_ERROR_CODES",
    "PYTEMPLATECAGE_VERSION",
    "STRICT_POLICY",
    "CompiledTemplate",
    "FrozenInstanceError",
    "TemplateAuditReport",
    "TemplateAuditStats",
    "TemplateCageError",
    "TemplateFinding",
    "TemplatePolicy",
    "TemplateRenderResult",
    "TemplateRenderStats",
    "__version__",
    "audit_template",
    "compile_template",
    "extract_variables",
    "get_policy",
    "is_safe_template",
    "normalize_policy",
    "render_template",
    "safe_format",
    "validate_template",
)
