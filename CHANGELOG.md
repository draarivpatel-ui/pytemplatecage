# Changelog

All notable changes to this project are documented here. The format is based
on Keep a Changelog, and this project uses semantic versioning.

## [1.0.0] - 2026-11-27

### Added

- Zero-dependency iterative multi-dialect SSTI security auditor.
- Detection for Python dunder traversal, Jinja2 sandbox escapes, JavaScript
  prototype escapes, reflection primitives, dangerous directives, raw HTML
  output, encoded strings, concatenated strings, and Python format traversal.
- Safe eval-free Mustache-subset renderer with strict mapping lookup, bounded
  conditionals, bounded loops, safe filters, and context-aware escaping.
- Bounded `safe_format` replacement for simple `str.format_map` use cases.
- Immutable policy, compiled template, finding, report, result, and statistics
  objects.
- Strict, email, notification, and audit presets.
- Terminal-safe command line interface with audit, render, and extract-vars
  commands.
- Typed API, `py.typed`, examples, distribution verification, CI, and hardened
  PyPI OIDC publishing workflow.
