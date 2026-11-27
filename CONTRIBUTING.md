# Contributing

Contributions are welcome. Please keep the project zero-dependency at runtime,
compatible with Python 3.9 through 3.13, and focused on template injection
audit, safe data-only rendering, and bounded format-string handling.

## Development rules

- Add regression tests for every security fix and behavior change.
- Do not add `eval`, `exec`, `getattr`, dynamic imports, or object attribute
  traversal to the renderer.
- Do not use recursive regular expressions or recursive parsing for untrusted
  template structure.
- Do not fetch network resources during audit, rendering, tests, or examples.
- Do not weaken the default policy. Opt-in behavior belongs in `TemplatePolicy`.
- Keep public errors typed and stable through `TemplateCageError` and
  `PYTEMPLATECAGE_*` codes.
- Keep immutable public objects free of mutable container leaks.
- Keep CLI output deterministic and terminal-safe.
- Keep runtime dependencies empty.

## Test and build

```console
PYTHONPATH=src python3 -m unittest discover -s tests
python3 -m build
python3 scripts/check_dist.py dist
```

## Pull requests

A useful pull request includes the threat model or interoperability reason for
the change, the smallest safe implementation, test evidence, and documentation
when public behavior changes. Large refactors should be split into reviewable
steps.
