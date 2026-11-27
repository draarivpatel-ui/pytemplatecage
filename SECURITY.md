# Security policy

## Supported versions

Security fixes are applied to the current 1.x release line. Users should run
the newest published release.

## Reporting a vulnerability

Please do not open a public issue for a security vulnerability. Report it
through the GitHub private vulnerability reporting interface for
`draarivpatel-ui/pytemplatecage` when available. If private reporting is not
available, open a minimal public issue asking for a private contact without
including a proof of concept, payload, exploit chain, or sensitive data.

Include the following information when possible:

- affected version and Python version
- whether the issue affects auditing, safe rendering, safe formatting, policy
  validation, immutability, resource bounds, or the CLI
- a minimal input that demonstrates the behavior
- the expected and actual security decision
- impact and deployment context

## Security expectations

The library audits template text for server-side template injection, sandbox
escape, raw HTML, directive abuse, format-string traversal, obfuscation, and
resource exhaustion surfaces. It also provides a data-only renderer that never
evaluates template code.

The library does not execute the real parser of every recognized template
engine, fetch network resources, or protect an application that ignores audit
findings, mutates immutable output into unsafe output, or places secrets in a
render context. Applications should use defense in depth and context-appropriate
output encoding.

## Coordinated disclosure

Please allow maintainers reasonable time to reproduce, patch, test, and release
a fix before public disclosure. Credit will be given in release notes when the
reporter requests it.
