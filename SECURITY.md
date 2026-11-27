# Security Policy

## Supported versions

| Version | Supported |
| --- | --- |
| 1.x | Yes |
| < 1.0 | No |

Security fixes land on the latest 1.x release. Upgrade before reporting an issue that only reproduces on an older release.

## Reporting a vulnerability

Report suspected vulnerabilities privately through [GitHub private vulnerability reporting](https://github.com/draarivpatel-ui/pytemplatecage/security/advisories/new). Do not open a public issue for an unpatched vulnerability.

Include:

- The affected pytemplatecage version or commit.
- The Python version and operating system.
- Whether the issue affects auditing, safe rendering, safe formatting, policy validation, immutability, resource bounds, or the CLI.
- A minimal input that demonstrates the behavior.
- The expected security decision, the observed behavior, impact, and deployment context.

Do not include real credentials, tokens, cookies, private keys, customer data, template secrets, or personal data in a report. Redact secrets before attaching logs.

## Acknowledgment and coordinated disclosure timeline

- We aim to acknowledge a vulnerability report within 3 business days.
- We aim to complete initial triage and severity assessment within 14 days.
- We aim to release a fix or documented mitigation within 90 days of confirming a vulnerability, sooner for high severity issues when practical.
- We coordinate public disclosure with the reporter. A public advisory is normally published after a fixed release is available or on a mutually agreed date.
- Credit is given in release notes and the advisory unless the reporter prefers otherwise.
- If a report is not accepted as a vulnerability, we will explain the reasoning before closing the advisory.

## Vulnerability handling process

1. Receive the private report through the GitHub security advisory.
2. Reproduce the issue, determine affected versions and assess severity.
3. Develop a fix with regression tests.
4. Publish the fixed state and prepare the advisory.
5. Publish coordinated disclosure notes with affected and fixed versions.

## Scope

In scope:

- Server-side template injection, sandbox escape, raw HTML, directive abuse, format-string traversal, obfuscation, or resource exhaustion bypasses.
- Data-only renderer behavior that permits code execution, attribute traversal, unsafe mutation, or unexpected output encoding.
- Audit decisions that incorrectly accept a hostile template as safe.
- CLI file handling, output encoding, or terminal injection weaknesses.
- Packaging or distribution integrity problems.

Out of scope:

- Applications that ignore audit findings or mutate safe output into unsafe output.
- Applications that place secrets in a render context.
- Vulnerabilities in third-party template engines except as comparative parser behavior.
- Findings that require already trusted local write access.

## Security expectations

The library audits template text for server-side template injection, sandbox escape, raw HTML, directive abuse, format-string traversal, obfuscation, and resource exhaustion surfaces. It also provides a data-only renderer that never evaluates template code.

The library does not execute the real parser of every recognized template engine, fetch network resources, or protect an application that ignores audit findings. Applications should use defense in depth and context-appropriate output encoding.
