"""Audit safe and hostile template examples."""
from __future__ import annotations

from pytemplatecage import audit_template, is_safe_template

samples = {
    "safe": "Hello {{ user.name }}, your order {{ order.id }} is ready.",
    "python_ssti": "{{ ''.__class__.__mro__[1].__subclasses__() }}",
    "format_ssti": "{0.__class__.__mro__[1]}",
    "xss": "<div>{{{ user_html }}}</div>",
    "include": "{% include 'secret.txt' %}",
}

for name, source in samples.items():
    report = audit_template(source)
    print(name + " safe:", report.safe)
    print(name + " findings:", [finding.code for finding in report.findings])

print("boolean check:", is_safe_template(samples["safe"]))
