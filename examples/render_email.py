"""Render a bounded HTML email fragment with automatic escaping."""
from __future__ import annotations

from pytemplatecage import render_template

source = """<h1>Hello {{ user.name | trim }}</h1>
{{#if user.premium}}<p>Thanks for being a premium member.</p>{{else}}<p>Thanks for joining.</p>{{/if}}
<ul>{{#each user.links}}<li><a href=\"https://example.invalid/item?target={{ this.url | escape_url }}\">{{ this.label }}</a></li>{{/each}}</ul>
"""

result = render_template(source, {
    "user": {
        "name": "  Ada <example>  ",
        "premium": False,
        "links": [
            {"url": "https://example.invalid/a?x=1&y=2", "label": "Account"},
            {"url": "https://example.invalid/help", "label": "Help"},
        ],
    }
}, preset="email")
print(result.text)
print("iterations:", result.stats.iterations)
print("output bytes:", result.stats.output_bytes)
