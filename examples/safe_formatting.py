"""Use safe_format as a bounded replacement for str.format_map."""
from __future__ import annotations

from pytemplatecage import TemplateCageError, safe_format

print(safe_format("Hello {name}, you have {count} messages", {"name": "Ada", "count": 3}))
print(safe_format("{name:{width}}", {"name": "Ada", "width": 8}))

for hostile in ("{user.__class__}", "{user[password]}", "{name:100000000}"):
    try:
        safe_format(hostile, {"user": object(), "name": "Ada"})
    except TemplateCageError as error:
        print(hostile, "blocked as", error.code)
