"""Tell documentation text from code for pq_misconfig.py. Stdlib only.

is_prose(rel): the whole file is documentation. DocTracker: line by line, is this line a doc comment.
"""
from __future__ import annotations

import os

PROSE = (".md", ".mdx", ".markdown", ".rst", ".txt", ".adoc", ".html", ".htm", ".ipynb", ".tex", ".org")
# A .json file counts as prose only when it sits in one of these folders (translation strings).
PROSE_JSON_DIRS = {"locales", "locale", "i18n", "l10n", "lang", "langs", "translations", "messages"}
C_LIKE = (".c", ".h", ".cc", ".cpp", ".java", ".js", ".ts", ".go", ".rs", ".swift", ".kt", ".cs", ".scala", ".php", ".css")


def is_prose(rel):
    low = rel.lower()
    if low.endswith(PROSE):
        return True
    parts = low.replace("\\", "/").split("/")
    return low.endswith(".json") and any(p in PROSE_JSON_DIRS for p in parts[:-1])


class DocTracker:
    """Feed every line in order to step(). It is True for a line that is a doc comment:
    it starts with `*`, `/*` or `<!--`, lies in a `/* ... */` block, or in a Python docstring."""

    def __init__(self, rel):
        low = rel.lower()
        self.clike = low.endswith(C_LIKE)
        self.py = low.endswith((".py", ".pyi"))
        self.block = False
        self.quote = None

    def step(self, line):
        s = line.strip()
        doc = s.startswith(("*", "<!--"))
        rest = line
        if self.quote:
            if self.quote in line:
                self.quote = None
            return True
        if self.block:
            doc = True
            end = line.find("*/")
            if end < 0:
                return True
            self.block, rest = False, line[end + 2:]
        while True:
            i = rest.find("/*")
            before = rest[:i]
            if i < 0 or (before.strip() and (not self.clike or before.count('"') % 2 or before.count("'") % 2)):
                break
            doc = doc or not before.strip()
            end = rest.find("*/", i + 2)
            if end < 0:
                self.block = self.clike  # only C-like files open a block that spans lines
                break
            rest = rest[end + 2:]
        if self.py and s[:3] in ('"""', "'''"):
            doc = True
            if s[3:].find(s[:3]) < 0:
                self.quote = s[:3]
        return doc
