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


MAX_BLOCK = 200  # an unclosed `/*` stops counting as a block after this many lines


class DocTracker:
    """Feed every line in order to step(). It is True for a line that holds only a comment:
    `<!--`, a leading `*` (C-like files), a `/* ... */` block, or a Python docstring.
    Code on the same line after a closed comment makes the line code. A `/*` opens a block that
    spans lines only in C-like files, outside quotes and `//` comments, and only when a later
    line has a `*/`; the block ends by itself after MAX_BLOCK lines."""

    def __init__(self, rel, lines):
        low = rel.lower()
        self.clike = low.endswith(C_LIKE)
        self.py = low.endswith((".py", ".pyi"))
        self.block = False
        self.quote = None
        self.n = -1
        self.start = 0
        self.last_close = max([k for k, ln in enumerate(lines) if "*/" in ln] or [-1])

    def _scan(self, line, j):
        """Skip comments from index j. Return (comment_seen, code_seen)."""
        seen = code = False
        q = None
        while j < len(line):
            c = line[j]
            if q:
                code = True
                j += 2 if c == "\\" else 1
                q = None if c == q else q
            elif line.startswith("/*", j):
                end = line.find("*/", j + 2)
                seen = True
                if end < 0:
                    if self.clike and self.last_close > self.n:
                        self.block, self.start = True, self.n
                    break
                j = end + 2
            elif self.clike and line.startswith("//", j):
                break
            elif c in "\"'`" and self.clike:
                q, code, j = c, True, j + 1
            elif c == "\\" and self.clike:
                code, j = True, j + 2
            else:
                code = code or not c.isspace()
                if not self.clike and not c.isspace():
                    break  # other files: only comments at the start of the line count
                j += 1
        return seen, code

    def step(self, line):
        self.n += 1
        s = line.strip()
        if self.quote:
            if self.quote in line:
                self.quote = None
            return True
        doc, j = s.startswith("<!--") or (self.clike and s.startswith("*")), 0
        if self.block and self.n - self.start > MAX_BLOCK:
            self.block = False
        if self.block:
            end = line.find("*/")
            if end < 0:
                return True
            self.block, j, doc = False, end + 2, True
        seen, code = self._scan(line, j)
        if (seen or doc) and not code:
            doc = True
        elif code and not (self.clike and s.startswith("*") and "*/" not in s):
            doc = False
        if self.py and s[:3] in ('"""', "'''"):
            doc = True
            if s[3:].find(s[:3]) < 0:
                self.quote = s[:3]
        return doc
