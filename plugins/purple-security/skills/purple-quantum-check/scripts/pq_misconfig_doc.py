"""Tell documentation text from code for pq_misconfig.py. Stdlib only.

is_prose(rel): the whole file is documentation. DocTracker: line by line, is this line a doc comment.
"""
from __future__ import annotations

import os

PROSE = (".md", ".mdx", ".markdown", ".rst", ".txt", ".adoc", ".html", ".htm", ".ipynb", ".tex", ".org")
# A .json file counts as prose only when it sits in one of these folders (translation strings).
PROSE_JSON_DIRS = {"locales", "locale", "i18n", "l10n", "lang", "langs", "translations", "messages"}
C_LIKE = (".c", ".h", ".cc", ".cpp", ".java", ".js", ".ts", ".go", ".rs", ".swift", ".kt", ".cs", ".scala", ".php", ".css",
          ".tsx", ".jsx", ".mjs", ".cjs", ".mts", ".cts", ".kts", ".dart", ".m", ".mm", ".scss", ".less", ".groovy",
          ".vue", ".svelte")
# In these files `<!-- ... -->` is a comment and may span lines.
# A `/*` starts a comment only at the line start, after white space, or after one of these
# (so `build/*`, `/api/*`, `src/**/*` and `a./*` are code, not comment openers).
OPEN_AFTER = ";{}(),=[!&|?+"
MARKUP = (".xml", ".vue", ".svelte", ".jsx", ".tsx", ".xhtml", ".svg")


def is_prose(rel):
    low = rel.lower()
    if low.endswith(PROSE):
        return True
    parts = low.replace("\\", "/").split("/")
    return low.endswith(".json") and any(p in PROSE_JSON_DIRS for p in parts[:-1])


PY_PREFIX = "rRbBuUfF"
MAX_BLOCK = 200  # an unclosed `/*` or `<!--` stops counting as a block after this many lines


class DocTracker:
    """Feed every line in order to step(). It is True for a line that holds only a comment:
    a leading `*` (C-like files), a `/* ... */` block, a `<!-- ... -->` block (MARKUP files), or a
    Python docstring. Code on the same line after a closed comment makes the line code. A `/*`
    opens a block that spans lines only in C-like files, a `<!--` only in MARKUP files; either only
    outside quotes and `//` comments, and only when a later line has the closer; the block ends by
    itself after MAX_BLOCK lines. In Python every triple quote
    outside a `#` comment and other strings is counted; a triple-quoted string is doc only when
    it opens the line (`Q = \"\"\"` opens a code string)."""

    def __init__(self, rel, lines):
        low = rel.lower()
        self.clike = low.endswith(C_LIKE)
        self.markup = low.endswith(MARKUP)
        self.py = low.endswith((".py", ".pyi"))
        self.block = None  # the closer of the open block: "*/" or "-->"
        self.quote, self.qdoc = None, False
        self.n = -1
        self.start = 0
        self.last_close = {e: max([k for k, ln in enumerate(lines) if e in ln] or [-1]) for e in ("*/", "-->")}

    def _open(self, line, j, close, spans):
        """A comment starts before j. Return the index past its closer, or -1 (maybe opening a block)."""
        end = line.find(close, j)
        if end < 0:
            if spans and self.last_close[close] > self.n:
                self.block, self.start = close, self.n
            return -1
        return end + len(close)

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
            elif (line.startswith("/*", j) and (j == 0 or line[j - 1].isspace() or line[j - 1] in OPEN_AFTER)) \
                    or (self.markup and line.startswith("<!--", j)):
                ml = line[j] == "<"
                seen, j = True, self._open(line, j + (4 if ml else 2), "-->" if ml else "*/", self.markup if ml else self.clike)
                if j < 0:
                    break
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

    def _py(self, line):
        """Track Python strings over the whole line. Return True or False when a triple-quoted
        string decides the line, None when the line is left to the generic rules."""
        j, res, code = 0, None, False
        if self.quote:
            j = _close(line, 0, self.quote)
            if j < 0:
                return self.qdoc
            res, self.quote = self.qdoc, None
        while j < len(line):
            c = line[j]
            if c == "#":
                break
            if c in PY_PREFIX and (j == 0 or not (line[j - 1].isalnum() or line[j - 1] == "_")):
                k = j
                while k < len(line) and k - j < 2 and line[k] in PY_PREFIX:
                    k += 1
                if k < len(line) and line[k] in "\"'":  # a string prefix (r, b, f, u, rb ...): not code by itself
                    j = k
                    continue
            if c not in "\"'":
                code, j = code or not c.isspace(), j + 1
                continue
            q = c * 3 if line.startswith(c * 3, j) else c
            k = j
            while k > 0 and line[k - 1] in PY_PREFIX:
                k -= 1
            first = res is None and len(q) == 3 and not line[:k].strip()
            res, code = (True, code) if first else (res, True)
            j = _close(line, j + len(q), q)
            if j < 0:
                if len(q) == 3:
                    self.quote, self.qdoc = q, first
                break
        return None if res is None else res and not code

    def step(self, line):
        self.n += 1
        s = line.strip()
        if self.py:
            pydoc = self._py(line)
            if pydoc is not None:
                return pydoc
        doc, j = self.clike and s.startswith("*"), 0
        if self.block and self.n - self.start > MAX_BLOCK:
            self.block = None
        if self.block:
            end = line.find(self.block)
            if end < 0:
                return True
            self.block, j, doc = None, end + len(self.block), True
        seen, code = self._scan(line, j)
        if (seen or doc) and not code:
            doc = True
        elif code and not (self.clike and s.startswith("*") and "*/" not in s):
            doc = False
        return doc


def _close(line, j, q):
    """Index just past the first unescaped q at or after j, or -1."""
    while j < len(line):
        if line[j] == "\\":
            j += 2
        elif line.startswith(q, j):
            return j + len(q)
        else:
            j += 1
    return -1
