"""Find post-quantum TLS set the wrong way: explicit key-exchange group lists and similar.

Stdlib only. Used by pq_repo_audit.py. scan_text() returns (findings, owned_lines).
Owned lines are lines of a recognised group-list directive. The generic
P-256 and X25519 rules skip them, so a good hybrid list does not trip them.
"""
from __future__ import annotations

import os
import re

COMMENT = re.compile(r"^\s*(?:#|//|;)")
SPLIT = re.compile(r"""[:,\s'"\[\]{}]+""")
CURVE_ALIAS = {"curvep256": "P-256", "curvep384": "P-384", "curvep521": "P-521"}
HYBRID_PREFIX = ("X25519", "SECP256R1", "SECP384R1")
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]*")
PURE_MLKEM = re.compile(r"(?i)ml-?kem-?(?:512|768|1024)")

# (regex, group index of the value). Applied to one line.
SINGLE = [
    re.compile(r"^\s*ssl_ecdh_curve\s+([^;]+);"),
    re.compile(r"^\s*(?:Groups|Curves|DefaultGroups)\s*=\s*(.+)$"),
    re.compile(r"""\becdhCurve\s*:\s*['"]([^'"]*)['"]"""),
    re.compile(r"""\bset_ecdh_curve\(\s*['"]([^'"]*)['"]"""),
    re.compile(r"^\s*jdk\.tls\.namedGroups\s*=\s*(.+)$"),
    re.compile(r"^\s*ssl-default-(?:bind|server)-curves\s+(\S+)"),
    re.compile(r"^\s*bind\s.*\bcurves\s+(\S+)"),
    re.compile(r"""\b(?:ecdh_curves|ecdhCurves|curvePreferences)\b["']?\s*[:=]?\s*\[([^\]]*)\]"""),
]
CADDY = re.compile(r"^\s*curves\s+(.+)$")
GO_BLOCK = re.compile(r"\bCurvePreferences\s*[:=]+\s*\[\]\s*tls\.CurveID\s*\{")
YAML_KEY = re.compile(r"^(\s*)(?:ecdhCurves|ecdh_curves|curvePreferences)\s*:\s*(?:#.*)?$")
YAML_ITEM = re.compile(r"^(\s*)-\s+(.*)$")


def finding(rule, category, severity, rel, line, match, message, fix):
    return {"rule": rule, "severity": severity, "category": category, "file": rel,
            "line": line, "match": match[:160], "message": message, "fix": fix}


def _tokens(raw):
    """Split a group-list value into names. Return None when the value is unknown."""
    low = raw.strip().lower()
    if low in ("auto", "default") or "$" in raw or "{{" in raw or "%{" in raw:
        return None
    out = []
    for t in SPLIT.split(raw):
        if not t:
            continue
        if t.lower().startswith("tls."):
            t = t[4:]
        if t.startswith("-"):  # OpenSSL: removed from the list
            continue
        t = t.lstrip("*?+")  # OpenSSL: key-share and tuple markers
        if not t:
            continue
        if not NAME.fullmatch(t):  # a call, a variable spread or other code: not a literal list
            return None
        out.append(CURVE_ALIAS.get(t.lower(), t))
    return out or None


def parse_groups(line, rel=""):
    """Tokens of a single-line group directive, or None if the line is not one or its value is unknown."""
    line = line.rstrip("\r\n")
    if COMMENT.match(line):
        return None
    pats = list(SINGLE)
    if os.path.basename(rel) == "Caddyfile":
        pats.append(CADDY)
    for rx in pats:
        m = rx.search(line)
        if m:
            return _tokens(m.group(1))
    return None


def _go_block(lines, i):
    """Collect the tokens of a Go CurvePreferences literal that starts on line index i."""
    m = GO_BLOCK.search(lines[i])
    depth, parts, j, text = 1, [], i, lines[i][m.end():]
    while True:
        buf = text.split("//")[0]
        for k, ch in enumerate(buf):
            depth += (ch == "{") - (ch == "}")
            if depth == 0:
                parts.append(buf[:k])
                return j, " ".join(parts)
        parts.append(buf)
        j += 1
        if j >= len(lines):
            return j - 1, " ".join(parts)  # unclosed: stop at end of file
        text = lines[j]


def list_blocks(text):
    """Multi-line lists: (first_line, tokens or None when unknown, covered_lines), 1-based."""
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    out, i = [], 0
    while i < len(lines):
        line = lines[i]
        if len(line) > 2000 or COMMENT.match(line):
            i += 1
            continue
        end, raw = None, None
        if GO_BLOCK.search(line):
            end, raw = _go_block(lines, i)
        else:
            m = YAML_KEY.match(line)
            if m:
                base, items, j = len(m.group(1)), [], i + 1
                while j < len(lines):
                    nxt = lines[j]
                    if not nxt.strip() or COMMENT.match(nxt):
                        j += 1
                        continue
                    it = YAML_ITEM.match(nxt)
                    if not it or len(it.group(1)) <= base:
                        break
                    items.append(it.group(2).split(" #")[0])
                    end, j = j, j + 1
                raw = " ".join(items) if items else None
        if raw is not None and end is not None:
            toks = _tokens(raw)
            if toks is not None or raw.strip():  # unknown lists are still owned
                out.append((i + 1, toks, set(range(i + 1, end + 2))))
            i = end + 1
        else:
            i += 1
    return out


def classify(tokens):
    """hybrid-first, hybrid-later, pure-mlkem, draft or classical."""
    up = [t.upper() for t in tokens]
    if any("KYBER" in t for t in up):
        return "draft"
    hyb = [("MLKEM" in t and t.startswith(HYBRID_PREFIX)) for t in up]
    if hyb and hyb[0]:
        return "hybrid-first"
    if any(hyb):
        return "hybrid-later"
    if any(PURE_MLKEM.fullmatch(t) for t in tokens):
        return "pure-mlkem"
    return "classical"


def _judge(rel, n, match, tokens):
    if not tokens:
        return []
    kind = classify(tokens)
    if kind == "classical":
        return [finding("PQ-GROUPS-NO-HYBRID", "pq-disabled", "medium", rel, n, match,
                        "Explicit key-exchange group list with no hybrid post-quantum group. It replaces the library default.",
                        "Put X25519MLKEM768 first in the list, keep the classical groups after it.")]
    return []


def scan_text(rel, text):
    """Return (findings, owned_line_numbers) for one file."""
    out, owned = [], set()
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    for first, toks, cov in list_blocks(text):
        owned |= cov
        out.extend(_judge(rel, first, lines[first - 1].strip(), toks))
    for n, line in enumerate(lines, 1):
        if n in owned or len(line) > 2000:
            continue
        toks = parse_groups(line, rel)
        if toks:
            owned.add(n)
            out.extend(_judge(rel, n, line.strip(), toks))
    return out, owned
