"""Group-list and protocol-list parsers for pq_misconfig.py. Stdlib only.

parse_groups(line, rel): tokens of a one-line group directive. list_blocks(text): multi-line
lists (Go, YAML). classify(tokens): hybrid-first, hybrid-later, pure-mlkem, draft or classical.
_tls_off(line): TLS 1.3 is off or capped on this line.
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
# A value only counts as a group list when one token is a known group name.
KNOWN_GROUP = re.compile(r"(?i)x25519|x448|p-?(?:256|384|521)$|secp\d|sect\d|prime\d+v1|ffdhe|brainpool|curvesm2|mlkem|ml-kem|kyber")

# (regex, group index of the value). Applied to one line.
SINGLE = [
    re.compile(r"^\s*ssl_ecdh_curve\s+([^;]+);"),
    re.compile(r"^\s*(?:Groups|Curves|DefaultGroups)\s*=\s*(.+)$"),
    re.compile(r"""\becdhCurve\s*:\s*['"]([^'"]*)['"]"""),
    re.compile(r"""\bset_ecdh_curve\(\s*['"]([^'"]*)['"]"""),
    re.compile(r"^\s*jdk\.tls\.namedGroups\s*=\s*(.+)$"),
    re.compile(r"""(?:^|[\s"'=>])-Djdk\.tls\.namedGroups=["']?([^\s"'<]+)"""),
    re.compile(r"""\bSystem\.setProperty\(\s*["']jdk\.tls\.namedGroups["']\s*,\s*["']([^"']*)["']"""),
    re.compile(r"^\s*ssl-default-(?:bind|server)-curves\s+(\S+)"),
    re.compile(r"^\s*bind\s.*\bcurves\s+(\S+)"),
    re.compile(r"""\b(?:ecdh_curves|ecdhCurves|curvePreferences)\b["']?\s*[:=]?\s*\[([^\]]*)\]"""),
]
CADDY = re.compile(r"^\s*curves\s+(.+)$")
GO_BLOCK = re.compile(r"\bCurvePreferences\s*[:=]+\s*\[\]\s*tls\.CurveID\s*\{")
YAML_KEY = re.compile(r"^(\s*)(?:ecdhCurves|ecdh_curves|curvePreferences)\s*:\s*(?:#.*)?$")
YAML_ITEM = re.compile(r"^(\s*)-\s+(.*)$")
TRAIL_COMMENT = re.compile(r"\s#.*$")  # `# ...` after white space ends a value (so `$#` stays in it)

# Max version below TLS 1.3 (one regex per supported config form).
TLS_MAX = [
    re.compile(r"\bMaxVersion\s*:\s*tls\.VersionTLS1[012](?![\w.])"),
    re.compile(r"""\bmaxVersion\s*:\s*['"]TLSv1(?:\.[012])?['"]"""),
    re.compile(r"\bmaximum_version\s*=\s*ssl\.TLSVersion\.TLSv1(?:_[12])?(?![\w.])"),
    re.compile(r"\bssl-max-ver\s+TLSv1(?:\.[012])?(?![\w.])"),
    re.compile(r"(?i)\btlsMaxProtocolVersion\s*:\s*TLSV1(?:_[012])?(?![\w.])"),
    re.compile(r"(?i)\btls_maximum_protocol_version\s*:\s*TLSv1(?:_[012])?(?![\w.])"),
    re.compile(r"""\btls_1_3\s*=\s*['"]off['"]"""),
    re.compile(r"--tls-max-v1\.[012](?![\w.])"),
]
# nginx and Apache protocol lists: bad when TLS 1.2 is there and TLS 1.3 is not.
TLS_LIST = re.compile(r"(?i)^\s*(?:ssl_protocols|SSLProtocol)\s+(.+)$")
ALL_TLS = {"sslv3", "tlsv1", "tlsv1.1", "tlsv1.2", "tlsv1.3"}  # Apache `all` (httpd 2.4.36+ with OpenSSL 1.1.1+)


def split_lines(text):
    """The one way to split a file into lines. Line numbers and owned lines must agree everywhere."""
    return text.replace("\r\n", "\n").replace("\r", "\n").split("\n")


def _tokens(raw):
    """Split a group-list value into names. Return None when the value is unknown."""
    raw = TRAIL_COMMENT.sub("", raw)
    low = raw.strip().lower()
    if low in ("auto", "default") or "$" in raw or "{{" in raw or "%{" in raw:
        return None
    out = []
    for t in SPLIT.split(raw):
        if not t:
            continue
        if t.lower().startswith("tls."):
            t = t[4:]
        if t.startswith("-"):  # OpenSSL: removed from the list so far; a later entry adds it again
            gone = t.lstrip("-*?+").lower()
            out = [o for o in out if o.lower() != CURVE_ALIAS.get(gone, gone).lower()]
            continue
        t = t.lstrip("*?+")  # OpenSSL: key-share and tuple markers
        if not t:
            continue
        if not NAME.fullmatch(t) or t.lower() == "default":  # code, or OpenSSL's built-in list: unknown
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
            toks = _tokens(m.group(1))
            return toks if toks and any(KNOWN_GROUP.match(t) for t in toks) else None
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
    lines = split_lines(text)
    out, i = [], 0
    while i < len(lines):
        line = lines[i]
        if len(line) > 2000 or COMMENT.match(line):
            i += 1
            continue
        end, raw = None, None
        go = bool(GO_BLOCK.search(line))
        if go:
            end, raw = _go_block(lines, i)
        else:
            m = YAML_KEY.match(line)
            if m:
                base, items, j, flat = len(m.group(1)), [], i + 1, None
                while j < len(lines):
                    nxt = lines[j]
                    if not nxt.strip() or COMMENT.match(nxt):
                        j += 1
                        continue
                    it = YAML_ITEM.match(nxt)
                    # YAML allows `- item` at the key's own indent; then every item must sit there
                    if not it or len(it.group(1)) < base or (flat is not None and flat != (len(it.group(1)) == base)):
                        break
                    flat = len(it.group(1)) == base
                    items.append(it.group(2).split(" #")[0])
                    end, j = j, j + 1
                raw = " ".join(items) if items else None
        if raw is not None and end is not None:
            toks = _tokens(raw)
            # an unknown Go list (e.g. tls.CurveID(0x11ec)) is still owned; an unknown YAML list is not,
            # so its literal items still meet the generic rules, as a one-line list does
            if toks is not None or (go and raw.strip()):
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


def _tls_off(line):
    m = TLS_LIST.match(line)
    if m:
        v = TRAIL_COMMENT.sub("", m.group(1).split(";")[0]).lower()
        if "$" in v:
            return False
        on = set()
        for t in v.split():  # in order: `all`, `+x` add, `-x` remove, a bare name adds
            names = ALL_TLS if t.lstrip("+-") == "all" else {t.lstrip("+-")}
            on = on - names if t.startswith("-") else on | names
        return "tlsv1.2" in on and "tlsv1.3" not in on
    return any(rx.search(line) for rx in TLS_MAX)
