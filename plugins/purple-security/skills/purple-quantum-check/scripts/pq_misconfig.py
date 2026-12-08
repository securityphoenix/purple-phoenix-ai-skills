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

GODEBUG_OFF = re.compile(r"(?i)\bGODEBUG\b.*?\b(?:tlsmlkem|tlskyber)=0(?!\d)")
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

# Pre-standard draft names. Checked on every line, not only group lists.
DRAFT_NAME = re.compile(r"(?i)\b\w*kyber\w*\b|\bdilithium[235]\b")
# TLS server certificate directives (value = path) and ML-DSA key generation.
CERT_PATH = [
    re.compile(r"^\s*(?:ssl_certificate|SSLCertificateFile|tls_certificate)\s+(\S+)"),
    re.compile(r"\bcrt\s+(\S+)"),
]
MLDSA_PATH = re.compile(r"(?i)mldsa|ml-dsa|dilithium")
MLDSA_GEN = re.compile(r"(?i)\bopenssl\s+req\b.*-newkey\s+(?:ML-DSA|mldsa)")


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
    if kind == "pure-mlkem":
        msg = "Pure ML-KEM with no classical half. Most clients do not offer it."
        if any(t.upper().replace("-", "") == "MLKEM1024" for t in tokens):
            msg += " Exception: CNSA 2.0 systems may require pure ML-KEM-1024."
        return [finding("PQ-MLKEM-ALONE", "pq-config", "medium", rel, n, match, msg,
                        "Use the hybrid X25519MLKEM768 (or SecP384r1MLKEM1024).")]
    if kind == "hybrid-later":
        return [finding("PQ-HYBRID-NOT-FIRST", "pq-config", "low", rel, n, match,
                        "A classical group comes before the hybrid. With server preference on, the server picks the classical group.",
                        "Move X25519MLKEM768 to the front of the list.")]
    return []  # "draft" is reported by the per-line PQ-DRAFT-NAME rule only


def _tls_off(line):
    m = TLS_LIST.match(line)
    if m:
        v = m.group(1)
        return "TLSv1.2" in v and "TLSv1.3" not in v and "$" not in v
    return any(rx.search(line) for rx in TLS_MAX)


def _switches(rel, n, line):
    out = []
    if GODEBUG_OFF.search(line):
        out.append(finding("PQ-MLKEM-DISABLED", "pq-disabled", "high", rel, n, line.strip(),
                           "GODEBUG turns off hybrid post-quantum key exchange in Go.",
                           "Remove tlsmlkem=0 / tlskyber=0. Go 1.24+ offers X25519MLKEM768 by default."))
    if _tls_off(line):
        out.append(finding("PQ-TLS13-OFF", "pq-disabled", "medium", rel, n, line.strip(),
                           "TLS 1.3 is off or capped. Hybrid post-quantum key exchange needs TLS 1.3.",
                           "Allow TLS 1.3 (keep TLS 1.2 as fallback if clients need it)."))
    return out


def _wrong(rel, n, line):
    out = []
    m = None if GODEBUG_OFF.search(line) else DRAFT_NAME.search(line)  # tlskyber=0 is a Go switch
    if m:
        out.append(finding("PQ-DRAFT-NAME", "pq-draft", "high", rel, n, line.strip(),
                           "Pre-standard Kyber/Dilithium draft name. Current clients no longer negotiate it (Chrome removed it in version 131).",
                           "Use X25519MLKEM768 for key exchange; ML-DSA for signatures."))
    hit = MLDSA_GEN.search(line)
    if not hit:
        for rx in CERT_PATH:
            c = rx.search(line)
            if c and MLDSA_PATH.search(c.group(1)):
                hit = c
                break
    if hit:
        out.append(finding("PQ-MLDSA-PUBLIC", "pq-config", "medium", rel, n, line.strip(),
                           "ML-DSA certificate for TLS. Browsers do not trust ML-DSA chains for public TLS yet.",
                           "Serve an ECDSA P-384 or RSA chain to public clients; keep ML-DSA for internal or pilot endpoints."))
    return out


def scan_text(rel, text):
    """Return (findings, owned_line_numbers) for one file."""
    out, owned = [], set()
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    for first, toks, cov in list_blocks(text):
        owned |= cov
        out.extend(_judge(rel, first, lines[first - 1].strip(), toks))
    for n, line in enumerate(lines, 1):
        if len(line) > 2000 or COMMENT.match(line):
            continue
        out.extend(_switches(rel, n, line))
        out.extend(_wrong(rel, n, line))
        if n in owned:
            continue
        toks = parse_groups(line, rel)
        if toks:
            owned.add(n)
            out.extend(_judge(rel, n, line.strip(), toks))
    return out, owned
