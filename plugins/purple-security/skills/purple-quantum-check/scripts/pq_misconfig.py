"""Find post-quantum TLS set the wrong way: explicit key-exchange group lists and similar.

Stdlib only. Used by pq_repo_audit.py. scan_text() returns (findings, owned_lines).
Owned lines are lines of a recognised group-list directive. The generic
P-256 and X25519 rules skip them, so a good hybrid list does not trip them.
"""
from __future__ import annotations

import os
import re

from pq_misconfig_doc import DocTracker, is_prose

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

GODEBUG_OFF = re.compile(r"(?i)\bGODEBUG\b.*?\b(?:tlsmlkem|tlskyber)=0(?!\d)")
MLKEM_OFF = re.compile(r"\btls(?:mlkem|kyber)=0(?!\d)")
GO_DIRECTIVE = re.compile(r"^\s*//go:debug\b.*\btls(?:mlkem|kyber)=0(?!\d)")
GODEBUG_BLOCK = re.compile(r"^\s*godebug\s*\(\s*$")
K8S_GODEBUG = re.compile(r"""^\s*(?:-\s+)?name:\s*["']?GODEBUG["']?\s*$""")
K8S_VALUE = re.compile(r"""^\s*value:\s*["']?[^"']*\btls(?:mlkem|kyber)=0(?!\d)""")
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

# Pre-standard draft names. HIGH only for a TLS group token (or a dilithium value) and in a parsed group list.
DRAFT_NAME = re.compile(r"(?i)\b(?:x25519|x448|secp\d+r1|p-?\d{3}|prime\d+v1)_?kyber\w*|\b\w*kyber\w*draft\w*|\bdilithium[235]\b")
KYBER_WORD = re.compile(r"(?i)\b\w*kyber\w*\b")  # a library, import or package name: info only
# TLS server certificate directives (value = path) and ML-DSA key generation.
CERT_PATH = [
    re.compile(r"^\s*(?:ssl_certificate|SSLCertificateFile|tls_certificate)\s+(\S+)"),
    re.compile(r"\bcrt\s+(\S+)"),
]
MLDSA_PATH = re.compile(r"(?i)mldsa|ml-dsa|dilithium")
MLDSA_GEN = re.compile(r"(?i)\bopenssl\s+req\b.*-newkey\s+(?:ML-DSA|mldsa)")


# Tier 3: runtimes that cannot negotiate the hybrid group. Versions are compared as integers.
GO_MIN = 24  # Go 1.24 offers X25519MLKEM768 by default
# Node: 22.20.0 is the first 22.x with OpenSSL 3.5; 23 never got it; 24.5.0 is the first 24.x with it.
NODE_MIN, NODE22_MIN_MINOR, NODE24_MIN_MINOR = 22, 20, 5
FIX_RT = "Go 1.24+, Node 22.20+ or 24.5+ (or 25+), OpenSSL 3.5+, Debian trixie."
GO_MOD = re.compile(r"^\s*go\s+1\.(\d+)")
FROM_GO = re.compile(r"(?i)^\s*FROM\s+(?:--\S+\s+)?golang:1\.(\d+)")
FROM_NODE = re.compile(r"(?i)^\s*FROM\s+(?:--\S+\s+)?node:v?(\d+)(?:\.(\d+))?")
NODE_FILE = re.compile(r"^\s*v?(\d+)(?:\.(\d+))?")
NODE_ENGINE = re.compile(r"""["']node["']\s*:\s*["'][^\d"']*(\d+)(?:\.(\d+))?""")
SSL_OLD = re.compile(r"(?i)\blibssl1\.1\b|\bopenssl@1\.1\b|\bopenssl-1\.1\b")
SSL_VER = re.compile(r"""\bOPENSSL_VERSION\b["']?\s*[= ]\s*["']?v?(\d+)\.(\d+)""")
FROM_ANY = re.compile(r"(?i)^\s*FROM\s+(?:--\S+\s+)?(?:docker\.io/library/)?(\S+)")
# Distro images whose system OpenSSL is older than 3.5 (names and versions as integers or codenames).
OLD_DISTRO = {"debian": {"bullseye", "bookworm", "11", "12"},
              "ubuntu": {"focal", "jammy", "noble", "20.04", "22.04", "24.04"}}
TAG_KEY = {"debian": re.compile(r"[a-z]+|\d+"), "ubuntu": re.compile(r"[a-z]+|\d+\.\d+")}
TLS_PKGS = {"nginx", "haproxy", "apache2", "lighttpd", "stunnel4", "openssl"}
PKG_MANAGERS = {"apt-get": "install", "apt": "install", "yum": "install", "dnf": "install", "microdnf": "install", "apk": "add"}
CMD_SPLIT = re.compile(r"&&|\|\||[;|]")

# Edge-to-origin TLS hop.
ORIGIN_POLICY = re.compile(r"""(?i)\borigin_?protocol_?policy["']?\s*[:=]\s*["']?https-only""")
TF_TG = re.compile(r"""\bresource\s+["']aws_a?lb_target_group["']""")
TF_HTTPS = re.compile(r"""^\s*protocol\s*=\s*["']HTTPS["']""")
CFN_TG = re.compile(r"AWS::ElasticLoadBalancingV2::TargetGroup")
CFN_TYPE = re.compile(r"""^\s*["']?Type["']?\s*:""")
CFN_HTTPS = re.compile(r"""^\s*["']?Protocol["']?\s*:\s*["']?HTTPS\b""")

# Tier 4: "quantum-safe" said about classical crypto. Runs on comments and .md files too.
CLAIM = re.compile(r"(?i)quantum[- ]?(?:safe|resistant|proof|secure)")
CLASSICAL = re.compile(r"(?i)\b(?:Ed25519|Ed448|RSA|ECDSA|P-(?:256|384|521)|secp\d+r1|X25519(?!MLKEM))")
PQ_TERM = re.compile(r"(?i)ml-?kem|ml-?dsa|slh-?dsa|\bhybrid\b")
CLAUSE_END = re.compile(r"[.;!?]+(?:\s+|$)")  # only before white space, so P-384, TLSv1.2 stay whole
NEGATION = re.compile(r"(?i)\b(?:not|never|no)\b|n't")


def split_lines(text):
    """The one way to split a file into lines. Line numbers and owned lines must agree everywhere."""
    return text.replace("\r\n", "\n").replace("\r", "\n").split("\n")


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
    return [_draft(rel, n, match)] if kind == "draft" else []  # a Kyber group in a parsed list


def _draft(rel, n, match):
    return finding("PQ-DRAFT-NAME", "pq-draft", "high", rel, n, match,
                   "Pre-standard Kyber/Dilithium draft name. Current clients no longer negotiate it (Chrome removed it in version 131).",
                   "Use X25519MLKEM768 for key exchange; ML-DSA for signatures.")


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
    if not GODEBUG_OFF.search(line):  # tlskyber=0 is a Go switch
        if DRAFT_NAME.search(line):
            out.append(_draft(rel, n, line.strip()))
        elif KYBER_WORD.search(line):
            out.append(finding("PQ-DRAFT-NAME", "pq-draft", "info", rel, n, line.strip(),
                               "Library, import or package name with Kyber in it. Check that it is not a draft TLS group.",
                               "If it sets a TLS group, use X25519MLKEM768. A KEM library for your own protocol is fine."))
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


def _claim(rel, n, line):
    for seg in CLAUSE_END.split(line):  # judge each sentence alone, so "Not all ..." elsewhere cannot hide a claim
        if CLAIM.search(seg) and CLASSICAL.search(seg) and not PQ_TERM.search(seg) and not NEGATION.search(seg):
            return [finding("PQ-FALSE-CLAIM", "pq-claim", "low", rel, n, line.strip(),
                            "Claim calls classical crypto quantum-safe. Ed25519, RSA and ECDSA are not post-quantum; AES-256 is fine but does not protect the key exchange.",
                            "Name the post-quantum part (X25519MLKEM768, ML-DSA) or remove the claim.")]
    return []


def _runtime_msg(what, tail="It cannot negotiate X25519MLKEM768."):
    return what + ". " + tail


def _old(rel, n, line, what):
    return finding("PQ-RUNTIME-OLD", "pq-runtime", "medium", rel, n, line.strip(),
                   _runtime_msg(what),
                   FIX_RT)


def _node_old(major, minor):
    if major == 22:
        return minor is not None and minor < NODE22_MIN_MINOR
    if major == 24:
        return minor is not None and minor < NODE24_MIN_MINOR
    return major < NODE_MIN or major == 23


def _runtime_line(rel, n, line):
    base = os.path.basename(rel)
    out = []
    if base == "go.mod":
        m = GO_MOD.match(line)
        if m and int(m.group(1)) < GO_MIN:
            out.append(_old(rel, n, line, "Go 1.%s in go.mod" % m.group(1)))
        return out
    m = FROM_GO.match(line)
    if m and int(m.group(1)) < GO_MIN:
        out.append(_old(rel, n, line, "Go 1.%s image" % m.group(1)))
    m = FROM_NODE.match(line) or (NODE_ENGINE.search(line) if base == "package.json" else None) \
        or (NODE_FILE.match(line) if base in (".nvmrc", ".node-version") else None)
    if m:
        minor = int(m.group(2)) if m.group(2) else None
        if _node_old(int(m.group(1)), minor):
            out.append(_old(rel, n, line, "Node %s%s" % (m.group(1), "." + m.group(2) if m.group(2) else "")))
    pin = SSL_OLD.search(line)
    v = SSL_VER.search(line)
    if pin or (v and (int(v.group(1)), int(v.group(2))) < (3, 5)):
        out.append(_old(rel, n, line, "OpenSSL older than 3.5 pinned (%s)" % (pin.group(0) if pin else v.group(1) + "." + v.group(2))))
    return out


def _distro_lead(rel, lines):
    """Low lead: final image stage is a distro with OpenSSL < 3.5 and installs a TLS server."""
    last = None
    for i, line in enumerate(lines):
        if not COMMENT.match(line) and FROM_ANY.match(line):
            last = i
    if last is None:
        return []
    img = FROM_ANY.match(lines[last]).group(1).lower()
    name, _, tag = img.partition(":")
    if name not in OLD_DISTRO:
        return []
    tag = tag.replace("-slim", "")
    key = TAG_KEY[name].match(tag)
    if not key or key.group(0) not in OLD_DISTRO[name]:
        return []
    if any(_installs_tls(cmd) for cmd in _logical(lines[last + 1:])):
        return [finding("PQ-RUNTIME-OLD", "pq-runtime", "low", rel, last + 1, lines[last].strip(),
                        _runtime_msg("Image %s installs a TLS server" % img, "The system OpenSSL in this image is older than 3.5."),
                        FIX_RT)]
    return []


def _logical(lines):
    """Join Dockerfile lines that end in a backslash. Comment lines are dropped."""
    buf = ""
    for line in lines:
        if COMMENT.match(line):
            continue
        buf += " " + line.rstrip()
        if buf.endswith("\\"):
            buf = buf[:-1]
            continue
        yield buf
        buf = ""
    if buf:
        yield buf


def _installs_tls(cmd):
    """True when a package manager install/add among the commands names a TLS server as a whole word."""
    for seg in CMD_SPLIT.split(cmd):
        toks = seg.split()
        for i, t in enumerate(toks):
            verb = PKG_MANAGERS.get(t)
            if verb and verb in toks[i + 1:]:
                args = toks[toks.index(verb, i + 1) + 1:]
                if any(a.split("=")[0] in TLS_PKGS for a in args if not a.startswith("-")):
                    return True
    return False


def _origin_leg(rel, lines):
    """One info finding per file when it shows an edge-to-origin HTTPS hop."""
    depth, cfn_at = 0, -1000  # depth > 0: inside an aws_lb_target_group block
    for n, line in enumerate(lines, 1):
        if len(line) > 2000 or COMMENT.match(line):
            continue
        hit = ORIGIN_POLICY.search(line)
        if TF_TG.search(line):
            depth = 1
        elif depth:
            if depth == 1 and TF_HTTPS.match(line):  # own protocol only, not a nested health_check
                hit = True
            depth += line.count("{") - line.count("}")
            depth = max(depth, 0)
        if CFN_TG.search(line):
            cfn_at = n
        elif CFN_TYPE.match(line):
            cfn_at = -1000  # another resource starts: close the window
        elif n - cfn_at <= 40 and CFN_HTTPS.match(line):
            hit = True
        if hit:
            return [finding("PQ-ORIGIN-LEG", "edge", "info", rel, n, line.strip(),
                            "Edge-to-origin TLS hop found. It is a separate connection with its own key exchange.",
                            "Probe the origin host directly, or check the edge's origin TLS settings.")]
    return []


def _is_dockerfile(base):
    return base == "Dockerfile" or base.startswith("Dockerfile.") or base.endswith(".Dockerfile")


def _go_debug(rel, n, line, st):
    """Go switches that are not a GODEBUG env line: //go:debug, go.mod godebug block, k8s name/value pair."""
    hit = False
    if GO_DIRECTIVE.match(line):
        hit = True
    elif os.path.basename(rel) == "go.mod":
        if GODEBUG_BLOCK.match(line):
            st["block"] = True
        elif st.get("block") and line.strip().startswith(")"):
            st["block"] = False
        elif st.get("block") and MLKEM_OFF.search(line):
            hit = True
    elif st.get("k8s") and K8S_VALUE.match(line):
        hit = True
    st["k8s"] = bool(K8S_GODEBUG.match(line))
    if hit:
        return [finding("PQ-MLKEM-DISABLED", "pq-disabled", "high", rel, n, line.strip(),
                        "Go setting turns off hybrid post-quantum key exchange.",
                        "Remove tlsmlkem=0 / tlskyber=0. Go 1.24+ offers X25519MLKEM768 by default.")]
    return []


def _one_draft_per_line(found):
    """Keep one PQ-DRAFT-NAME per line, the highest severity first."""
    best = {}
    for f in found:
        if f["rule"] == "PQ-DRAFT-NAME" and (f["file"], f["line"]) not in best:
            best[(f["file"], f["line"])] = f
        elif f["rule"] == "PQ-DRAFT-NAME" and f["severity"] == "high":
            best[(f["file"], f["line"])] = f
    return [f for f in found if f["rule"] != "PQ-DRAFT-NAME" or best[(f["file"], f["line"])] is f]


def scan_text(rel, text):
    """Return (findings, owned_line_numbers) for one file."""
    out, owned = [], set()
    lines = split_lines(text)
    prose = is_prose(rel)  # prose: claim and group-list rules only
    st, docs = {}, DocTracker(rel, lines)
    for first, toks, cov in list_blocks(text):
        owned |= cov
        out.extend(_judge(rel, first, lines[first - 1].strip(), toks))
    for n, line in enumerate(lines, 1):
        if len(line) > 2000:
            continue
        out.extend(_claim(rel, n, line))
        is_doc = docs.step(line)
        if not prose:
            out.extend(_go_debug(rel, n, line, st))
        if COMMENT.match(line):
            continue
        if not prose:
            hits = _switches(rel, n, line) + _wrong(rel, n, line)  # a doc comment never gives HIGH
            out.extend([f for f in hits if not (is_doc and f["severity"] == "high")] + _runtime_line(rel, n, line))
        if n in owned:
            continue
        toks = parse_groups(line, rel)
        if toks:
            owned.add(n)
            out.extend(_judge(rel, n, line.strip(), toks))
    if not prose:
        if _is_dockerfile(os.path.basename(rel)):
            out.extend(_distro_lead(rel, lines))
        out.extend(_origin_leg(rel, lines))
    return _one_draft_per_line(out), owned
