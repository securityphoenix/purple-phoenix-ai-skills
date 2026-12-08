#!/usr/bin/env python3
"""Audit a repo for deprecated / at-risk cryptography (P-256 deadline, RSA, EdDSA, old TLS).

Stdlib only. Usage: pq_repo_audit.py [PATH] [--json] [--fail-on LEVEL] [--exclude DIR ...]
Exit code 1 if any finding is at or above --fail-on (default: high), so it can gate CI.
Matched secret values are never printed: a private-key finding reports file:line only.
"""
import argparse, json, os, re, shutil, subprocess, sys

sys.dont_write_bytecode = True  # a CI gate must not write into the audited tree
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import pq_misconfig

SEV = {"info": 0, "low": 1, "medium": 2, "high": 3, "deadline": 4, "critical": 5}
# category -> rotation order from the Phoenix post (1 = rotate first)
ORDER = {"leaked-key": 1, "p256-chain": 2, "p256-leaf": 3, "signing": 4, "es256-jwt": 5,
         "ssh": 6, "tls-legacy": 7, "rsa": 8, "eddsa": 9, "p256-use": 3, "protocol-bound": 10, "no-hybrid": 11, "edge": 12,
         "pq-disabled": 7, "pq-draft": 7, "pq-config": 8, "pq-runtime": 10, "pq-claim": 12}
# purple-quantum-check: skip this skill itself when it is installed into the audited project
SKIP_DIRS = {".git", "node_modules", "vendor", "dist", "build", ".venv", "venv", "__pycache__", ".next", "target", "purple-quantum-check"}
SKIP_FILES = {"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "Cargo.lock", "go.sum"}
MAX_BYTES = 1_000_000
PEM = "-----" + "BEGIN "  # built in pieces so this file never looks like a committed key

RULES = [  # (id, category, severity, regex, message, fix)
    ("PQ-KEY-LEAK", "leaked-key", "critical", PEM + r"(?:EC |RSA |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY",
     "Private key committed to the repo.", "Treat as an incident: revoke, issue a new key into a vault, purge history."),
    ("PQ-P256-NAME", "p256-use", "medium",
     r"\b(?:secp256r1|prime256v1|nistp256|ecdsa[-_]p256|P-?256|SECP256R1)\b|elliptic\.P256|ECDSA_P256",
     "P-256 referenced. As a CA key in a public chain it is distrusted by Chrome/Edge on 15 March 2027.",
     "Chain: re-issue from a P-384 or RSA CA. Key exchange: use hybrid X25519MLKEM768. Leaf: P-384 at next renewal."),
    ("PQ-ES256", "es256-jwt", "medium", r"\bES256\b",
     "JWT/token signed with ES256 (ECDSA P-256).", "Plan a tested rollover to ES384 or an RSA alg; publish new key in the JWKS beside the old one."),
    ("PQ-ED25519", "eddsa", "low", r"\b(?:Ed25519|ed25519|Ed448|X448)\b",
     "EdDSA / X448 is classical. NSA flags it for attention; this is not a published break.",
     "No new long-lived dependencies where an alternative exists. Do not disable live SSH or verification."),
    ("PQ-X25519-ALONE", "no-hybrid", "low", r"\bX25519\b(?!MLKEM)(?!.*MLKEM)",
     "Standalone X25519 key exchange (classical).", "Offer X25519MLKEM768 first, keep X25519 as fallback."),
    ("PQ-RSA-2048", "rsa", "low",
     r"\brsa[:_ -]?2048\b|modulusLength\s*[:=]\s*2048|key_?size\s*[:=]\s*2048|\bRSA-2048\b|genrsa[^\n]*\b2048\b|-b\s+2048\b",
     "RSA-2048: no public break, but deprecated after 2030 and disallowed after 2035 (NIST).",
     "Use RSA-3072 for new roots; keep 2048 only where legacy clients force it. Do not panic-rotate."),
    ("PQ-RSA-1024", "rsa", "high", r"\brsa[:_ -]?1024\b|modulusLength\s*[:=]\s*1024|key_?size\s*[:=]\s*1024",
     "RSA-1024 is too small.", "Replace with RSA-3072 or ECDSA P-384."),
    ("PQ-TLS-OLD", "tls-legacy", "high",
     r"ssl_protocols[^;\n]*\bTLSv1(?:\.1)?(?=[\s;])|minVersion\s*[:=]\s*['\"]TLSv1(?:\.1)?['\"]|\bTLS_?1_?[01]\b|min_tls_version\s*[:=]\s*['\"]?1\.[01]|\bSSLv[23]\b|MinTLSVersion\W+1\.[01]",
     "TLS 1.0/1.1 or SSL enabled. Deprecated by RFC 8996.", "Allow TLS 1.2 and 1.3 only. TLS 1.3 is required for hybrid PQ key exchange."),
    ("PQ-LEGACY-CIPHER", "tls-legacy", "high", r"\b(?:3DES|DES-CBC3|RC4|kRSA)\b|\bAES(?:128|256)-SHA\b",
     "Legacy or static-RSA cipher suite (no forward secrecy / Sweet32).", "Remove; prefer AEAD (GCM/ChaCha20) with ECDHE."),
    ("PQ-PROTO-CURVE", "protocol-bound", "info", r"\b(?:secp256k1|brainpool\w*|bls12-?381)\b",
     "Protocol-bound curve.", "Ask the protocol owner for a migration plan."),
    ("PQ-SSH-KEY", "ssh", "low", r"\bssh-ed25519\b|\becdsa-sha2-nistp256\b|ssh-keygen\s+-t\s+(?:ed25519|ecdsa)",
     "Classical SSH key type.", "Stage host keys and user keys separately; never ask users to click through host-key warnings."),
    ("PQ-ACM-P256", "p256-leaf", "medium", r"\bEC_prime256v1\b",
     "AWS ACM certificate requested with an ECDSA P-256 key (EC_prime256v1).",
     "Request EC_secp384r1 or RSA_2048 at next renewal; run the live probe to check the issuing chain."),
]

# --- Infrastructure as code: AWS TLS security policies (Terraform, CloudFormation, CDK output) ---
# Policy facts from the AWS docs (ELB, CloudFront, API Gateway security policy tables, Dec 2026).
ELB_POLICY = re.compile(r"\bELBSecurityPolicy-[A-Za-z0-9-]*[A-Za-z0-9]")
ELB_OLD = re.compile(r"-(?:2016-08|2015-0[35])$|-TLS-1-[01]-|-TLS13-1-[01]-|-FS-2018-06$|-FS-1-1-")
CF_POLICY = re.compile(r"(?:minimum_protocol_version|MinimumProtocolVersion)\W+(SSLv3|TLSv1(?:\.[123])?(?:_\d{4})?)")
CF_OLD = {"SSLv3", "TLSv1", "TLSv1_2016", "TLSv1.1_2016"}
CF_PQ_READY = {"TLSv1.2_2021", "TLSv1.3_2025"}
APIGW_POLICY = re.compile(r"(?:security_policy|SecurityPolicy)\W+(TLS_1_[02]|SecurityPolicy_[A-Za-z0-9_]+)")
TF_LISTENER = re.compile(r'resource\s+"aws_(?:lb|alb)_listener"\s+"[^"]+"\s*\{')
CFN_LISTENER = "AWS::ElasticLoadBalancingV2::Listener"
GOOD_ELB = "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09"
TLS_POLICY_FIX = {
    "elb": f"Use {GOOD_ELB} (the AWS recommended hybrid post-quantum policy), or a -FIPS-PQ- policy for FIPS.",
    "cf": "Use TLSv1.2_2021 or TLSv1.3_2025 (AWS calls both post-quantum-ready).",
    "apigw": "Use an enhanced policy with PQ in the name, e.g. SecurityPolicy_TLS13_1_2_PQ_2025_09.",
}


def _f(rule, cat, sev, rel, n, match, msg, fix):
    return {"rule": rule, "severity": sev, "category": cat, "file": rel, "line": n, "match": match[:160], "message": msg, "fix": fix}


def iac_policy_findings(rel, n, line):
    """Classify every AWS TLS security policy named on one line."""
    out = []
    for m in ELB_POLICY.finditer(line):
        p, pq = m.group(0), ("-PQ-" in m.group(0) or "CNSA2" in m.group(0))
        if ELB_OLD.search(p):
            out.append(_f("PQ-TLS-OLD", "tls-legacy", "high", rel, n, p, f"ELB policy {p} allows TLS 1.0 or 1.1.", TLS_POLICY_FIX["elb"]))
        elif not pq:
            out.append(_f("PQ-IAC-NO-PQ", "no-hybrid", "low", rel, n, p, f"ELB policy {p} has no hybrid post-quantum key exchange.", TLS_POLICY_FIX["elb"]))
        else:
            out.append(_f("PQ-IAC-PQ-POLICY", "edge", "info", rel, n, p, f"ELB policy {p} offers hybrid post-quantum key exchange.", "None. Confirm with the live probe."))
    for m in CF_POLICY.finditer(line):
        v = m.group(1)
        if v in CF_OLD:
            out.append(_f("PQ-TLS-OLD", "tls-legacy", "high", rel, n, v, f"CloudFront policy {v} allows TLS 1.0 or 1.1.", TLS_POLICY_FIX["cf"]))
        elif v in CF_PQ_READY:
            out.append(_f("PQ-IAC-PQ-POLICY", "edge", "info", rel, n, v, f"CloudFront policy {v} is post-quantum-ready (AWS).", "None. Confirm with the live probe."))
        else:
            out.append(_f("PQ-IAC-NO-PQ", "no-hybrid", "low", rel, n, v, f"CloudFront policy {v} is older than the AWS recommended TLSv1.2_2021.", TLS_POLICY_FIX["cf"]))
    for m in APIGW_POLICY.finditer(line):
        v = m.group(1)
        if v == "TLS_1_0":
            out.append(_f("PQ-TLS-OLD", "tls-legacy", "high", rel, n, v, "API Gateway policy TLS_1_0 allows TLS 1.0 and 1.1.", TLS_POLICY_FIX["apigw"]))
        elif "_PQ_" in v:
            out.append(_f("PQ-IAC-PQ-POLICY", "edge", "info", rel, n, v, f"API Gateway policy {v} offers hybrid post-quantum key exchange.", "None. Confirm with the live probe."))
        else:
            out.append(_f("PQ-IAC-NO-PQ", "no-hybrid", "low", rel, n, v, f"API Gateway policy {v} has no hybrid post-quantum key exchange.", TLS_POLICY_FIX["apigw"]))
    return out


def _indent(s):
    return len(s) - len(s.lstrip())


def iac_default_listeners(rel, text):
    """HTTPS/TLS listeners with no SslPolicy. AWS then applies ELBSecurityPolicy-2016-08 (TLS 1.0) for API, CloudFormation and CDK calls."""
    out, hits = [], []
    if rel.endswith((".tf", ".tf.json")):
        for m in TF_LISTENER.finditer(text):
            depth, i = 0, m.end() - 1
            for i in range(m.end() - 1, len(text)):
                depth += {"{": 1, "}": -1}.get(text[i], 0)
                if depth == 0:
                    break
            block = text[m.start():i + 1]
            own, d = [], 0  # keep only the listener's own arguments (brace depth 1), not default_action or redirect
            for ch in block:
                if ch == "{":
                    d += 1
                elif ch == "}":
                    d -= 1
                if d == 1 and ch != "{":
                    own.append(ch)
            own = "".join(own)
            if re.search(r'\bprotocol\s*=\s*"(?:HTTPS|TLS)"', own) and "ssl_policy" not in block:
                hits.append(text.count("\n", 0, m.start()) + 1)
    elif CFN_LISTENER in text:
        try:
            doc = json.loads(text)
        except ValueError:
            doc = None
        if isinstance(doc, dict):
            res = doc.get("Resources") if isinstance(doc.get("Resources"), dict) else {}
            for lid, r in res.items():
                if not isinstance(r, dict) or r.get("Type") != CFN_LISTENER:
                    continue
                p = r.get("Properties") if isinstance(r.get("Properties"), dict) else {}
                if p.get("Protocol") in ("HTTPS", "TLS") and "SslPolicy" not in p:
                    hits.append(text.count("\n", 0, max(text.find(f'"{lid}"'), 0)) + 1)
        else:
            lines = text.splitlines()
            for i, l in enumerate(lines):
                if not re.search(r"Type:\s*['\"]?" + re.escape(CFN_LISTENER), l):
                    continue
                ind, s = _indent(l), i
                while s > 0 and (not lines[s - 1].strip() or _indent(lines[s - 1]) >= ind):
                    s -= 1
                hdr = max(s - 1, 0)
                e = hdr + 1
                while e < len(lines) and (not lines[e].strip() or _indent(lines[e]) > _indent(lines[hdr])):
                    e += 1
                block = "\n".join(lines[hdr:e])
                props = next((j for j in range(hdr + 1, e) if re.match(r"\s*Properties:\s*(#.*)?$", lines[j])), None)
                top = block  # flow style or no Properties line: search the whole block
                if props is not None:
                    top = ""  # block style: only the direct children of Properties, not DefaultActions[].RedirectConfig
                    pi = _indent(lines[props])
                    child = None
                    for j in range(props + 1, e):
                        if not lines[j].strip():
                            continue
                        if _indent(lines[j]) <= pi:
                            break
                        child = _indent(lines[j]) if child is None else child
                        if _indent(lines[j]) == child:
                            top += lines[j] + "\n"
                top = re.sub(r"RedirectConfig:\s*\{[^{}]*\}", "", top)  # a flow-style redirect action is not the listener's protocol
                lead = r"^\s*" if props is not None else r"(?:^|[\s{,])"  # block Properties: Protocol must be its own child key
                if re.search(lead + r"Protocol:\s*['\"]?(?:HTTPS|TLS)\b", top, re.M) and "SslPolicy" not in block:
                    hits.append(hdr + 1)
    for n in hits:
        out.append(_f("PQ-IAC-DEFAULT-POLICY", "tls-legacy", "high", rel, n, "HTTPS/TLS listener without SslPolicy",
                      "Load balancer listener sets no security policy. AWS then uses ELBSecurityPolicy-2016-08 (TLS 1.0, no post-quantum).",
                      f"Set ssl_policy / SslPolicy to {GOOD_ELB}."))
    return out
COMPILED = [(i, c, s, re.compile(rx), m, f) for i, c, s, rx, m, f in RULES]
HOSTS = {"vercel.json": "Vercel", "netlify.toml": "Netlify", "wrangler.toml": "Cloudflare Workers",
         "wrangler.jsonc": "Cloudflare Workers", "wrangler.json": "Cloudflare Workers", "_headers": "Netlify/Cloudflare Pages",
         ".htaccess": "Apache (e.g. managed WordPress hosts)", "fly.toml": "Fly.io", "render.yaml": "Render", "app.yaml": "Google App Engine"}
TLS_CONF = re.compile(r"(nginx.*\.conf|Caddyfile|haproxy\.cfg|httpd.*\.conf|traefik.*\.(ya?ml|toml))$", re.I)


def cert_findings(path):
    """Parse certs with the openssl CLI when present. Returns (severity, category, msg) or None."""
    if not shutil.which("openssl"):
        return None
    try:
        t = subprocess.run(["openssl", "x509", "-in", path, "-noout", "-text"], capture_output=True, text=True, timeout=10).stdout
    except Exception:
        return None
    if not t or not re.search(r"prime256v1|P-256", t):
        return None
    if "CA:TRUE" in t:
        return ("deadline", "p256-chain", "CA certificate with a P-256 key. Chrome and Edge distrust chains with a P-256 CA key on 15 March 2027.")
    return ("high", "p256-leaf", "Leaf certificate with a P-256 key. Move off P-256 at next renewal.")


def walk(root, exclude):
    for d, dirs, files in os.walk(root):
        dirs[:] = [x for x in dirs if x not in SKIP_DIRS and x not in exclude]
        for f in files:
            if f in SKIP_FILES or f.endswith((".min.js", ".map", ".png", ".jpg", ".zip", ".gz", ".woff2", ".ico", ".pdf")):
                continue
            yield os.path.join(d, f)


def audit(root, exclude=()):
    out, platforms, tls_files, has_mlkem = [], set(), [], False
    for p in walk(root, set(exclude)):
        rel, base = os.path.relpath(p, root), os.path.basename(p)
        if base in HOSTS:
            platforms.add(HOSTS[base])
        try:
            if os.path.getsize(p) > MAX_BYTES:
                continue
            text = open(p, encoding="utf-8").read()
        except (UnicodeDecodeError, OSError):
            continue
        if TLS_CONF.search(base):
            tls_files.append(rel)
        if "MLKEM" in text.upper():
            has_mlkem = True
        if re.search(r"-----BEGIN CERTIFICATE-----", text):
            cf = cert_findings(p)
            if cf:
                out.append({"rule": "PQ-P256-CERT", "severity": cf[0], "category": cf[1], "file": rel, "line": 1, "message": cf[2],
                            "fix": "Re-issue the chain from a P-384 or RSA CA before 15 March 2027; prove it on supported browsers and WebView2."})
        out.extend(iac_default_listeners(rel, text))
        mis, owned = pq_misconfig.scan_text(rel, text)
        out.extend(mis)
        for n, line in enumerate(pq_misconfig.split_lines(text), 1):
            if len(line) > 2000:
                continue
            iac = iac_policy_findings(rel, n, line)
            out.extend(iac)
            if any(f["rule"] == "PQ-IAC-PQ-POLICY" for f in iac):
                has_mlkem = True
            for rid, cat, sev, rx, msg, fix in COMPILED:
                # an IaC policy finding already explains old TLS on this line
                if rid == "PQ-TLS-OLD" and any(f["rule"] == "PQ-TLS-OLD" for f in iac):
                    continue
                # pq_misconfig already judged this group list
                if rid in ("PQ-X25519-ALONE", "PQ-P256-NAME") and n in owned:
                    continue
                if rx.search(line):
                    # never echo a key; show a short, trimmed line for everything else
                    snip = "[redacted]" if rid == "PQ-KEY-LEAK" else line.strip()[:160]
                    out.append({"rule": rid, "severity": sev, "category": cat, "file": rel, "line": n, "match": snip, "message": msg, "fix": fix})
    if tls_files and not has_mlkem:
        out.append({"rule": "PQ-NO-HYBRID", "severity": "low", "category": "no-hybrid", "file": tls_files[0], "line": 1,
                    "message": "TLS config found but no hybrid post-quantum group (X25519MLKEM768) anywhere in the repo.",
                    "fix": "Enable hybrid TLS 1.3 and verify the negotiated group on both legs (client-edge, edge-origin)."})
    if platforms:
        out.append({"rule": "PQ-EDGE-MANAGED", "severity": "info", "category": "edge", "file": ", ".join(sorted(platforms)), "line": 0,
                    "message": "Hosting/CDN terminates TLS. Key exchange, TLS versions and the served chain are set at the edge, not in this repo.",
                    "fix": "Run scripts/pq_probe_check.py against the live hostname to see what clients actually negotiate."})
    out.sort(key=lambda f: (ORDER.get(f["category"], 99), -SEV[f["severity"]], f["file"], f["line"]))
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("path", nargs="?", default=".")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--fail-on", default="high", choices=SEV)
    ap.add_argument("--exclude", nargs="*", default=[], help="directory names to skip")
    a = ap.parse_args()
    if not os.path.isdir(a.path):
        sys.exit(f"not a directory: {a.path}")
    res = audit(a.path, a.exclude)
    fail = any(SEV[f["severity"]] >= SEV[a.fail_on] for f in res)
    if a.json:
        print(json.dumps({"path": os.path.abspath(a.path), "findings": res, "failed": fail}, indent=2))
    else:
        print(f"Phoenix PQ repo audit: {a.path}  ({len(res)} findings)\n")
        for f in res:
            loc = f"{f['file']}:{f['line']}" if f["line"] else f["file"]
            print(f"[{f['severity'].upper():8}] {f['rule']:16} #{ORDER.get(f['category'], 99):<2} {loc}\n           {f['message']}\n           fix: {f['fix']}")
        print("\nRotation order: 1 leaked keys, 2 P-256 CA chains (before 15 Mar 2027), 3 P-256 leaf, 4 signing, 5 ES256 JWT, 6 SSH, then the rest on normal cycle.")
        print("Verification: static scan cannot see edge settings. Run pq_probe_check.py on the live host.")
    sys.exit(1 if fail else 0)


if __name__ == "__main__":
    main()
