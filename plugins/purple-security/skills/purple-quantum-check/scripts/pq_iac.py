"""AWS TLS security policy checks for Terraform, CloudFormation and CDK output. Stdlib only.

iac_policy_findings(rel, n, line): classify every AWS TLS security policy named on one line.
iac_default_listeners(rel, text): HTTPS/TLS load balancer listeners that set no security policy.
"""
import json
import re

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
