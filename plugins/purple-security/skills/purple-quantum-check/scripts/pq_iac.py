"""AWS TLS security policy checks for Terraform, CloudFormation and CDK output. Stdlib only.

iac_code(rel, text): the file with HCL / YAML comments blanked (mask once per file).
iac_policy_findings(rel, n, line): classify every AWS TLS security policy named on one line.
iac_default_listeners(rel, text): HTTPS/TLS load balancer listeners that set no security policy.
"""
import bisect
import json
import re

# --- Infrastructure as code: AWS TLS security policies (Terraform, CloudFormation, CDK output) ---
# Policy facts from the AWS docs (ELB, CloudFront, API Gateway security policy tables, Dec 2026).
ELB_POLICY = re.compile(r"\bELBSecurityPolicy-[A-Za-z0-9-]*[A-Za-z0-9]")
ELB_OLD = re.compile(r"-(?:2016-08|2015-0[35])$|-TLS-1-[01]-|-TLS13-1-[01]-|-FS-2018-06$|-FS-1-1-")
CF_POLICY = re.compile(r"(?:minimum_protocol_version|MinimumProtocolVersion)\W+(SSLv3|TLSv1(?:\.[123])?(?:_\d{4})?)")
CF_OLD = {"SSLv3", "TLSv1", "TLSv1_2016", "TLSv1.1_2016"}
CF_PQ_READY = {"TLSv1.2_2021", "TLSv1.2_2025", "TLSv1.3_2025"}
APIGW_POLICY = re.compile(r"(?:security_policy|SecurityPolicy)\W+(TLS_1_[02]|SecurityPolicy_[A-Za-z0-9_]+)")
TF_LISTENER = re.compile(r'resource\s+"aws_(?:lb|alb)_listener"\s+"[^"]+"\s*\{')
CFN_LISTENER = "AWS::ElasticLoadBalancingV2::Listener"
GOOD_ELB = "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09"
TLS_POLICY_FIX = {
    "elb": f"Use {GOOD_ELB} (the AWS recommended hybrid post-quantum policy), or a -FIPS-PQ- policy for FIPS.",
    "cf": "Use TLSv1.2_2021, TLSv1.2_2025 or TLSv1.3_2025 (the AWS recommended floor; AWS turns on hybrid post-quantum key exchange for all CloudFront policies).",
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
            out.append(_f("PQ-IAC-OLD-POLICY", "tls-legacy", "low", rel, n, v, f"CloudFront policy {v} is older than the AWS recommended "
                          "TLSv1.2_2021. Hybrid post-quantum key exchange is on for every CloudFront policy.", TLS_POLICY_FIX["cf"]))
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


def _line_at(text):
    """Offset -> 1-based line number, without recounting the text for every hit."""
    nl = [k for k, c in enumerate(text) if c == "\n"]
    return lambda off: bisect.bisect_left(nl, off) + 1


def _as_list(v):
    return v if isinstance(v, list) else [v]


def _hcl_mask(text):
    """Two copies of an HCL file, same length and line breaks. code: comments (#, //, /* */) blanked.
    mask: also blanks string contents, so braces and keys inside strings do not count."""
    code, mask, i, n = list(text), list(text), 0, len(text)
    while i < n:
        c = text[i]
        if c == '"':  # HCL strings stay on one line
            j = i + 1
            while j < n and text[j] not in '"\n':
                j += 2 if text[j] == "\\" and j + 1 < n and text[j + 1] != "\n" else 1
            for k in range(i + 1, min(j, n)):
                mask[k] = " "
            i = j + 1
            continue
        if c == "#" or text.startswith("//", i):
            j = text.find("\n", i)
        elif text.startswith("/*", i):
            j = text.find("*/", i + 2)
            j = j + 2 if j >= 0 else j
        else:
            i += 1
            continue
        j = n if j < 0 else j
        for k in range(i, j):
            if text[k] != "\n":
                code[k] = mask[k] = " "
        i = j
    return "".join(code), "".join(mask)


TF_ATTR = re.compile(r'[{}]|\b(protocol|ssl_policy)\s*=(?!=)')
TF_TLS_VALUE = re.compile(r'\s*"(?:HTTPS|TLS)"')


def _tf_hits(text):
    """Terraform HCL: a listener's own arguments (brace depth 1), with comments ignored."""
    code, mask = _hcl_mask(text)
    stack, own = [], {}  # own: index of a block's "{" -> [(key, end of "key =")]
    for m in TF_ATTR.finditer(mask):
        if m.group(0) == "{":
            stack.append(m.start())
        elif m.group(0) == "}":
            if stack:
                stack.pop()
        elif stack:
            own.setdefault(stack[-1], []).append((m.group(1), m.end()))
    hits, line = [], _line_at(text)
    for m in TF_LISTENER.finditer(code):
        args = own.get(m.end() - 1, [])
        if any(k == "protocol" and TF_TLS_VALUE.match(code, e) for k, e in args) and not any(k == "ssl_policy" for k, _ in args):
            hits.append(line(m.start()))
    return hits


def _tf_json_hits(text):
    """Terraform JSON (.tf.json, e.g. CDKTF output). Broken JSON gives nothing."""
    try:
        doc = json.loads(text)
    except ValueError:
        return []
    hits = []
    for res in _as_list(doc.get("resource") if isinstance(doc, dict) else None):
        if not isinstance(res, dict):
            continue
        for named in _as_list(res.get("aws_lb_listener")) + _as_list(res.get("aws_alb_listener")):
            for name, body in (named.items() if isinstance(named, dict) else ()):
                for a in _as_list(body):
                    if isinstance(a, dict) and a.get("protocol") in ("HTTPS", "TLS") and "ssl_policy" not in a:
                        hits.append(text.count("\n", 0, max(text.find(json.dumps(name)), 0)) + 1)
    return hits


def _cfn_json_hits(doc, text):
    hits = []
    res = doc.get("Resources") if isinstance(doc.get("Resources"), dict) else {}
    for lid, r in res.items():
        if not isinstance(r, dict) or r.get("Type") != CFN_LISTENER:
            continue
        p = r.get("Properties") if isinstance(r.get("Properties"), dict) else {}
        if p.get("Protocol") in ("HTTPS", "TLS") and "SslPolicy" not in p:
            hits.append(text.count("\n", 0, max(text.find(f'"{lid}"'), 0)) + 1)
    return hits


def _yaml_code(line):
    """The line without its YAML comment (a # at the start or after white space, outside quotes)."""
    q = None
    for k, c in enumerate(line):
        if q:
            q = None if c == q else q
        elif c in "'\"" and (k == 0 or line[k - 1] in " \t:{[,-"):
            q = c
        elif c == "#" and (k == 0 or line[k - 1] in " \t"):
            return line[:k].rstrip()
    return line


def _flow_items(s):
    """Top-level key -> raw value of the YAML flow mapping that starts at s[0] == '{'."""
    items, depth, q, cur, last = {}, 0, None, [], ""

    def put():
        k, sep, v = "".join(cur).partition(":")
        if sep:
            items[k.strip().strip("'\"")] = v.strip()

    for c in s:
        if q:
            q = None if c == q else q
        elif c in "'\"" and last in ":,[{":
            q = c
        elif c in "{[":
            depth += 1
            if depth == 1:
                last = c
                continue
        elif c in "}]":
            depth -= 1
            if depth == 0:
                break
        elif c == "," and depth == 1:
            put()
            cur, last = [], c
            continue
        cur.append(c)
        if not c.isspace():
            last = c
    put()
    return items


def _tls_without_policy(props):
    """props: Properties key -> raw value. Protocol HTTPS/TLS and no SslPolicy key."""
    return bool(re.match(r"(?:HTTPS|TLS)\b", props.get("Protocol", "").strip("'\""))) and "SslPolicy" not in props


CFN_YAML_TYPE = re.compile(r"Type:\s*['\"]?" + re.escape(CFN_LISTENER) + r"(?![A-Za-z0-9])")
FLOW_START = re.compile(r"\s*(?:-\s+)?['\"]?[^\s#{\[][^{]*?['\"]?:\s*(?:&\S+\s+)?\{")
CHILD_KEY = r"^\s*['\"]?{}['\"]?\s*:"


def _cfn_yaml_hits(text):
    """CloudFormation YAML. Only the listener's own Properties keys count, and comments are not config."""
    lines, hits = [_yaml_code(l) for l in text.splitlines()], []
    for i, l in enumerate(lines):
        t = CFN_YAML_TYPE.search(l)
        if not t:
            continue
        fm = FLOW_START.match(l)
        if fm and fm.end() <= t.start():  # one flow mapping per resource: L: {Type: ..., Properties: {...}}
            res = _flow_items("\n".join([l[fm.end() - 1:]] + lines[i + 1:i + 200]))
            props = res.get("Properties", "")
            if props.startswith("{") and _tls_without_policy(_flow_items(props)):
                hits.append(i + 1)
            continue
        ind, s = _indent(l), i
        while s > 0 and (not lines[s - 1].strip() or _indent(lines[s - 1]) >= ind):
            s -= 1
        hdr = max(s - 1, 0)
        e = hdr + 1
        while e < len(lines) and (not lines[e].strip() or _indent(lines[e]) > _indent(lines[hdr])):
            e += 1
        block = lines[hdr:e]
        pblock = next((j for j in range(len(block)) if re.match(r"\s*['\"]?Properties['\"]?:\s*(?:&\S+)?\s*$", block[j])), None)
        pflow = next((j for j in range(len(block)) if re.match(r"\s*['\"]?Properties['\"]?:\s*(?:&\S+\s+)?\{", block[j])), None)
        if pblock is not None:  # block style: only the direct children of Properties, not DefaultActions[].RedirectConfig
            pi, child, top = _indent(block[pblock]), None, []
            for c in block[pblock + 1:]:
                if not c.strip():
                    continue
                if _indent(c) <= pi:
                    break
                child = _indent(c) if child is None else child
                if _indent(c) == child:
                    top.append(c)
            top = "\n".join(top)
            fire = (re.search(CHILD_KEY.format("Protocol") + r"\s*['\"]?(?:HTTPS|TLS)\b", top, re.M)
                    and not re.search(CHILD_KEY.format("SslPolicy"), top, re.M))
        elif pflow is not None:  # Properties: {Protocol: HTTPS, ...}, possibly over several lines
            fire = _tls_without_policy(_flow_items("\n".join(block[pflow:])[block[pflow].index("{"):]))
        else:  # no Properties mapping we can read (e.g. an alias): search the whole block, as before
            whole = re.sub(r"RedirectConfig:\s*\{[^{}]*\}", "", "\n".join(block))
            fire = re.search(r"(?:^|[\s{,])Protocol:\s*['\"]?(?:HTTPS|TLS)\b", whole, re.M) and "SslPolicy" not in whole
        if fire:
            hits.append(hdr + 1)
    return hits


def iac_code(rel, text):
    """The file with IaC comments blanked, same line count. HCL: #, //, /* */. YAML: # comments. JSON and others: unchanged."""
    if rel.endswith(".tf"):
        return _hcl_mask(text)[0]
    if rel.endswith((".yaml", ".yml")):
        return "\n".join(_yaml_code(l) for l in text.replace("\r\n", "\n").replace("\r", "\n").split("\n"))
    return text


def iac_default_listeners(rel, text):
    """HTTPS/TLS listeners with no SslPolicy. AWS then applies ELBSecurityPolicy-2016-08 (TLS 1.0) for API, CloudFormation and CDK calls."""
    if rel.endswith(".tf.json"):
        hits = _tf_json_hits(text)
    elif rel.endswith(".tf"):
        hits = _tf_hits(text)
    elif CFN_LISTENER in text:
        try:
            doc = json.loads(text)
        except ValueError:
            doc = None
        hits = _cfn_json_hits(doc, text) if isinstance(doc, dict) else _cfn_yaml_hits(text)
    else:
        hits = []
    return [_f("PQ-IAC-DEFAULT-POLICY", "tls-legacy", "high", rel, n, "HTTPS/TLS listener without SslPolicy",
               "Load balancer listener sets no security policy. AWS then uses ELBSecurityPolicy-2016-08 (TLS 1.0, no post-quantum).",
               f"Set ssl_policy / SslPolicy to {GOOD_ELB}.") for n in hits]
