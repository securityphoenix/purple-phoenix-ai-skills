#!/usr/bin/env python3
"""Test connectivity to a quantum-readiness probe API, then run a scan through it.

Stdlib only. The API is the `GET <api>?host=<host>` endpoint (for example a Vercel function).
Usage: pq_probe_check.py --api https://probe.example.app/api/pq-scan --host example.com [--port 443] [--json]
Exit codes: 0 scan ok and every gate known and passing, 2 API not usable (see "diagnosis"),
3 scan ran and a gate failed, 4 scan ran, no gate failed, but a gate is unknown (inconclusive; --json "inconclusive": true).
"""
import argparse, json, socket, ssl, sys, time, urllib.error, urllib.parse, urllib.request

KEYS = ("grade", "score", "protocols", "key_exchange", "chain", "edge", "legacy_ciphers")
FINGERPRINTS = [("x-vercel-id", "Vercel"), ("cf-ray", "Cloudflare"), ("x-kinsta-cache", "Kinsta"), ("x-nf-request-id", "Netlify"),
                ("x-amz-cf-id", "AWS CloudFront"), ("x-served-by", "Fastly"), ("x-azure-ref", "Azure Front Door")]


def origin_of(url):
    """scheme://host:port of a URL, with the default port filled in."""
    u = urllib.parse.urlparse(url)
    return (u.scheme, (u.hostname or "").lower(), u.port or (443 if u.scheme == "https" else 80))


def fetch(url, timeout):
    req = urllib.request.Request(url, headers={"Accept": "application/json", "User-Agent": "phoenix-pq-check/1"})
    t = time.time()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, dict((k.lower(), v) for k, v in r.headers.items()), r.read(2_000_000).decode("utf-8", "replace"), time.time() - t, r.geturl()
    except urllib.error.HTTPError as e:
        return e.code, dict((k.lower(), v) for k, v in e.headers.items()), e.read(200_000).decode("utf-8", "replace"), time.time() - t, e.geturl()


def diagnose(url, timeout):
    """Return (diagnosis, detail, status, headers, body, final_url). diagnosis 'ok' means usable JSON. final_url is the URL after redirects."""
    u = urllib.parse.urlparse(url)
    if u.scheme not in ("http", "https") or not u.hostname:
        return "bad-url", "API must be an http(s) URL", None, {}, "", 0
    try:
        socket.getaddrinfo(u.hostname, u.port or (443 if u.scheme == "https" else 80))
    except socket.gaierror:
        return "dns", f"{u.hostname} does not resolve", None, {}, "", 0
    try:
        st, h, body, _sec, final = fetch(url, timeout)
    except ssl.SSLError as e:
        return "tls", f"TLS to the API failed: {e.reason or e}", None, {}, "", 0
    except (TimeoutError, socket.timeout):
        return "timeout", f"no answer in {timeout}s. Scans need up to 60s: raise the function maxDuration / host timeout", None, {}, "", 0
    except (urllib.error.URLError, OSError) as e:
        return "unreachable", f"cannot connect: {getattr(e, 'reason', e)}", None, {}, "", 0
    ctype = h.get("content-type", "")
    if st in (401, 403) and ("text/html" in ctype or "vercel" in body.lower() or "sso" in body.lower()):
        return "auth-wall", "A login wall answers instead of the API (Vercel Authentication / Cloudflare Access). Turn it off for this deployment", st, h, body, final
    if st == 403 and ("cf-mitigated" in h or "just a moment" in body.lower()):
        return "waf-challenge", "Cloudflare/WAF challenge blocks automated clients. Add a skip rule for the API path", st, h, body, final
    if st == 404:
        return "wrong-path", "404: wrong path or the function was not deployed. Expected .../api/pq-scan", st, h, body, final
    if st == 429:
        return "rate-limited", "429: the API allows about 6 scans a minute per IP. Wait and retry", st, h, body, final
    if st >= 500:
        return "server-error", f"{st}: function error or timeout. Body: {body[:200]!r}", st, h, body, final
    try:
        data = json.loads(body)
    except ValueError:
        return "not-json", f"HTTP {st} but not JSON ({ctype or 'no content-type'}). A CDN, SPA rewrite or HTML error page is in the way", st, h, body, final
    if st == 400 and "error" in data:
        return "bad-request", data["error"], st, h, body, final
    missing = [k for k in KEYS if k not in data]
    if missing:
        return "contract", f"JSON lacks expected keys {missing}. Wrong API or an old version", st, h, body, final
    return "ok", "", st, h, body, final


def pq_unknown(d, pq):
    """True when no hybrid PQ group was accepted and the probe could not test ML-KEM (old Node runtime)."""
    if pq:
        return False
    if d.get("probe", {}).get("mlkem") is False:
        return True
    return any("MLKEM" in g["name"] and (g.get("status") == "unknown" or g.get("accepted") is None) for g in d["key_exchange"])


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0], epilog="\n".join(__doc__.splitlines()[4:]),
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--api", required=True, help="probe API URL, e.g. https://x.vercel.app/api/pq-scan")
    ap.add_argument("--host", required=True, help="hostname to scan, e.g. example.com")
    ap.add_argument("--port", type=int, default=443)
    ap.add_argument("--timeout", type=int, default=75)
    ap.add_argument("--origin", help="also check CORS for this browser origin")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    for flag, val in (("--api", a.api), ("--origin", a.origin)):
        try:
            urllib.parse.urlparse(val or "").port
        except ValueError as e:
            ap.error(f"{flag} is not a valid URL: {e}")
    url = f"{a.api}{'&' if '?' in a.api else '?'}host={urllib.parse.quote(a.host)}&port={a.port}"
    diag, detail, st, h, body, final_url = diagnose(url, a.timeout)
    plat = sorted({n for k, n in FINGERPRINTS if k in h} | ({h["server"]} if h.get("server") in ("Vercel", "cloudflare") else set()))
    result = {"api": a.api, "host": a.host, "diagnosis": diag, "detail": detail, "http_status": st, "api_platform": plat}
    if diag != "ok":
        print(json.dumps(result, indent=2) if a.json else f"API NOT USABLE [{diag}] {detail}")
        sys.exit(2)
    d = json.loads(body)
    cors = h.get("access-control-allow-origin")
    result["cors"] = cors
    pq = [g["name"] for g in d["key_exchange"] if g.get("accepted") and "MLKEM" in g["name"]]
    tls_old = [p["name"] for p in d["protocols"] if p.get("accepted") and p["name"] in ("TLS 1.0", "TLS 1.1")]
    static = [c["name"] for c in d["legacy_ciphers"] if c.get("accepted") and c["name"].startswith("Static RSA")]
    # ML-KEM rows the API could not test (old Node runtime) are unknown, not absent
    unknown_pq = pq_unknown(d, pq)
    gates = {"p256_ca": bool(d["chain"].get("p256_ca")), "no_hybrid_pq": None if unknown_pq else not pq, "tls_1_0_1_1": bool(tls_old), "static_rsa": bool(static)}
    result.update(grade=d["grade"], score=d["score"], hybrid_pq_groups=pq, old_tls=tls_old, static_rsa=static, edge=d["edge"].get("edge"),
                  gates=gates, actions=d.get("actions", []), probe_runtime=d.get("probe"))
    if a.origin:
        # a page served from the API's own origin needs no CORS header
        # and a redirect to another origin means the browser sees that origin, not the API's
        same = origin_of(a.origin) == origin_of(a.api) == origin_of(final_url or a.api)
        result["cors_same_origin"] = same
        result["cors_ok"] = same or cors in ("*", a.origin.rstrip("/"))
    bad = [k for k, v in gates.items() if v]  # None (unknown) is not a failure ...
    inconclusive = any(v is None for v in gates.values())  # ... but it must not read as a pass (exit 4)
    result["inconclusive"] = inconclusive
    if a.json:
        print(json.dumps(result, indent=2))
    else:
        verdict = "same-origin, ok" if result.get("cors_same_origin") else ("ok" if result.get("cors_ok") else "BLOCKED")
        print(f"API OK via {', '.join(plat) or 'unknown platform'}  CORS: {cors or 'none'}"
              + (f"  (origin {a.origin}: {verdict})" if a.origin else ""))
        if unknown_pq:
            print("  NOTE: probe runtime lacks ML-KEM; PQ groups are 'unknown', not 'absent' (exit 4 if no gate fails). Use Node 22.20+ or 24.5+.")
        print(f"{a.host}:{a.port}  grade {d['grade']} ({d['score']}/100)  edge: {', '.join(d['edge'].get('edge') or []) or 'none detected'}")
        print(f"  hybrid PQ groups : {', '.join(pq) or ('UNKNOWN (probe runtime lacks ML-KEM)' if unknown_pq else 'NONE')}\n  P-256 CA in chain: {gates['p256_ca']}  (deadline 15 March 2027)")
        print(f"  TLS 1.0/1.1      : {', '.join(tls_old) or 'off'}\n  static-RSA suites: {', '.join(static) or 'off'}")
        for x in result["actions"]:
            print(f"  ACTION [{x['status']}] {x['what']} - {x['by']}")
    sys.exit(3 if bad else (4 if inconclusive else 0))


if __name__ == "__main__":
    main()
