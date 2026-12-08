# Purple Quantum Check — find P-256 and deprecated cryptography before 15 March 2027

**Is RSA-2048 broken? No.** Nobody has published factors of an RSA-2048 key; the largest public
result is RSA-896. **The real deadline is P-256:** Google Chrome and Microsoft Edge stop trusting
certificate chains that contain an **ECDSA P-256 CA key** on **15 March 2027** (Edge includes
WebView2). NIST says the post-quantum standards **ML-KEM (FIPS 203)**, **ML-DSA (FIPS 204)** and
**SLH-DSA (FIPS 205)** remain safe. The recommended key exchange is the hybrid **X25519MLKEM768**
(RFC 10024).

`purple-quantum-check` is a free skill for Claude Code, Cursor, VS Code and Codex. It tells you
which of those dates applies to **your repository** and **your live website**, and what to rotate
first. It needs Python 3 and nothing else: no account, no API key, no Phoenix tenant.

- 📖 Analysis: [Is RSA-2048 Broken? No. But P-256 Has a Deadline](https://phoenix.security/blog/is-rsa-2048-broken-p256-deadline/) — Phoenix Security
- ▶️ Video walkthrough: <https://youtu.be/CLo-jAIlRoU>

---

## What it checks

| Mode | Script | Finds |
|---|---|---|
| **Repo audit** | `scripts/pq_repo_audit.py` | P-256 CA and leaf certificates in the repo, ES256 JWTs, ECDH P-256 (`secp256r1`, `prime256v1`), standalone X25519, Ed25519 and Ed448, RSA-2048 and RSA-1024, TLS 1.0 and 1.1, static-RSA, 3DES and RC4 cipher suites, committed private keys, TLS config with no hybrid post-quantum group, hosting files that move TLS to a CDN, and AWS TLS security policies in Terraform, Terraform JSON and CloudFormation (ELB listeners, including listeners with no policy, CloudFront, API Gateway, ACM key type; comments are ignored), and settings that switch post-quantum off or set it wrongly (group lists, Go switches, TLS 1.3 off, Kyber drafts, pure ML-KEM, old runtimes, false claims). In prose files such as `.md`, the misconfiguration checks run only on group lists and false claims, and the AWS policy checks do not run |
| **Live probe** | `scripts/pq_probe_check.py` | The certificate chain the site really serves (the P-256 CA check), the negotiated key-exchange group, TLS versions, legacy cipher suites, and the CDN in front |

Why two modes: a repo shows what you meant to configure. A live handshake shows what clients
really get. When a site sits on **Vercel, Kinsta, Netlify, Cloudflare, CloudFront or Fastly**, the
host or CDN sets TLS, and no repo scan can see it.

## Quick start

Ask your assistant:

> Run purple-quantum-check on this repo, then probe www.example.com and tell me what to rotate first.

Or run the scripts yourself:

```bash
python3 scripts/pq_repo_audit.py path/to/repo                 # human-readable report
python3 scripts/pq_repo_audit.py path/to/repo --json          # machine-readable report
python3 scripts/pq_repo_audit.py path/to/repo --fail-on deadline   # CI gate: fail on a P-256 CA or a leaked key
python3 scripts/pq_probe_check.py --api https://<probe-host>/api/pq-scan --host www.example.com
```

The probe check first proves the probe API answers. When it does not, it names the cause:

| Diagnosis | Cause |
|---|---|
| `auth-wall` | Vercel Authentication or Cloudflare Access answers instead of the API |
| `waf-challenge` | A Cloudflare or WAF bot challenge blocks the request |
| `wrong-path` / `not-json` | The function is not deployed, or a SPA rewrite swallows `/api/*` |
| `timeout` / `server-error` | The scan ran past the host's function limit (it needs up to 60 seconds) |
| `rate-limited` | Too many scans in one minute |

Exit codes: repo audit `1` = a finding at or above `--fail-on`. Probe check `0` = every gate
known and passing, `2` = API not usable (this includes a bad port in `--api` or `--origin`),
`3` = the site failed a gate, `4` = no gate failed but at least one is unknown (inconclusive).
Exit `4` is not a pass: for example, the probe API runs on a Node runtime with no ML-KEM, so
`gates.no_hybrid_pq` is `null` and `--json` shows `"inconclusive": true`. In CI, add
`|| [ $? -eq 4 ]` only if you accept that.

## What to rotate first

| # | Rotate | When |
|---|---|---|
| 1 | Leaked secrets and private keys | Now. Treat it as an incident |
| 2 | Public certificate chains with a P-256 CA key | Before 15 March 2027 |
| 3 | P-256 server and leaf keys | At next renewal |
| 4 | Release and code-signing keys | Rehearse this quarter |
| 5 | ES256 JWT issuers | Critical issuers first |
| 6–7 | SSH host keys, then user keys | Staged |
| 8+ | Old TLS, RSA-2048, EdDSA | Normal cycle |

Do **not** turn off signature verification, panic-rotate every RSA key, swap to Ed25519 and call
it post-quantum, or remove ML-KEM because of the lattice papers.

## Example: a real result

A live probe of a site behind Cloudflare, December 2026:

```
phoenix.security:443  grade D (55/100)  edge: Cloudflare
  hybrid PQ groups : X25519MLKEM768
  P-256 CA in chain: True  (deadline 15 March 2027)
  TLS 1.0/1.1      : off
  static-RSA suites: off
  ACTION [deprecated] Replace the P-256 CA in your public chain - Before 15 March 2027
```

The site already negotiates the hybrid post-quantum group, but its CDN-issued certificate chains
up through a P-256 intermediate. A repo scan cannot find this. Only the live probe can.

## Compatibility

[COMPATIBILITY.md](COMPATIBILITY.md) is the quantum compatibility assessment. It lists which
clients send `X25519MLKEM768` (tested: OpenSSL 3.5+, Node 24, curl on OpenSSL; LibreSSL 3.3.6
does not), what the 15 March 2027 P-256 CA rule breaks, how Vercel and Cloudflare edges score
today, and what the skill needs to run (Python 3.8+, optional `openssl`, Docker for the test bed).

## Test bed

`testbed/` runs both modes against a deliberately weak site in Docker: a P-384 root, a P-256
intermediate and an RSA-2048 leaf, with TLS 1.0 and static RSA turned on. The keys are generated
inside the container, so none is committed.

```bash
cd testbed && ./run-tests.sh          # repo audit + live probe + connectivity failure cases
SKIP_DOCKER=1 ./run-tests.sh          # repo audit only
```

`testbed/pq-scan.js` is the probe API itself: a Node serverless function (22.20 or later in
Node 22, 24.5 or later in Node 24, or Node 25 or later). Deploy it as `api/pq-scan.js` on
Vercel (`maxDuration` 60) to run your own probe. It sends no `Access-Control-Allow-Origin`
header, so a page on another origin needs the header added for its origin, or the API must run
on the page origin.

## FAQ

**Is RSA-2048 broken?**
No. Nobody has published a break of RSA-2048. NIST deprecates it after 2030 and disallows it after
2035, and has said a faster timeline is coming. Use RSA-3072 for new roots.

**Is P-256 broken?**
Not publicly. Chrome and Edge are phasing out P-256 CA keys anyway, by 15 March 2027.

**What does Chrome change on 15 March 2027?**
Chrome and Edge stop trusting a site whose certificate chain includes an ECDSA P-256 CA key. An RSA
leaf certificate under a P-256 intermediate still fails, so check the intermediates and the root.

**What should replace P-256?**
For key exchange, the hybrid X25519MLKEM768 (RFC 10024). For certificates, P-384 is the classical
fallback, with RSA-3072 for new roots. Move to ML-DSA where your toolchain supports it.

**My site is on Vercel, Kinsta or behind Cloudflare. Is a repo scan enough?**
No. The host or CDN terminates TLS, so it sets the key exchange and the served chain. Use the live
probe mode.

**Does the skill send my code anywhere?**
No. The repo audit runs locally. The probe check sends one hostname to the probe API you choose.

**Is it safe to run against any site?**
The probe makes ordinary TLS handshakes only. Scan sites you own or are authorised to test.

---

MIT licensed · © 2026 [Phoenix Security](https://phoenix.security) · Part of the
[Phoenix Purple skills marketplace](../../../../README.md)
