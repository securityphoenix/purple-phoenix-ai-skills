# Quantum compatibility assessment

This page answers three questions:

1. Which clients can use hybrid post-quantum key exchange (`X25519MLKEM768`)?
2. What breaks on 15 March 2027, when Chrome and Edge distrust P-256 CA keys?
3. Where does the skill itself run, and what does it need?

Every result marked **tested** comes from a command run on 8 December 2026 (macOS 27, Apple
silicon). The command is next to the result, so you can run it again. Results marked
**vendor** come from vendor release notes. Confirm them for the versions you ship.

---

## 1. Client support for hybrid post-quantum key exchange

A server can offer `X25519MLKEM768` only to clients that send it. Old clients fall back to
classical `X25519` or `secp256r1`. They do not fail, so you can turn on the hybrid safely.

| Client | Version | Sends `X25519MLKEM768` | Source |
|---|---|---|---|
| OpenSSL | 3.5 and later (tested 4.1.0) | Yes, in the default groups | tested |
| Node.js | 22.20 and later in Node 22, 24.5 and later in Node 24, 25 and later (tested v24.22.2, OpenSSL 4.1.0). Node 23 and Node 24.0 to 24.4: **No** | Yes, from the listed versions | tested (v24.22.2); ranges from section 4 |
| curl | 8.x built on OpenSSL 3.5+ (tested 8.23.0 / OpenSSL 4.1.0) | Yes | tested |
| Python `ssl` / `urllib` | Any version linked to OpenSSL 3.5+ (tested 3.11 / OpenSSL 3.5.9) | Yes, through the OpenSSL defaults | vendor (OpenSSL defaults) |
| LibreSSL | 3.3.6 (stock macOS `/usr/bin/openssl`) | **No**. Falls back to `X25519` | tested |
| Chrome, Edge | 131 and later | Yes, on by default | vendor |
| Firefox | 132 and later (desktop) | Yes, on by default | vendor |
| Safari (iOS, macOS) | 26 and later, on macOS Tahoe 26 or iOS 26 or later. Safari uses the OS TLS stack, so the OS version sets the support | Yes | vendor |
| Chrome, Edge on iOS | They use the iOS network stack | Not verified | not verified |
| Go `crypto/tls` | 1.24 and later | Yes, on by default | vendor |
| Java (JSSE) | Check your JDK release notes | Depends on the release | not verified |

Commands behind the **tested** rows:

```bash
echo | openssl s_client -connect phoenix.security:443 -groups X25519MLKEM768:X25519 2>&1 | grep "Negotiated TLS1.3 group"
#   OpenSSL 4.1.0  -> Negotiated TLS1.3 group: X25519MLKEM768
#   LibreSSL 3.3.6 -> Failed to set groups 'X25519MLKEM768:X25519'   (default handshake: X25519)
node -e "const s=require('tls').connect({host:'phoenix.security',port:443,servername:'phoenix.security',ecdhCurve:'X25519MLKEM768:X25519'},()=>{console.log(s.getEphemeralKeyInfo());s.end()})"
#   -> { type: 'TLSGroup', name: 'X25519MLKEM768' }
curl -s -o /dev/null -w "%{http_version}\n" https://phoenix.security --curves X25519MLKEM768
#   -> 2   (handshake succeeded with the hybrid group only)
```

**Known risk when you turn the hybrid on.** The hybrid key share makes the TLS ClientHello
about 1 KB bigger. It no longer fits in one packet. Some old middleboxes and servers drop a
ClientHello that spans two packets. Browsers saw this in 2024. Test the paths through your
own proxies and firewalls before you require the hybrid.

## 2. Hosting and CDN edges

The edge terminates TLS, so the edge decides the group and the served chain. A repo scan
cannot see it. The skill flags this as `PQ-EDGE-MANAGED` and you then run the live probe.

| Edge | Hybrid `X25519MLKEM768` | P-256 CA in chain | Grade | Source |
|---|---|---|---|---|
| Vercel (`quantumready.securityphoenix.com`) | Accepted | No | A (100/100) | tested |
| Cloudflare (`phoenix.security`) | Accepted | **Yes**: Google Trust Services `WE1` intermediate is ECDSA P-256 | D (55/100) | tested |
| Kinsta, Netlify, CloudFront, Fastly, Azure Front Door | Depends on the plan and settings | Depends on the issuing CA | Run the probe | not verified |

```bash
python3 scripts/pq_probe_check.py --api https://quantumready.securityphoenix.com/api/pq-scan --host quantumready.securityphoenix.com
python3 scripts/pq_probe_check.py --api https://quantumready.securityphoenix.com/api/pq-scan --host phoenix.security
```

The Cloudflare result shows why both modes matter. The edge already negotiates the hybrid
group, but the edge certificate chains up through a P-256 intermediate. On 15 March 2027,
Chrome and Edge stop trusting that chain. The fix sits in the CDN certificate settings
(pick an RSA or P-384 issuing CA), not in the repo.

With any CDN, the probe sees the **client-to-edge** leg only. Check the **edge-to-origin**
leg separately.

## 3. P-256 CA distrust: who is affected

| Client | Affected on 15 March 2027 | Note |
|---|---|---|
| Chrome (all desktop and mobile) | Yes | Distrusts chains with an ECDSA P-256 CA key |
| Edge, including WebView2 apps | Yes | Same rule. Desktop apps that embed WebView2 also fail |
| RSA leaf under a P-256 intermediate | Yes | The rule checks the CA keys, not the leaf |
| P-256 leaf under an RSA or P-384 CA | No | Move the leaf off P-256 at next renewal anyway |
| Firefox, Safari, Java, curl, mobile apps | Not covered by this rule | They use their own root stores. Check each vendor |

The source for the date and the rule is the Phoenix Security analysis
[Is RSA-2048 Broken? No. But P-256 Has a Deadline](https://phoenix.security/blog/is-rsa-2048-broken-p256-deadline/).

## 4. Where the skill runs

| Need | Repo audit `pq_repo_audit.py` | Live probe check `pq_probe_check.py` | Test bed `testbed/run-tests.sh` |
|---|---|---|---|
| Python | 3.8+ stdlib only (the scripts parse as 3.8; tested on 3.11) | 3.8+ stdlib only | 3.8+ |
| `openssl` CLI | Optional. Used to tell a P-256 CA from a P-256 leaf. Works with OpenSSL and LibreSSL (both tested) | Not needed | Needed |
| Network | None. Runs offline | One HTTPS call to the probe API you choose | Docker pulls `node:24-bookworm` |
| Docker | No | No | Yes (skip with `SKIP_DOCKER=1`) |
| OS | macOS, Linux, Windows | macOS, Linux, Windows | macOS, Linux (bash). On Windows use WSL |
| Assistants | Claude Code, Cursor, VS Code, Codex | Same | Same |

Without the `openssl` CLI, the repo audit skips the certificate check. Every other rule still runs.

The probe API (`testbed/pq-scan.js`) needs a Node runtime with ML-KEM: **22.20 or later in
Node 22, 24.5 or later in Node 24, or Node 25 or later**. Node 23 and Node 24.0 to 24.4 have
no ML-KEM. On such a runtime, the probe API reports the hybrid groups as `unknown`, not
`absent`. The probe check then:

- prints a `NOTE` and `hybrid PQ groups : UNKNOWN`;
- sets `gates.no_hybrid_pq` to `null` and `"inconclusive"` to `true` in the `--json` output;
- exits with code 4 when no other gate failed. A failed gate (exit 3) still wins.

Exit 4 means the result is inconclusive. It is not a pass. Run the probe on a newer Node
runtime and run the check again. In CI, a pipeline that must accept an inconclusive result
can add `|| [ $? -eq 4 ]` after the command. Do this only when you accept that the hybrid
check did not run.

Probe check exit codes: 0 = every gate known and passing, 2 = API not usable (this includes a
bad port in `--api` or `--origin`), 3 = a gate failed, 4 = no gate failed and at least one gate
unknown.

Runtime floors the audit checks (`PQ-RUNTIME-OLD`), checked 8 Dec 2026:

| Runtime | Floor for hybrid post-quantum key exchange |
|---|---|
| Go | 1.24 |
| Node | 22.20 and later in Node 22, 24.5 and later in Node 24, or 25 and later. 22.20.0 bundles OpenSSL 3.5.2 and 24.5.0 bundles OpenSSL 3.5.1. Node 23 and 24.0 to 24.4 have OpenSSL 3.0 |
| OpenSSL | 3.5 |
| Debian | trixie (OpenSSL 3.5). bullseye has 1.1.1, bookworm has 3.0 |
| Ubuntu | 26.04 (OpenSSL 3.5). 20.04 has 1.1.1, 22.04 and 24.04 have 3.0 |

## 5. Probe API compatibility

`pq_probe_check.py` expects these keys in the API JSON: `grade`, `score`, `protocols`,
`key_exchange`, `chain`, `edge`, `legacy_ciphers`. A missing key gives the diagnosis
`contract`.

CORS: the public API sends no `Access-Control-Allow-Origin` header. A page on the same
origin as the API (for example the Quantum Readiness Check page) needs none. A page on
another origin cannot read the API response in the browser. A copy of `testbed/pq-scan.js`
does not fix this: it also sends no `Access-Control-Allow-Origin` header. Do one of two things.
Add the header for the page origin to your copy, or run the API on the page origin. The
same-origin verdict follows redirects: if the API redirects to another origin, the verdict is
not same-origin. Pass `--origin` to check this:

```bash
python3 scripts/pq_probe_check.py --api https://quantumready.securityphoenix.com/api/pq-scan --host phoenix.security --origin https://quantumready.securityphoenix.com
#   -> CORS: none  (origin https://quantumready.securityphoenix.com: same-origin, ok)
```
