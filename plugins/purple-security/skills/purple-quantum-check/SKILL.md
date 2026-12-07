---
name: purple-quantum-check
description: Find deprecated and at-risk cryptography in a repo or website before the P-256 deadline. Audits code and config for ECDSA P-256 CA chains (distrusted by Chrome and Edge on 15 March 2027), ES256 JWTs, ECDH P-256, standalone X25519, Ed25519, RSA-2048/1024, TLS 1.0/1.1, static-RSA and 3DES suites and committed private keys, then tests the live site through a quantum-readiness probe API (Vercel, Kinsta, Netlify or Cloudflare hosted) to prove what clients actually negotiate. Returns findings in rotation order with the fix for each.
trigger: ["quantum check", "post-quantum audit", "pq audit", "is rsa-2048 broken", "p-256 deadline", "p256 ca", "check my crypto", "deprecated encryption", "x25519mlkem768", "/purple-quantum-check"]
---

# Purple Quantum Check

## Purpose

Answer one question for a repo or website: **does it use cryptography that has a deadline, and what do I rotate first?**

Background (Phoenix Security, "Is RSA-2048 Broken? No. But P-256 Has a Deadline",
<https://phoenix.security/blog/is-rsa-2048-broken-p256-deadline/>):

- RSA-2048 is **not** broken. Keep it, plan to leave it (NIST: deprecated after 2030, disallowed after 2035).
- Chrome and Edge stop trusting any chain with an **ECDSA P-256 CA key** on **15 March 2027** (Edge includes WebView2). An RSA leaf under a P-256 intermediate still fails.
- Post-quantum standards ML-KEM (FIPS 203), ML-DSA (FIPS 204), SLH-DSA (FIPS 205) remain safe per NIST. Deploy hybrid key exchange **X25519MLKEM768** (RFC 10024).

The skill has two modes. Use both when you can: the repo shows intent, the live probe shows truth.

| Mode | Script | Sees | Cannot see |
|---|---|---|---|
| **Repo audit** | `scripts/pq_repo_audit.py` | Code, JWT algs, nginx/Caddy/HAProxy TLS config, key sizes, committed certs and keys | Settings held by the CDN or host (Vercel, Kinsta, Netlify, Cloudflare dashboards) |
| **Live probe** | `scripts/pq_probe_check.py` | Real TLS handshakes: served chain, negotiated group, TLS versions, legacy suites, CDN fingerprint | Code paths, JWT signing, internal service-to-service crypto |

Both scripts use the Python standard library only. Paths below are relative to this skill's folder.

---

## Step 1 — Repo audit

```bash
python3 scripts/pq_repo_audit.py <repo-path>                  # human report
python3 scripts/pq_repo_audit.py <repo-path> --json           # machine report
python3 scripts/pq_repo_audit.py <repo-path> --fail-on deadline   # CI gate: fail only on the P-256 CA deadline or a leaked key
```

Exit code `1` when a finding is at or above `--fail-on` (default `high`). Skip folders with `--exclude dir1 dir2`.

Where it looks, in the order crypto hides from a dependency scan:

1. TLS termination config (nginx, Caddy, HAProxy, Traefik, Terraform `min_tls_version`)
2. Hosting/CDN files (`vercel.json`, `netlify.toml`, `wrangler.toml`, `.htaccess`) → flags `PQ-EDGE-MANAGED`: run Step 2
3. Service auth: `ES256` JWTs, key generation sizes
4. Committed certificates: parsed with the `openssl` CLI when present → P-256 **CA** = `deadline`
5. Committed private keys → `critical` (the value is never printed)
6. Application code constants (curve names, `modulusLength`, `ssh-keygen -t`)

| Rule | Severity | Means |
|---|---|---|
| `PQ-KEY-LEAK` | critical | Private key in the repo. Incident. Rotate first. |
| `PQ-P256-CERT` | deadline / high | Committed cert with a P-256 key. CA → deadline 15 March 2027; leaf → next renewal. |
| `PQ-TLS-OLD` | high | TLS 1.0/1.1 or SSL enabled. |
| `PQ-LEGACY-CIPHER` | high | Static RSA (`kRSA`, `AES128-SHA`), 3DES, RC4. |
| `PQ-RSA-1024` | high | Too small. |
| `PQ-P256-NAME` | medium | P-256 named in code/config. Decide: CA, leaf, ECDH or JWT. |
| `PQ-ES256` | medium | JWT signed with P-256. Plan a rollover. |
| `PQ-RSA-2048` | low | Fine today. Use RSA-3072 for new roots. Do not panic-rotate. |
| `PQ-ED25519`, `PQ-X25519-ALONE`, `PQ-SSH-KEY` | low | Classical. No new long-lived dependencies; offer the hybrid. |
| `PQ-NO-HYBRID` | low | TLS config present, no `X25519MLKEM768` anywhere. |
| `PQ-PROTO-CURVE` | info | secp256k1 / Brainpool / BLS12-381: ask the protocol owner. |
| `PQ-EDGE-MANAGED` | info | A host or CDN terminates TLS. The repo cannot prove the edge. |

A text match is a lead, not proof. For every `medium` finding, read the cited `file:line` and state what the key does
(CA, leaf, key exchange, token signing) before you report it. Do not report `P-256` in a comment or a test as a live risk.

---

## Step 2 — Live probe (connectivity first, then the scan)

The probe is an HTTP API: `GET <api>?host=<hostname>&port=443` that returns JSON with
`grade`, `protocols`, `key_exchange`, `chain`, `legacy_ciphers`, `edge`, `actions`.
Phoenix runs a public one behind the Quantum Readiness Check page; you can deploy your own (`testbed/pq-scan.js`
is a Vercel function: put it at `api/pq-scan.js`, Node 24, `maxDuration` 60).

```bash
python3 scripts/pq_probe_check.py --api https://<probe-host>/api/pq-scan --host www.example.com
python3 scripts/pq_probe_check.py --api https://<probe-host>/api/pq-scan --host www.example.com --origin https://www.example.com --json
```

The script first proves the API is usable, then reads the scan. Exit `0` = clean, `2` = API not usable, `3` = host failed a gate.

| `diagnosis` | Cause | Fix |
|---|---|---|
| `ok` | API answered with the expected JSON | Read the gates |
| `dns` / `unreachable` / `tls` | Wrong URL, host down, bad API certificate | Check the deployment URL |
| `auth-wall` | Vercel Authentication or Cloudflare Access answers instead of the function | Turn protection off for the production deployment |
| `waf-challenge` | Cloudflare/WAF bot challenge (`cf-mitigated`) | Add a skip rule for the API path |
| `wrong-path` | 404: function missing, or a SPA rewrite swallows `/api/*` | Deploy `api/pq-scan.js`; exclude `/api` from rewrites |
| `not-json` | An HTML page answered (CDN error page, rewrite) | Same as above |
| `timeout` / `server-error` | Scan exceeded the function limit (Kinsta/Netlify defaults are short) | Raise the timeout to 60 s |
| `rate-limited` | About 6 scans a minute per IP | Wait one minute |
| `bad-request` | Host is not a public hostname, or port is not 443/8443 | Pass a bare public hostname |

Gates the script reports from a successful scan: `p256_ca` (deadline), `no_hybrid_pq`, `tls_1_0_1_1`, `static_rsa`,
plus the CDN in front (`edge`). With a CDN, the scan sees the **client-to-edge** leg only. Say so, and tell the user
to check the edge-to-origin leg separately.

Only scan hosts the user owns or is authorised to test. The probe makes ordinary TLS handshakes, nothing more.

---

## Step 3 — Report in rotation order

Merge both modes into one list, ordered like this (the `#` column in the repo report):

| # | Rotate | Trigger | Proof it's done |
|---|---|---|---|
| 1 | Leaked secrets and keys | Now (incident) | Old credential rejected in production; gone from repo and CI history |
| 2 | Public chains with a P-256 CA key | Before 15 March 2027 | Re-probe: `p256_ca` false; renewal does not bring the old issuer back |
| 3 | P-256 server and leaf keys | Next renewal | Leaf key type checked on every endpoint |
| 4 | Release and code-signing keys | Rehearse this quarter | Old client accepts new key and still rejects a bad signature |
| 5 | ES256 JWT issuers | Critical issuers first | New `kid` in the JWKS beside the old one; old key retired after max token lifetime |
| 6–7 | SSH host keys, then user keys | Staged | New host key in `known_hosts` before the old one goes |
| 8+ | TLS hygiene, RSA-2048, EdDSA | Normal cycle | Re-probe shows TLS 1.0/1.1 and static RSA off; hybrid negotiated |

Always add these, because viral checklists say the opposite:

- Do **not** turn off signature verification. Do **not** panic-rotate every RSA key.
- Do **not** swap to Ed25519 and call it post-quantum. Do **not** remove ML-KEM over the lattice papers.
- "PQC supported" in a vendor sheet or a config file is not evidence. The negotiated group in a live handshake is.

To make it stick, suggest a pre-merge gate: `python3 scripts/pq_repo_audit.py . --fail-on deadline`.
For leaked keys, hand over to `purple-scan` (`scan_secret`) for full secret coverage.

---

## Test bed

`testbed/` holds a Docker test you can run before trusting the skill. It ships in the public repository
(<https://github.com/securityphoenix/purple-phoenix-ai-skills>), not in the files installed into a project:

- `vulnsite`: a TLS server with a P-384 root → P-256 intermediate → RSA-2048 leaf, TLS 1.0, static RSA and CBC-SHA1 on. Keys are generated inside the container at start.
- `probe`: the probe API on `http://localhost:8080/api/pq-scan`.
- `sample-site/`: a small repo with ES256, RSA-2048, Ed25519, TLS 1.0 nginx and a `vercel.json`.

```bash
cd testbed && ./run-tests.sh            # static audit + live probe + connectivity failure cases
SKIP_DOCKER=1 ./run-tests.sh            # static audit only
```

Video walkthrough: <https://youtu.be/CLo-jAIlRoU>
