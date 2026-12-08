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
   and AWS TLS security policies in Terraform (`.tf` and Terraform JSON such as `.tf.json`) and CloudFormation (YAML or JSON): ELB `ssl_policy` / `SslPolicy`,
   CloudFront `minimum_protocol_version` / `MinimumProtocolVersion`, API Gateway `security_policy` / `SecurityPolicy`,
   ACM `key_algorithm` / `KeyAlgorithm`. An HTTPS or TLS listener with no policy is flagged, because AWS then
   applies `ELBSecurityPolicy-2016-08` (TLS 1.0, no post-quantum). An HTTP listener that only redirects to HTTPS is not flagged.
   The AWS checks ignore comments in `.tf` and YAML files. The policy must be the listener's own `ssl_policy` argument or a direct
   `SslPolicy` key of `Properties`. The AWS checks do not run on prose files, so a policy named in a `.md` file gives no finding.
2. Hosting/CDN files (`vercel.json`, `netlify.toml`, `wrangler.toml`, `.htaccess`) → flags `PQ-EDGE-MANAGED`: run Step 2
3. Service auth: `ES256` JWTs, key generation sizes
4. Committed certificates: parsed with the `openssl` CLI when present → P-256 **CA** = `deadline`
5. Committed private keys → `critical` (the value is never printed)
6. Application code constants (curve names, `modulusLength`, `ssh-keygen -t`)
7. Post-quantum set the wrong way: group lists (including `-Djdk.tls.namedGroups` in `JAVA_OPTS`, `.env`, Dockerfile `ENV`, compose lists, systemd
   `Environment=`, Maven `<argLine>`, k8s `value:` and `System.setProperty`), Go switches, TLS max version, draft names, runtime versions, edge-to-origin hops, false claims

| Rule | Severity | Means |
|---|---|---|
| `PQ-KEY-LEAK` | critical | Private key in the repo. Incident. Rotate first. |
| `PQ-P256-CERT` | deadline / high | Committed cert with a P-256 key. CA → deadline 15 March 2027; leaf → next renewal. |
| `PQ-TLS-OLD` | high | TLS 1.0/1.1 or SSL enabled, including AWS policies such as `ELBSecurityPolicy-2016-08`, CloudFront `TLSv1_2016`, API Gateway `TLS_1_0`. |
| `PQ-IAC-DEFAULT-POLICY` | high | AWS HTTPS/TLS listener with no `ssl_policy` / `SslPolicy` of its own (Terraform, Terraform JSON, CloudFormation): AWS applies `ELBSecurityPolicy-2016-08`. A policy named only in a comment does not count. |
| `PQ-ACM-P256` | medium | ACM certificate requested with `EC_prime256v1`. Move at next renewal. |
| `PQ-IAC-NO-PQ` | low | ELB or API Gateway policy without hybrid post-quantum. Use `ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09` or API Gateway `SecurityPolicy_*_PQ_*`. CloudFront never gives this finding. |
| `PQ-IAC-OLD-POLICY` | low | CloudFront policy older than `TLSv1.2_2021` (for example `TLSv1.2_2018`, `TLSv1.2_2019`). AWS turns on hybrid post-quantum for every CloudFront policy, so this is a TLS floor finding. `TLSv1.2_2021`, `TLSv1.2_2025` and `TLSv1.3_2025` are current. |
| `PQ-IAC-PQ-POLICY` | info | Confirmation: the AWS policy offers hybrid post-quantum. Still prove it with Step 2. |
| `PQ-LEGACY-CIPHER` | high | Static RSA (`kRSA`, `AES128-SHA`), 3DES, RC4. |
| `PQ-RSA-1024` | high | Too small. |
| `PQ-P256-NAME` | medium | P-256 named in code/config. Decide: CA, leaf, ECDH or JWT. |
| `PQ-ES256` | medium | JWT signed with P-256. Plan a rollover. |
| `PQ-RSA-2048` | low | Fine today. Use RSA-3072 for new roots. Do not panic-rotate. |
| `PQ-ED25519`, `PQ-X25519-ALONE`, `PQ-SSH-KEY` | low | Classical. No new long-lived dependencies; offer the hybrid. |
| `PQ-NO-HYBRID` | low | TLS config present, no `X25519MLKEM768` anywhere. |
| `PQ-GROUPS-NO-HYBRID` | medium | An explicit group or curve list has no hybrid entry. The server cannot negotiate post-quantum. A `Groups =` line counts only when it names a known group. A trailing ` # comment` is ignored. A `DEFAULT` entry makes the list unknown, so there is no finding. A `-group` entry removes that group from the entries before it. YAML lists may put their `- item` lines at the key's own indent. |
| `PQ-MLKEM-DISABLED` | high | Go has `tlsmlkem=0` or `tlskyber=0`. Go turns its default hybrid off. Four forms: a `GODEBUG` line, `//go:debug` in code, a `godebug` block in `go.mod`, and a k8s `name: GODEBUG` with `value:` on the next line. A `//` comment inside a `godebug` block is not a setting. |
| `PQ-TLS13-OFF` | medium | Maximum TLS version is below 1.3, or the protocol list has no TLS 1.3. Hybrid key exchange needs TLS 1.3. For nginx `ssl_protocols` and Apache `SSLProtocol`, the check reads the tokens in order, in any case: `all`, `+x`, `-x` and bare names. It ignores a trailing comment. |
| `PQ-DRAFT-NAME` | high | A draft TLS group name (such as `X25519Kyber768Draft00`) or a `dilithium2/3/5` value. Chrome 131 removed the draft. Use `X25519MLKEM768`. A library, import or package name with Kyber in it is `info`. |
| `PQ-MLKEM-ALONE` | medium | A group list with pure `MLKEM512/768/1024` and no hybrid. Many clients offer only the hybrid. |
| `PQ-HYBRID-NOT-FIRST` | low | A classical group comes before the first hybrid group. Put the hybrid first. |
| `PQ-MLDSA-PUBLIC` | medium | A TLS server certificate or key names ML-DSA. Browsers do not trust ML-DSA chains on public TLS. |
| `PQ-RUNTIME-OLD` | medium | Go below 1.24, Node below 22.20 (or 23, or 24 before 24.5), or an OpenSSL pin below 3.5. A Dockerfile that installs a TLS server on an older distro (Debian before trixie, Ubuntu before 26.04) is a lead only: `low`. This includes a language image on an old Debian or Ubuntu tag, such as `node:24-bookworm`, when the final stage installs nginx or a similar server. The image alone gives no finding. |
| `PQ-ORIGIN-LEG` | info | Config shows an edge-to-origin TLS hop. The edge probe does not cover it. |
| `PQ-FALSE-CLAIM` | low | Text, a comment or a `.md` file calls a classical algorithm quantum-safe, quantum-resistant or quantum-proof. Judged per sentence. A sentence with a negation is skipped. |
| `PQ-PROTO-CURVE` | info | secp256k1 / Brainpool / BLS12-381: ask the protocol owner. |
| `PQ-EDGE-MANAGED` | info | A host or CDN terminates TLS. The repo cannot prove the edge. |

In prose files, the rules from `PQ-GROUPS-NO-HYBRID` to `PQ-ORIGIN-LEG` run only on group lists. `PQ-FALSE-CLAIM` runs on all text. The older rules (`PQ-P256-NAME`, `PQ-LEGACY-CIPHER` and so on) still run on prose. Prose files are `.md`, `.mdx`, `.markdown`, `.rst`, `.txt`,
`.adoc`, `.html`, `.htm`, `.ipynb`, `.tex`, `.org`, and `.json` in a folder such as `locales` or `i18n`. A `GODEBUG` or draft-name
match on a doc-comment line is not reported as `high`. Docstrings with a string prefix (`r"""`, `f"""`, `b"""`) count as doc comments. Group lists and `//go:debug` lines are not skipped.

A text match is a lead, not proof. For every `medium` finding, read the cited `file:line` and state what the key does
(CA, leaf, key exchange, token signing) before you report it. Do not report `P-256` in a comment or a test as a live risk.

---

## Step 2 — Live probe (connectivity first, then the scan)

The probe is an HTTP API: `GET <api>?host=<hostname>&port=443` that returns JSON with
`grade`, `protocols`, `key_exchange`, `chain`, `legacy_ciphers`, `edge`, `actions`.
Phoenix runs a public one behind the Quantum Readiness Check page; you can deploy your own (`testbed/pq-scan.js`
is a Vercel function: put it at `api/pq-scan.js`, Node 22.20+ in Node 22, 24.5+ in Node 24 or Node 25+, `maxDuration` 60).
A copy sends no `Access-Control-Allow-Origin` header. A page on another origin needs the header for its origin, or the API must run on the page origin.

```bash
python3 scripts/pq_probe_check.py --api https://<probe-host>/api/pq-scan --host www.example.com
python3 scripts/pq_probe_check.py --api https://<probe-host>/api/pq-scan --host www.example.com --origin https://www.example.com --json
```

The script first proves the API is usable, then reads the scan. A bad port in `--api` or `--origin` exits `2` with no request.

| Exit | Means |
|---|---|
| `0` | Every gate is known and passes |
| `2` | API not usable |
| `3` | A gate failed |
| `4` | No gate failed, but at least one gate is unknown (inconclusive). `--json` shows `"inconclusive": true` |

Exit `4` is not a pass. A CI step that accepts it must say so, for example `|| [ $? -eq 4 ]`.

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
plus the CDN in front (`edge`). `no_hybrid_pq` is `null` when the probe runtime has no ML-KEM (Node 23, or Node before 22.20, or 24.0 to 24.4): the result is unknown, not absent. With `--origin`, `cors_same_origin` is true only when the origin, the API and the final URL after redirects share one origin. With a CDN, the scan sees the **client-to-edge** leg only. Say so, and tell the user
to check the edge-to-origin leg separately.

If the repo audit gave `PQ-GROUPS-NO-HYBRID` or `PQ-TLS13-OFF`, the live probe can show `no_hybrid_pq`,
but only when both checks cover the same deployed endpoint and the same TLS leg. A classical-only origin config can sit
behind a CDN that already negotiates the hybrid with clients. A test fixture or an unused config can also trigger the static rules.
When you cannot show that the config serves the probed host, probe first. Then fix the config and probe again.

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
- `sample-site/`: a small repo with ES256, RSA-2048, Ed25519, TLS 1.0 nginx, a `vercel.json`, and weak AWS
  Terraform and CloudFormation in `infra/` (old ELB policy, a listener with no policy, API Gateway `TLS_1_0`, ACM P-256).
- `misconfig/`: weak post-quantum settings, one per rule (group lists, `GODEBUG`, TLS max version, draft names,
  ML-DSA certificate, old runtimes, false claims). Each rule must fire.
- `pq-clean/`: correct post-quantum settings. It must give no finding.
- `iac-clean/`: Terraform and CloudFormation with hybrid post-quantum AWS policies. It must pass `--fail-on low`.

```bash
cd testbed && ./run-tests.sh            # static audit + live probe + connectivity failure cases
SKIP_DOCKER=1 ./run-tests.sh            # static audit only
```

Client, CDN and runtime compatibility (which clients send `X25519MLKEM768`, who the P-256 CA rule
affects, what the scripts need): see `COMPATIBILITY.md`. When a user asks "will turning on the hybrid
break my clients?", answer from that file and tell them to test their own proxies.

Video walkthrough: <https://youtu.be/CLo-jAIlRoU>
