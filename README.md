<p align="center">
  <img src="artefacts/Repo-skills.png" alt="Phoenix Purple — Skills for AI Coding Assistants" width="100%">
</p>

<h1 align="center">Phoenix Purple — Skills for AI Coding Assistants</h1>

<p align="center">
  Run Phoenix Purple security scans from inside Claude Code, Cursor, VS Code or Codex —<br>
  then ask your assistant what a finding is and how to fix it, without leaving the editor.<br>
  <b>New:</b> <a href="#is-rsa-2048-broken-no-check-your-repo-and-site-for-the-p-256-deadline"><code>purple-quantum-check</code></a> — audit a repo and its live site for the P-256 deadline (15 March 2027).
</p>

<p align="center">
  <a href="https://github.com/securityphoenix/purple-phoenix-ai-skills/actions/workflows/validate.yml"><img src="https://github.com/securityphoenix/purple-phoenix-ai-skills/actions/workflows/validate.yml/badge.svg" alt="Validate"></a>
  <a href="CHANGELOG.md"><img src="https://img.shields.io/badge/changelog-1.3.0-8B5CF6" alt="Changelog"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-8B5CF6" alt="MIT licensed"></a>
</p>

---

## What you get

Four skills:

| Skill | What it does |
|---|---|
| **`purple-quantum-check`** | Find deprecated cryptography in a repo and its live site before Chrome and Edge distrust P-256 CA keys on 15 March 2027. No Phoenix tenant needed |
| **`purple-scan`** | Launch a scan in any of nine domains, read the findings back, and get per-finding remediation guidance |
| **`purple-graph-navigator`** | Explore your code as a knowledge graph — call chains, entry points, blast radius |
| **`purple-dev-flow`** | The day-to-day loop: index what changed, then scan it |

### The nine scan domains

| Domain | Launch | Read findings |
|---|---|---|
| SAST | `sast_scan` | `sast_findings` |
| SCA / SBOM | `scan_sca` | `sca_findings` |
| Secrets | `scan_secret` | `secret_findings` |
| Infrastructure as Code | `iac_scan` | `iac_findings` |
| Container | `container_scan` | `container_findings` |
| Zero-day | `zero_day_scan` | `zero_day_findings` |
| Assessment (OWASP / ASVS) | `run_assessment` | `assessment_findings` |
| Exploit hunt | `exploit_hunt_run` | `exploit_hunt_status` |
| Deep Hunt | `deephunt_start_run` | `deephunt_get_run` |

Or run the standard sweep in one call with `scan_all`.

### Remediation guidance

Ask about a specific finding and you get what it is, where it is, the code around it, and how to
fix it:

```
sast_scan            →  run the scan
sast_findings        →  read the list, copy a finding's "Stable ID"
finding_remediation  →  that one finding: what / where / code / fix
```

Two things worth knowing up front, because they are easy to get wrong:

- Use the **`Stable ID:`** line, not the `ID:` line. They are different values.
- A missing `Fix:` line means **nothing was found**, not "no fix needed". `finding_remediation`
  always ends with `Remediation Availability: RESOLVED | NONE_FOUND` so this is never ambiguous.

Remediation guidance currently covers **SAST findings**. Other domains return findings but no fix
text yet.

---

## Is RSA-2048 broken? No. Check your repo and site for the P-256 deadline

**Short answer:** RSA-2048 is not broken. Nobody has published factors, and the largest public
result is RSA-896. The real deadline is P-256: **Google Chrome and Microsoft Edge stop trusting
certificate chains that contain an ECDSA P-256 CA key on 15 March 2027** (Edge includes WebView2).
NIST says the post-quantum standards ML-KEM (FIPS 203), ML-DSA (FIPS 204) and SLH-DSA (FIPS 205)
remain safe. Deploy the hybrid key exchange X25519MLKEM768 (RFC 10024).

`purple-quantum-check` tells you, for your own code and your own website, which of those dates
applies and what to rotate first. Full guide: [skill README](plugins/purple-security/skills/purple-quantum-check/README.md).

- 📖 Read the analysis: [Is RSA-2048 Broken? No. But P-256 Has a Deadline](https://phoenix.security/blog/is-rsa-2048-broken-p256-deadline/) — Phoenix Security
- ▶️ Watch the walkthrough: <https://youtu.be/CLo-jAIlRoU>

### What it checks

| Mode | Finds | Works for |
|---|---|---|
| **Repo audit** — `pq_repo_audit.py` | P-256 CA and leaf certificates, ES256 JWTs, ECDH P-256 (`secp256r1` / `prime256v1`), standalone X25519, Ed25519, RSA-2048 and RSA-1024, TLS 1.0/1.1, static-RSA, 3DES and RC4 suites, committed private keys, TLS config with no hybrid post-quantum group, AWS TLS policies in Terraform, Terraform JSON and CloudFormation (not in prose files), and settings that switch post-quantum off or set it wrongly (group lists, Go switches, TLS 1.3 off, Kyber drafts, old runtimes, false claims) | Any repo: Node, Python, Go, Java, nginx, Caddy, HAProxy, Terraform |
| **Live probe** — `pq_probe_check.py` | The certificate chain the site actually serves (P-256 CA check), the negotiated key-exchange group, TLS versions, legacy cipher suites, and the CDN in front | Sites on Vercel, Kinsta, Netlify, Cloudflare, CloudFront, Fastly or your own servers |

The probe mode first proves the probe API is reachable, and names the problem when it is not:
a Vercel Authentication or Cloudflare Access login wall, a WAF bot challenge, a SPA rewrite that
swallows `/api/*`, a function timeout, or rate limiting.

### Try it

Install the plugin (see [Install](#install)), then ask:

> Run purple-quantum-check on this repo, then probe www.example.com and tell me what to rotate first.

Or run the scripts directly. They need Python 3 and nothing else:

```bash
S=plugins/purple-security/skills/purple-quantum-check/scripts
python3 $S/pq_repo_audit.py path/to/repo
python3 $S/pq_repo_audit.py path/to/repo --fail-on deadline   # CI gate
python3 $S/pq_probe_check.py --api https://<probe-host>/api/pq-scan --host www.example.com
```

Findings come back in rotation order: (1) leaked keys, (2) public chains with a P-256 CA key,
(3) P-256 leaf keys, (4) code-signing keys, (5) ES256 JWT issuers, (6) SSH keys, then everything
else on its normal cycle. A Docker test bed (`testbed/run-tests.sh`) runs both modes against a
deliberately weak site.

### FAQ

**Is RSA-2048 broken?**
No. Nobody has published a break of RSA-2048. NIST deprecates it after 2030 and disallows it after
2035, and has said a faster timeline is coming. Use RSA-3072 for new roots.

**Is P-256 broken?**
Not publicly. Chrome and Edge are phasing out P-256 CA keys anyway, by 15 March 2027.

**What does Chrome change on 15 March 2027?**
Chrome and Edge stop trusting a site whose certificate chain includes an ECDSA P-256 CA key. An RSA
leaf certificate under a P-256 intermediate still fails, so check the intermediates and the root.

**What should replace P-256?**
For key exchange, the hybrid X25519MLKEM768 from RFC 10024. For certificates, P-384 is the
classical fallback, with RSA-3072 for new roots. Move to ML-DSA where your toolchain supports it.

**Is post-quantum cryptography still safe?**
Yes. NIST said on 3 December 2026 that it is still confident in ML-KEM, ML-DSA and SLH-DSA.

**My site is on Vercel, Kinsta or behind Cloudflare. Can a repo scan find the problem?**
Not fully. The host or CDN terminates TLS, so key exchange and the served chain are set at the
edge. That is why the skill has a live probe mode: it shows what clients actually negotiate.

**Should I rotate all my RSA keys now?**
No. Rotate leaked secrets now, replace P-256 CA chains before 15 March 2027, and rehearse a
signing-key rollover.

**What are the UK and US deadlines?**
UK NCSC: discovery and a plan by 2028, highest-priority migrations by 1 January 2031, full
migration by 2035. US Executive Order 14412 (federal high-value assets): post-quantum key
establishment by 31 December 2030, signatures by 31 December 2031. For public sites, Chrome and
Edge's 15 March 2027 date comes first.

---

## Before you start

`purple-quantum-check` needs none of this. The other three skills need two things:

1. **A Phoenix Purple tenant URL**, e.g. `https://your-tenant.phoenix.security`.
2. **An MCP token** for that tenant — a value beginning `phx_at_`.

   Phoenix issues two different credentials and they are **not** interchangeable.
   **Settings → API keys** gives you an *API key* (`phx_live_…`), which the MCP
   endpoints do **not** accept. Use the **MCP install token** action, which issues a
   90-day `phx_at_…` token, or exchange an API key for one:

   Set the tenant URL first — the exchange expands it, so it has to exist by then:

   ```bash
   export PHX_BASE_URL="https://your-tenant.phoenix.security"
   ```

   Then exchange the key. It is read silently and handed to `curl` over stdin,
   never in argv, where `ps` would show it to every other process on the machine:

   ```bash
   read -rs -p 'phx_live_ API key: ' PHX_LIVE_KEY; echo
   printf 'Authorization: Bearer %s\n' "$PHX_LIVE_KEY" \
     | curl -sS -X POST -H @- \
         -H 'Content-Type: application/json' -d '{}' \
         "$PHX_BASE_URL/api/v1/external/auth/token" | jq -r .accessToken
   unset PHX_LIVE_KEY
   ```

   On the protected MCP endpoints, a bearer whose prefix is not `phx_at_` is
   rejected before it is looked up, so you get a bodiless `401` with nothing in the
   server log — it looks like an outage and is not one.
   `/api/v1/external/auth/token` is the exception: it is a mint route and takes the
   API key, which is what makes the command above work at all.

Keep the resulting token in an environment variable. Every configuration below reads it from there,
so the token never lands in a file you might commit:

```bash
export PHX_MCP_TOKEN="phx_at_..."
```

Add those to your shell profile (`~/.zshrc`, `~/.bashrc`) so they survive a new terminal.

---

## Install

Pick your assistant.

### Claude Code

Claude Code can install the skills as a plugin, in two commands:

```bash
claude plugin marketplace add securityphoenix/purple-phoenix-ai-skills
claude plugin install purple-security@phoenix-purple
```

Check it landed:

```bash
claude plugin list
```

You should see `purple-security@phoenix-purple` with status `enabled`.

Then connect the scanner. Copy [`mcp/claude-code.mcp.json`](mcp/claude-code.mcp.json) to `.mcp.json`
in your project root:

```bash
curl -fsSL https://raw.githubusercontent.com/securityphoenix/purple-phoenix-ai-skills/main/mcp/claude-code.mcp.json -o .mcp.json
```

It reads `PHX_BASE_URL` and `PHX_MCP_TOKEN` from your environment, so there is nothing to edit and
nothing secret in the file. Restart Claude Code.

### Cursor

Copy [`mcp/cursor.mcp.json`](mcp/cursor.mcp.json) to `.cursor/mcp.json` in your project (or
`~/.cursor/mcp.json` for every project), and replace `YOUR-TENANT` with your Phoenix host. The
token comes from `${env:PHX_MCP_TOKEN}`.

Cursor does not install Claude Code plugins. Copy the skills in by hand:

```bash
mkdir -p .cursor/skills
curl -fsSL https://github.com/securityphoenix/purple-phoenix-ai-skills/archive/refs/heads/main.tar.gz \
  | tar -xz --strip-components=4 -C .cursor/skills \
    purple-phoenix-ai-skills-main/plugins/purple-security/skills
```

### VS Code

Copy [`mcp/vscode.mcp.json`](mcp/vscode.mcp.json) to `.vscode/mcp.json` and replace `YOUR-TENANT`.
VS Code prompts you for the token the first time the server starts and stores it securely — so
there is no token in the file either.

### Codex

Codex has **no plugin marketplace**. Merge [`mcp/codex.config.toml`](mcp/codex.config.toml) into
`~/.codex/config.toml` (or `.codex/config.toml` for one project) and replace `YOUR-TENANT`. The
token is read from `PHX_MCP_TOKEN`.

Codex does not load `SKILL.md` files automatically. Clone this repo and point your `AGENTS.md` at
the skill you want:

```markdown
Security scanning: read plugins/purple-security/skills/purple-scan/SKILL.md before scanning.
```

---

## Check it works

Ask your assistant:

> List the Phoenix scan domains available on my tenant.

It should call `list_scan_domains` and come back with the domains your deployment actually has
enabled — which can be fewer than the nine above, since some are gated per deployment.

Then try a real scan:

> Run a SAST scan on `my-repo`, then tell me about the highest-severity finding.

---

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| Assistant says the Phoenix tools do not exist | MCP config not loaded | Restart the assistant after writing the config file |
| `401 Unauthorized`, empty response body | **Wrong credential type** — `PHX_MCP_TOKEN` holds a `phx_live_` API key, not a `phx_at_` access token | `case "$PHX_MCP_TOKEN" in phx_at_*) echo ok;; *) echo wrong-type;; esac` — if it is not `phx_at_`, mint an MCP install token or exchange the key (see **Before you start**) |
| `401 Unauthorized` | Token expired or not exported | Re-export `PHX_MCP_TOKEN`; mint a new token in Phoenix if needed |
| A domain is missing from `list_scan_domains` | Disabled on your deployment | Ask your Phoenix administrator to enable it |
| `finding_remediation` says "not found" | Wrong id | Use the `Stable ID:` line from `sast_findings`, not `ID:` |
| A finding has no `Fix:` line | No guidance resolved for it | Not an error — check `Remediation Availability` |
| Skill does not trigger by name | Plugin not enabled | `claude plugin list`, then `claude plugin enable purple-security@phoenix-purple` |

---

## What is not in this repo

This repo is the **customer-facing** part of Phoenix Purple: skills, the Claude Code plugin, and
MCP configuration. Deliberately not included:

- The Phoenix Purple backend itself.
- The full installation pack — connector, reverse proxy, CI templates, SBOM ingest client, session
  hooks and the `purple` CLI. Ask Phoenix Security if you need those.
- Internal test harnesses and QA reports.

Some of the skills' **REST fallback** steps reference a `scripts/purple` CLI that ships with the
full pack, not with this repo. The MCP path — the one these instructions set up — does not need
it.

---

## Support

- Issues with these skills: [open an issue](https://github.com/securityphoenix/purple-phoenix-ai-skills/issues)
- Phoenix Purple product: <https://phoenix.security>

---

<p align="center">
  <img src="artefacts/Phoenix-Purple.png" alt="Phoenix Purple" width="140">
</p>

<p align="center">
  <sub><b>Security in agent. Security from generation to remediation.</b><br>MIT licensed · © 2026 Phoenix Security</sub>
</p>
