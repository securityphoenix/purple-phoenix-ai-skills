# Changelog

All notable changes to the Phoenix Purple skills are documented here.

Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
Versioning follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

The version here tracks the **skills and plugin**, not the Phoenix Purple backend.

---

## [1.3.0] — 2026-12-08

### Added

- **AWS policy checks for Terraform, Terraform JSON and CloudFormation** in `purple-quantum-check`
  (new module `scripts/pq_iac.py`). The repo audit reads ELB, CloudFront, API Gateway and ACM
  settings. It flags old TLS policies, listeners with no policy of their own, P-256 ACM certificates and
  policies with no hybrid post-quantum. It ignores comments and prose files. The new low rule
  `PQ-IAC-OLD-POLICY` flags a CloudFront policy older than `TLSv1.2_2021`. `TLSv1.2_2025` is current.
- **Post-quantum misconfiguration checks** in `purple-quantum-check`. The repo audit now finds
  settings that switch post-quantum off or set it wrongly: group lists with no hybrid group,
  Go switches (`GODEBUG`, `//go:debug`, `go.mod`, k8s), TLS 1.3 off, Kyber draft names, pure ML-KEM, a classical group before the
  hybrid, ML-DSA on public TLS, old Go, Node (22.20+ in Node 22, 24.5+ in Node 24, or 25+ needed) and OpenSSL versions, a language image on an old Debian or Ubuntu base that installs a TLS server (low), edge-to-origin hops and false
  quantum-safe claims. The misconfiguration checks skip prose files (`.md`, `.rst`, `.txt` and
  similar), except for group lists and false claims. In doc comments, the checks do not report a
  `high` finding for a `GODEBUG` variable or a draft name in plain text. They still report group lists,
  `//go:debug` lines and other findings, such as TLS 1.3 off.
- **`COMPATIBILITY.md`**: which clients send `X25519MLKEM768`, who the P-256 CA rule affects and
  what the scripts need.

### Fixed

- **The probe check no longer reports `BLOCKED` CORS** for a page on the API's own origin. The
  same-origin verdict follows redirects. A bad port in `--api` or `--origin` exits 2.
- **The probe check exits 4 when a gate is unknown.** An old probe runtime (no ML-KEM) now gives
  `no_hybrid_pq: null` and `"inconclusive": true`, not a failed gate. Exit codes: 0 pass, 2 API not
  usable, 3 gate failed, 4 inconclusive.
- **Group and protocol lists are read the way servers read them.** Inline comments, YAML items at the
  key's indent, Apache `SSLProtocol` tokens, `DEFAULT` and `-group` entries. A `//` comment in a
  `go.mod` `godebug` block and a prefixed Python docstring no longer give a `high` finding.

---

## [1.2.1] — 2026-12-07

### Added

- **A README for `purple-quantum-check`**: what it checks, quick start, rotation order, a real
  example, the test bed and a FAQ.

### Changed

- **Marketplace description** names all four skills, and says `purple-quantum-check` needs no
  Phoenix tenant.

### Fixed

- **Links and install commands pointed at the old repository name.** The repository is now
  `securityphoenix/purple-phoenix-ai-skills`. The Cursor install command extracted a folder that
  no longer exists, so it copied nothing. Every link and command now uses the current name.
- **`purple-quantum-check` reported its own files** when installed inside the project it audits.
  It now skips its own folder.

## [1.2.0] — 2026-12-07

### Added

- **`purple-quantum-check` skill.** Finds deprecated and at-risk cryptography before the P-256
  deadline. Chrome and Edge stop trusting certificate chains with an ECDSA P-256 CA key on
  15 March 2027.
  - **Repo audit** (`pq_repo_audit.py`): P-256 CA and leaf certificates, ES256 JWTs, ECDH P-256,
    standalone X25519, Ed25519, RSA-2048 and RSA-1024, TLS 1.0/1.1, static-RSA and 3DES suites,
    and committed private keys. Findings come in rotation order with a fix for each. A
    `--fail-on deadline` flag turns it into a pre-merge gate.
  - **Live probe check** (`pq_probe_check.py`): proves a quantum-readiness probe API is reachable
    on Vercel, Kinsta, Netlify or behind Cloudflare, names the reason when it is not (login wall,
    WAF challenge, wrong path, timeout), then reports the served chain, negotiated key exchange,
    TLS versions and legacy suites of the target site.
  - **Docker test bed**: a deliberately weak TLS site, the probe API and a sample repo, with one
    script that tests both modes.

## [1.1.0] — 2026-09-08

First public release of the Purple skills as a standalone, installable package.

### Added

- **Claude Code plugin and marketplace.** `purple-security@phoenix-purple` installs all three
  skills in two commands — no copying files into your project.
- **MCP configuration for four assistants** — Claude Code, Cursor, VS Code and Codex. Every one
  reads the token from the environment or prompts for it securely, so no configuration file in
  this repo ever holds a credential.
- **Codex support.** Codex has no plugin marketplace, so it gets an equivalent MCP registration
  for `~/.codex/config.toml`.
- **Per-finding remediation guidance in `purple-scan`.** Ask about one SAST finding and get what
  it is, where it is, the surrounding code, and how to fix it — with an explicit
  `Remediation Availability` line so "no fix text" is never confused with "no fix needed".
- **Code snippets in findings lists.** `sast_findings` can now attach the code for each finding.
  Total snippet size is capped, and the response says so when the cap is reached rather than
  silently dropping code.

### Fixed

- **All three skills were loading without their name and description.** A formatting error in each
  skill's header meant every header field was discarded when the skill loaded. Corrected.
- **`purple-scan` named the wrong identifier for remediation lookups.** A SAST finding carries two
  ids, and the documentation pointed at the one that cannot be used to look up its remediation —
  so the lookup could never succeed. It now names the right one and explains the difference.

### Changed

- **`purple-scan` separates remediation guidance from automated fix patches.** These are different
  features with different readiness: guidance works today; generated fix patches are not enabled
  on any deployment yet. The skill previously led with the one that does not work.

---

## Earlier

These skills shipped inside the Phoenix Purple installation pack before this repository existed.
Their history is not reproduced here; this changelog starts at the first standalone release.
