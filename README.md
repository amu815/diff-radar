<p align="center">
  <img src="assets/social-preview.png" alt="diff-radar — Review 20-file AI diffs by risk, not alphabet" width="100%" />
</p>

<h1 align="center">diff-radar</h1>

<p align="center">
  <strong>Review 20-file AI diffs by risk, not alphabet — zero dependencies, zero API keys, 100% offline.</strong><br/>
  Parse any Git diff in milliseconds to catch deleted/skipped tests, AI truncation placeholders, breaking API/DB changes, swallowed errors, and security regressions — in your terminal, an interactive dark-mode HTML reviewer, PR Markdown, or MCP server.
</p>

<p align="center">
  <a href="README.ja.md">日本語 README</a> ·
  <a href="#quick-start">Quick Start</a> ·
  <a href="#21-deterministic-risk--ai-slop-rules">21 Risk Rules</a> ·
  <a href="#interactive-html--pr-markdown">HTML &amp; Markdown</a> ·
  <a href="#mcp-server--cross-agent-skill">MCP &amp; Skill</a> ·
  <a href="CONTRIBUTING.md">Contributing</a>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/dependencies-0-10b981?style=flat-square" alt="Zero Dependencies" />
  <img src="https://img.shields.io/badge/node-%3E%3D18.18-38bdf8?style=flat-square" alt="Node.js 18.18+" />
  <img src="https://img.shields.io/badge/offline-100%25%20local-6366f1?style=flat-square" alt="100% Offline" />
  <img src="https://img.shields.io/badge/license-MIT-94a3b8?style=flat-square" alt="MIT License" />
</p>

---

## Why `diff-radar`?

When Claude Code, Codex, Cursor, or a teammate modifies 18 files in 3 minutes, `git diff` sorts them **alphabetically** — burying a `DROP TABLE`, a disabled TLS check, a silently skipped test (`it.skip`), or a `// ... rest of existing code ...` AI truncation placeholder between lockfiles and docs.

`diff-radar` parses the unified diff **locally in milliseconds** — with **zero LLM API calls, zero network access, and zero runtime dependencies** — and tells you:
1. **Verdict & Risk Score (`0–100`)**: `BLOCK`, `REVIEW CAREFULLY`, or `LOOKS GOOD`
2. **Recommended Reading Order (`#1 → #N`)**: Highest blast-radius files first; lockfiles & docs automatically sunk to the bottom
3. **21 High-Signal Risk & AI-Slop Findings**: Exact `file:line`, `+`/`-` diff evidence (with secrets redacted), and concrete remediation

---

## Instant Demo Output

Try the built-in 10-file multi-layer AI-generated PR right away with `npx diff-radar --demo`:

<p align="center">
  <img src="assets/radar-demo.svg" alt="diff-radar Demo Risk Card SVG" width="100%" />
</p>

Example terminal output (`npx diff-radar --demo`):

```text
╭──────────────────────────────────────────────────────────────────────────╮
│  DIFF-RADAR v0.1.0  ·  Local Risk-Ranked Diff & AI-PR Reviewer           │
╰──────────────────────────────────────────────────────────────────────────╯
   RISK 100/100 [BLOCK]    10 files  +59/-18  ~32 min review
  Source: demo: AI-generated PR (10 files)   Hash: ce73b23f33fb   Findings: 7 critical, 8 high, 4 medium, 3 low

  6-CATEGORY RISK RADAR
  ────────────────────────────────────────────────────────────────────────────
  Security       ██████████  6    Data & Schema  ███░░░░░░░  2
  Test Integrity █████░░░░░  3    API & Deps     ███████░░░  4
  Reliability    ███░░░░░░░  2    AI-Slop        ████████░░  5

  RECOMMENDED REVIEWER READING ORDER (#1 → #10)
  ────────────────────────────────────────────────────────────────────────────
  #1  [CRIT 100]  src/auth/verify-token.ts  (+4/-4, ~6m) [sensitive:auth, risk:security]
  #2  [CRIT  87]  src/billing/invoice-query.ts  (+5/-4, ~5m) [sensitive:billing, risk:security]
  #3  [CRIT  82]  db/migrations/20261231_drop_legacy_sessions.sql  (+6/-0, ~4m) [sensitive:db, risk:schema]
  #4  [HIGH  66]  src/api/routes.ts  (+3/-3, ~4m) [surface:api, risk:api]
  #5  [HIGH  60]  tests/billing.test.ts  (+1/-3, ~3m) [test, sensitive:billing]
  #6  [HIGH  56]  src/ui/render-note.tsx  (+5/-2, ~5m) [risk:security, risk:hygiene]
  #7  [HIGH  56]  package.json  (+4/-2, ~3m) [surface:infra, risk:api]
  #8  [MED   28]  src/utils/format-currency.ts  (+23/-0, ~3m) [risk:testing, risk:hygiene]
  #9  [LOW    1]  package-lock.json  (+5/-0, <1m) [noise — skim last]
  #10 [LOW    1]  docs/changelog.md  (+3/-0, <1m) [noise — skim last]
```

---

## Quick Start

```bash
# Review uncommitted & staged changes in the current Git repository
npx diff-radar

# Review only staged changes (great for pre-commit hooks)
npx diff-radar --staged --fail-on high

# Review a feature branch against main
npx diff-radar main..HEAD

# Open a self-contained interactive dark-mode HTML diff reviewer
npx diff-radar main..HEAD --html review.html

# Generate a ready-to-paste GitHub PR review comment
npx diff-radar main..HEAD --markdown

# Pipe any unified diff via stdin (e.g. from GitHub CLI `gh pr diff`)
gh pr diff 42 | npx diff-radar --stdin

# Preview the built-in 10-file AI-generated PR demo
npx diff-radar --demo
```

*(Before npm publication, run directly via `npx github:amu815/diff-radar --demo` or clone and build from source.)*

---

## 21 Deterministic Risk & AI-Slop Rules

Every rule runs deterministically on the unified diff with zero network calls and strict low-false-positive testing:

| Category | Rule ID | Severity | What it catches |
| :--- | :--- | :---: | :--- |
| **Security** | `SEC-CREDENTIAL-ADDED` | CRITICAL | Hardcoded API keys, tokens, or PEM keys added in `+` lines (auto-redacted in output) |
| **Security** | `SEC-DANGEROUS-EXEC` | CRITICAL | Added `eval(`, `new Function(`, `execSync(`, `shell: true`, `os.system(`, `curl \| bash` |
| **Security** | `SEC-SQL-INJECTION` | CRITICAL | Interpolated/concatenated SQL (`SELECT ... ${...}`, Python `f"SELECT ... {`, `"SELECT " +`) |
| **Security** | `SEC-XSS-UNSAFE-HTML` | HIGH | Added `dangerouslySetInnerHTML`, `.innerHTML =`, `v-html`, `document.write(` |
| **Security** | `SEC-AUTH-CORS-WEAKENED` | CRITICAL/HIGH | `rejectUnauthorized: false`, `verify=False`, wildcard CORS `*`, `0.0.0.0` bind, or deleted auth checks |
| **Security** | `SEC-INFRA-PERMISSION-WEAKENED` | CRITICAL/HIGH | Added IAM wildcard actions, privileged/root Kubernetes workloads, or GitHub Actions `write-all` / `pull_request_target` (literal, diff-local review signals) |
| **Data & Schema** | `SCHEMA-DESTRUCTIVE-SQL` | CRITICAL | `DROP TABLE`, `DROP COLUMN`, `TRUNCATE`, `ALTER TABLE ... DROP`, or unfiltered `DELETE FROM` |
| **Data & Schema** | `SCHEMA-INFRA-CONFIG` | HIGH/MEDIUM | Edits to `Dockerfile`, Terraform/k8s, `.env*`, `.mcp.json`, `.claude/settings.json`, `AGENTS.md`, `CLAUDE.md` |
| **API & Deps** | `API-BREAKING-REMOVAL` | HIGH | Removed public exports (`export`, `pub fn`, `def`) or HTTP routes without re-export |
| **API & Deps** | `DEP-SUPPLY-CHAIN` | CRITICAL/MEDIUM | Added `preinstall`/`postinstall` scripts in `package.json` or newly added dependencies |
| **Reliability** | `REL-SWALLOWED-ERROR` | HIGH | Empty `catch {}`, `.catch(() => {})`, or `except: pass` silently discarding failures |
| **Reliability** | `REL-GUARD-REMOVED` | HIGH/MEDIUM | Removed `throw`, `try`, or null/auth guard clauses in `-` lines without replacement |
| **Reliability** | `REL-ASYNC-HAZARD` | MEDIUM | Dropped `await` on previously awaited calls or unbounded `while (true)` / uncleaned `setInterval` |
| **Test Integrity** | `TEST-DELETED-OR-SKIPPED` | CRITICAL/HIGH | Deleted test files, removed test cases, or newly added `.skip(`, `.only(`, `xit`, `@pytest.mark.skip`, `#[ignore]`, `t.Skip` |
| **Test Integrity** | `TEST-ASSERTION-WEAKENED` | HIGH | Net reduction in assertions (`expect(`, `assert`, `t.Error`, `t.Fatal`) inside a modified test file |
| **Test Integrity** | `TEST-UNTESTED-SRC` | MEDIUM | Production source files with `>=15` added lines and zero matching test updates in the diff |
| **AI-Slop** | `SLOP-AI-TRUNCATION` | CRITICAL/HIGH | AI truncation placeholders (`// ... existing code ...`, `// ... rest of implementation`, `# ... unchanged ...`) |
| **AI-Slop** | `SLOP-LINT-BYPASS` | MEDIUM | Newly added `@ts-ignore`, `@ts-expect-error`, `eslint-disable`, `# noqa`, `# type: ignore`, `#[allow(...)]`, `// nolint` |
| **AI-Slop** | `SLOP-DEBUG-LEFTOVER` | LOW/MEDIUM | Newly added `console.log(`, `debugger;`, `breakpoint()`, `pdb.set_trace()` |
| **AI-Slop** | `SLOP-TYPE-ESCAPE` | LOW | Newly added `: any`, `as any`, `as unknown as` in TypeScript |
| **AI-Slop** | `SLOP-TODO-ADDED` | LOW | Newly added `TODO`, `FIXME`, `HACK`, `NotImplementedError` |


Infrastructure permission findings are review signals based on the added side
of the visible unified diff. They do not resolve effective IAM policy,
Kubernetes admission policy, workflow token permissions, or templated values.
An explicitly visible deny-only IAM hunk is not treated as an allow grant.

---

## Interactive HTML & PR Markdown

- **`--html review.html`**: Generates a single, offline dark-mode HTML reviewer (zero CDN/external requests, strict XSS escaping) featuring:
  - SVG Risk Gauge + Verdict Banner + Category KPI cards
  - **Persistent Reviewer Checklist** (check off each file as you review it; saved in `localStorage` per `diffHash`)
  - Severity/category/search filters + toggle to hide low-risk lockfile/doc noise
  - **Expandable Unified Diff Hunks** with color-coded `+`/`-` lines and **inline risk warning callouts** right underneath offending lines
- **`--markdown`**: Outputs a ready-to-paste GitHub PR summary with verdict, Reading Order table, and collapsible detailed findings.
- **`--svg radar.svg`**: Exports a crisp `860x400` dark-theme SVG risk card.
- **`--fail-on critical|high|medium|low`**: Exits with code `1` when findings meet or exceed the threshold (ideal for local git pre-commit / pre-push hooks).

---

## MCP Server & Cross-Agent Skill

Let your coding agent self-review its OWN uncommitted diff before telling you "all done"!

### Built-in Read-Only MCP Server (`diff-radar mcp`)

Exposes 3 compact tools over strict NDJSON stdio JSON-RPC 2.0:
- `radar_review_diff` — Review staged, uncommitted, or branch-range changes in a repository
- `radar_review_patch` — Analyze any raw unified diff string directly
- `radar_reading_order` — Return the prioritized reviewer reading queue + top blocking findings

Add to `.mcp.json` (Claude Code / Cursor / Antigravity):

```json
{
  "mcpServers": {
    "diff-radar": {
      "command": "npx",
      "args": ["-y", "diff-radar", "mcp"]
    }
  }
}
```

Or `~/.codex/config.toml` (OpenAI Codex CLI):

```toml
[mcp_servers.diff-radar]
command = "npx"
args = ["-y", "diff-radar", "mcp"]
```

### Install the Bundled Cross-Agent `SKILL.md`

```bash
npx diff-radar skill --install claude       # .claude/skills/diff-radar/SKILL.md
npx diff-radar skill --install codex        # .agents/skills/diff-radar/SKILL.md
npx diff-radar skill --install antigravity  # .agent/skills/diff-radar/SKILL.md
npx diff-radar skill --install cursor       # .cursor/skills/diff-radar/SKILL.md
```

---

## CLI Reference

```bash
diff-radar [range] [--staged] [--demo] [--file <path>] [--stdin] [--cwd <dir>] [--html <path>] [--svg <path>] [--markdown] [--json] [--no-color] [--fail-on critical|high|medium|low]
diff-radar mcp
diff-radar skill [--print] [--install claude|codex|antigravity|cursor] [--global]
```

### Run from Source

```bash
git clone https://github.com/amu815/diff-radar.git
cd diff-radar
npm install
npm run typecheck
npm test
node dist/cli.js --demo
```

---

## Related Zero-Dep Tools

Part of a small suite of local-first, zero-dependency developer & AI-agent engineering tools:
- **[`ctx-xray`](https://github.com/amu815/ctx-xray)** — Before turn 1: X-Ray `AGENTS.md`, `CLAUDE.md`, Skills, Hooks & `.mcp.json` for startup token tax, config drift, and hidden Unicode prompt injections.
- **[`mcp-sieve`](https://github.com/amu815/mcp-sieve)** — During turns: Cut MCP tool-schema context bloat by up to 99% with a lazy-loading stdio gateway & tool firewall.
- **`diff-radar`** — Before commit/merge: Review multi-file & AI-generated diffs by risk, not alphabet.

## Contributing & License

New language rules (Go, Rust, Python, Java, Terraform), framework test-integrity detectors, and SARIF exporters are very welcome — see [CONTRIBUTING.md](CONTRIBUTING.md) and our `good first issue` list.

MIT © [amu815](https://github.com/amu815)
