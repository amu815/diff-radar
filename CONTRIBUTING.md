# Contributing to `diff-radar`

Thank you for contributing to `diff-radar`! We keep the tool **zero-dependency**, **100% offline**, and **blazingly fast**, and we welcome new language risk rules, framework detectors, output formats, and parser edge-case fixes.

## Quick Setup

```bash
git clone https://github.com/amu815/diff-radar.git
cd diff-radar
npm install
npm run typecheck
npm test
```

Requirements:
- Node.js `>= 18.18.0`
- Zero runtime dependencies (keep `dependencies` empty in `package.json`; use `node:*` built-ins only)

## Great Ways to Contribute

Look for `good first issue` tickets, or submit PRs for:

1. **Language-Specific Risk Rules** (`src/analyzers/rules.ts`) — Add high-signal rules for Go, Rust, Python, Ruby, Java, C#, or Terraform/Kubernetes diffs.
2. **Test-Integrity Detectors** — Improve detection of skipped, weakened, or deleted assertions across additional test frameworks (RSpec, JUnit, PHPUnit, Go testing, Rust `#[ignore]`).
3. **Export / Breaking-Change Detectors** — Enhance public API removal detection for GraphQL schemas, OpenAPI specs, Protobuf `.proto` files, and SQL migrations.
4. **SARIF / Checkstyle Exporters** — Add machine-readable output formats for IDE and code-review platforms.

## Guidelines

- Pass `npm run typecheck` and `npm test` locally before opening a PR.
- Keep false positives low: every new rule needs both triggering and benign non-triggering test cases.
- Construct synthetic secret test strings dynamically (never commit literal key prefixes).
- Keep `diff-radar mcp` stdout strictly valid NDJSON JSON-RPC 2.0 (diagnostics to `stderr` only).
