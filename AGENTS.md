# AGENTS.md — diff-radar

## Project Overview
`diff-radar` is a zero-dependency, offline TypeScript CLI and stdio MCP server that ranks Git diffs and AI-generated pull requests by risk across 20 deterministic rules.

## Constraints
- Keep zero runtime dependencies (`node:*` built-ins only; never add entries to `dependencies` in `package.json`).
- Invoke `git` exclusively via `execFileSync('git', args, { shell: false })` and validate refs against flag injection.
- Keep `diff-radar mcp` stdout strictly valid NDJSON JSON-RPC 2.0 (write diagnostics to `stderr` only).
- Build synthetic secret test fixtures dynamically; never commit literal credential prefixes.

## Commands
- Install dev dependencies: `npm install`
- Typecheck: `npm run typecheck`
- Build & run all tests: `npm test`
- Run demo: `node dist/cli.js --demo`
