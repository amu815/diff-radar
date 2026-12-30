---
name: diff-radar
description: Run offline risk-ranked Git diff & AI-PR self-review before committing, opening a PR, or approving multi-file changes. Catches deleted/skipped tests, weakened assertions, hardcoded secrets, SQLi/XSS/exec sinks, breaking API/DB removals, and AI code-truncation placeholders.
---

# Diff Radar — Risk-Ranked Git Diff & AI-PR Reviewer

Use `diff-radar` whenever you:
1. Finish a multi-file coding task and are about to run `git commit` or open a Pull Request.
2. Are asked to review a local branch, staged diff, commit range, or unified `.patch` file.
3. Need a prioritized **Reviewer Reading Order** that surfaces high-blast-radius changes first and sinks lockfiles/generated noise to the bottom.

## Quick CLI Commands

```bash
# Audit current uncommitted + staged changes (falls back to HEAD~1..HEAD if clean)
npx diff-radar

# Audit staged changes before committing, failing if any high/critical issue exists
npx diff-radar --staged --fail-on high

# Review a feature branch against main and generate a PR review comment
npx diff-radar main..HEAD --markdown

# Machine-readable JSON report or interactive offline HTML review queue
npx diff-radar main..HEAD --json
npx diff-radar main..HEAD --html review-radar.html --svg review-card.svg
```

## MCP Tools (when connected via `diff-radar mcp`)

- `radar_reading_order`: Call **first** on large diffs to get the risk-ranked file queue (`#1..#N`) and top blocking findings without flooding context.
- `radar_review_diff`: Full structured audit of working tree, `--staged`, or `range` (`main..HEAD`).
- `radar_review_patch`: Audit a raw unified diff string before applying it.

## Mandatory AI Self-Review Gate Before Concluding Work

If `diff-radar` reports `BLOCK` or any `critical` / `high` finding on your own changes, fix them **before** reporting completion:

- **`SLOP-AI-TRUNCATION`**: Never leave `// ... rest of existing code ...` or `# ... unchanged ...` placeholders — restore all elided code immediately.
- **`TEST-DELETED-OR-SKIPPED` / `TEST-ASSERTION-WEAKENED`**: Never pass CI by adding `.skip`, `.only`, `#[ignore]`, `@pytest.mark.skip`, or deleting failing `expect()`/`assert` calls. Fix the underlying bug.
- **`SEC-*` & `SCHEMA-DESTRUCTIVE-SQL`**: Remove hardcoded credentials, parameterize interpolated SQL, remove `rejectUnauthorized: false` / `shell: true`, and double-check `DROP TABLE` / unfiltered `DELETE FROM`.
- **`API-BREAKING-REMOVAL` & `DEP-SUPPLY-CHAIN`**: Verify removed exports/routes have no remaining callers and audit any newly added dependencies or `postinstall` hooks.
- **`REL-SWALLOWED-ERROR` & `SLOP-LINT-BYPASS`**: Replace empty `catch {}` blocks and `@ts-ignore` / `eslint-disable` suppressions with proper error handling and types.
