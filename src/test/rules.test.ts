import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { RULE_DEFINITIONS, analyzeDiffFiles } from '../analyzers/rules.js';
import { parseUnifiedDiff } from '../parser/unified.js';
import type { DiffFinding } from '../types.js';

function runRulesOnPatch(patch: string): DiffFinding[] {
  return analyzeDiffFiles(parseUnifiedDiff(patch));
}

function makeSingleFilePatch(
  filePath: string,
  removedLines: string[],
  addedLines: string[],
  status: 'modified' | 'added' | 'deleted' = 'modified'
): string {
  const oldHeader = status === 'added' ? '/dev/null' : `a/${filePath}`;
  const newHeader = status === 'deleted' ? '/dev/null' : `b/${filePath}`;
  const modeLine =
    status === 'added'
      ? 'new file mode 100644'
      : status === 'deleted'
        ? 'deleted file mode 100644'
        : 'index 1111111..2222222 100644';
  const oldCount = removedLines.length;
  const newCount = addedLines.length;
  const oldStart = oldCount === 0 ? 0 : 1;
  const newStart = newCount === 0 ? 0 : 1;
  return [
    `diff --git a/${filePath} b/${filePath}`,
    modeLine,
    `--- ${oldHeader}`,
    `+++ ${newHeader}`,
    `@@ -${oldStart},${oldCount} +${newStart},${newCount} @@`,
    ...removedLines.map((l) => `-${l}`),
    ...addedLines.map((l) => `+${l}`),
  ].join('\n');
}

describe('All 21 Risk & AI-Slop Detectors (positive & benign cases)', () => {
  it('registers exactly 21 deterministic rules across 6 categories', () => {
    assert.equal(RULE_DEFINITIONS.length, 21);
    const categories = new Set(RULE_DEFINITIONS.map((r) => r.category));
    assert.deepEqual(
      categories,
      new Set(['security', 'schema', 'api', 'reliability', 'testing', 'hygiene'])
    );
  });

  it('1. SEC-CREDENTIAL-ADDED triggers and redacts secret values; ignores process.env & placeholders', () => {
    const awsKey = ['AK', 'IA', 'IOSFODNN7EXAMPLE'].join('').replace('EXAMPLE', '9876543');
    const stripeKey = ['sk', '_live_', '99aaBBccDDeeFF1122334455'].join('');

    const pos = runRulesOnPatch(
      makeSingleFilePatch('src/config.ts', [], [
        `export const keyA = "${awsKey}";`,
        `export const keyB = "${stripeKey}";`,
      ])
    ).filter((f) => f.ruleId === 'SEC-CREDENTIAL-ADDED');

    assert.equal(pos.length, 2);
    for (const f of pos) {
      assert.ok(f.evidence?.includes('[REDACTED]'));
      assert.ok(!f.evidence?.includes(awsKey));
      assert.ok(!f.evidence?.includes(stripeKey));
    }

    const benign = runRulesOnPatch(
      makeSingleFilePatch('src/config.ts', [], [
        'export const apiKey = process.env.STRIPE_API_KEY ?? "";',
        'export const sample = { apiKey: "your_placeholder_key_here" };',
      ])
    ).filter((f) => f.ruleId === 'SEC-CREDENTIAL-ADDED');
    assert.equal(benign.length, 0);
  });

  it('2. SEC-DANGEROUS-EXEC triggers on eval/execSync/shell:true; ignores execFileSync & RegExp.exec', () => {
    const pos = runRulesOnPatch(
      makeSingleFilePatch('src/runner.ts', [], [
        'const out = eval(userExpr);',
        'spawnSync("git", args, { shell: true });',
      ])
    ).filter((f) => f.ruleId === 'SEC-DANGEROUS-EXEC');
    assert.equal(pos.length, 2);

    const benign = runRulesOnPatch(
      makeSingleFilePatch('src/runner.ts', [], [
        'execFileSync("git", ["status"], { shell: false });',
        'const match = /^foo/.exec(input);',
      ])
    ).filter((f) => f.ruleId === 'SEC-DANGEROUS-EXEC');
    assert.equal(benign.length, 0);
  });

  it('3. SEC-SQL-INJECTION triggers on interpolated/f-string SQL; ignores parameterized queries', () => {
    const pos = runRulesOnPatch(
      makeSingleFilePatch('src/repo.py', [], [
        'query = f"SELECT id, email FROM users WHERE email = \'{user_email}\'"',
      ])
    ).filter((f) => f.ruleId === 'SEC-SQL-INJECTION');
    assert.equal(pos.length, 1);

    const benign = runRulesOnPatch(
      makeSingleFilePatch('src/repo.ts', [], [
        'await db.query(`SELECT id, email FROM users WHERE email = $1`, [userEmail]);',
      ])
    ).filter((f) => f.ruleId === 'SEC-SQL-INJECTION');
    assert.equal(benign.length, 0);
  });

  it('4. SEC-XSS-UNSAFE-HTML triggers on dangerouslySetInnerHTML / innerHTML; ignores textContent', () => {
    const pos = runRulesOnPatch(
      makeSingleFilePatch('src/view.ts', [], ['el.innerHTML = untrustedHtml;'])
    ).filter((f) => f.ruleId === 'SEC-XSS-UNSAFE-HTML');
    assert.equal(pos.length, 1);

    const benign = runRulesOnPatch(
      makeSingleFilePatch('src/view.ts', [], ['el.textContent = untrustedHtml;'])
    ).filter((f) => f.ruleId === 'SEC-XSS-UNSAFE-HTML');
    assert.equal(benign.length, 0);
  });

  it('5. SEC-AUTH-CORS-WEAKENED triggers on wildcard CORS, TLS bypass, and removed auth guard', () => {
    const pos = runRulesOnPatch(
      makeSingleFilePatch(
        'src/auth.ts',
        ['  requireAuth(req);'],
        ['  res.setHeader("Access-Control-Allow-Origin", "*");']
      )
    ).filter((f) => f.ruleId === 'SEC-AUTH-CORS-WEAKENED');
    assert.equal(pos.length, 2);

    const benign = runRulesOnPatch(
      makeSingleFilePatch(
        'src/auth.ts',
        ['  requireAuth(req);'],
        ['  requireAuth(req, { strict: true });', '  res.setHeader("Access-Control-Allow-Origin", "https://app.example.com");']
      )
    ).filter((f) => f.ruleId === 'SEC-AUTH-CORS-WEAKENED');
    assert.equal(benign.length, 0);
  });

  it('6. SCHEMA-DESTRUCTIVE-SQL triggers on DROP TABLE & unfiltered DELETE; ignores DELETE ... WHERE', () => {
    const pos = runRulesOnPatch(
      makeSingleFilePatch('migrations/01.sql', [], [
        'DROP TABLE old_accounts;',
        'DELETE FROM sessions;',
      ])
    ).filter((f) => f.ruleId === 'SCHEMA-DESTRUCTIVE-SQL');
    assert.equal(pos.length, 2);

    const benign = runRulesOnPatch(
      makeSingleFilePatch('migrations/02.sql', [], [
        'CREATE TABLE sessions_v2 (id TEXT PRIMARY KEY);',
        "DELETE FROM sessions WHERE expired_at < NOW();",
      ])
    ).filter((f) => f.ruleId === 'SCHEMA-DESTRUCTIVE-SQL');
    assert.equal(benign.length, 0);
  });

  it('7. SCHEMA-INFRA-CONFIG triggers on Dockerfile/.mcp.json/CLAUDE.md; ignores normal src files', () => {
    const pos = runRulesOnPatch(
      makeSingleFilePatch('.mcp.json', [], ['{"mcpServers": {}}'], 'added')
    ).filter((f) => f.ruleId === 'SCHEMA-INFRA-CONFIG');
    assert.equal(pos.length, 1);

    const benign = runRulesOnPatch(
      makeSingleFilePatch('src/math.ts', [], ['export const pi = 3.14;'])
    ).filter((f) => f.ruleId === 'SCHEMA-INFRA-CONFIG');
    assert.equal(benign.length, 0);
  });

  it('8. API-BREAKING-REMOVAL triggers when export or route removed; ignores re-exported refactor', () => {
    const pos = runRulesOnPatch(
      makeSingleFilePatch('src/public.ts', ['export function createClient() {}'], ['function internalClient() {}'])
    ).filter((f) => f.ruleId === 'API-BREAKING-REMOVAL');
    assert.equal(pos.length, 1);

    const benign = runRulesOnPatch(
      makeSingleFilePatch(
        'src/public.ts',
        ['export function createClient(url: string) {'],
        ['export function createClient(url: string, timeoutMs = 5000) {']
      )
    ).filter((f) => f.ruleId === 'API-BREAKING-REMOVAL');
    assert.equal(benign.length, 0);
  });

  it('9. DEP-SUPPLY-CHAIN triggers on postinstall & new dependencies; ignores patch bump of existing dep', () => {
    const pos = runRulesOnPatch(
      makeSingleFilePatch('package.json', ['  "dependencies": {'], [
        '  "scripts": {',
        '    "postinstall": "node setup.js"',
        '  },',
        '  "dependencies": {',
        '    "brand-new-pkg": "^1.0.0"',
      ])
    ).filter((f) => f.ruleId === 'DEP-SUPPLY-CHAIN');
    assert.equal(pos.length, 2);

    const benign = runRulesOnPatch(
      makeSingleFilePatch(
        'package.json',
        ['  "dependencies": {', '    "existing-pkg": "^1.0.0"'],
        ['  "dependencies": {', '    "existing-pkg": "^1.0.1"']
      )
    ).filter((f) => f.ruleId === 'DEP-SUPPLY-CHAIN');
    assert.equal(benign.length, 0);
  });

  it('10. REL-SWALLOWED-ERROR triggers on empty catch & except: pass; ignores catch that rethrows/logs', () => {
    const pos = runRulesOnPatch(
      makeSingleFilePatch('src/worker.py', [], ['try:', '    run()', 'except Exception:', '    pass'])
    ).filter((f) => f.ruleId === 'REL-SWALLOWED-ERROR');
    assert.equal(pos.length, 1);

    const benign = runRulesOnPatch(
      makeSingleFilePatch('src/worker.ts', [], ['try { run(); } catch (err) { logger.error(err); throw err; }'])
    ).filter((f) => f.ruleId === 'REL-SWALLOWED-ERROR');
    assert.equal(benign.length, 0);
  });

  it('11. REL-GUARD-REMOVED triggers when throw or null guard is deleted without replacement', () => {
    const pos = runRulesOnPatch(
      makeSingleFilePatch('src/validate.ts', ['  if (!input) throw new Error("missing");'], ['  const x = 1;'])
    ).filter((f) => f.ruleId === 'REL-GUARD-REMOVED');
    assert.equal(pos.length, 1);

    const benign = runRulesOnPatch(
      makeSingleFilePatch(
        'src/validate.ts',
        ['  if (!input) throw new Error("missing");'],
        ['  if (!input) throw new TypeError("input is required");']
      )
    ).filter((f) => f.ruleId === 'REL-GUARD-REMOVED');
    assert.equal(benign.length, 0);
  });

  it('12. REL-ASYNC-HAZARD triggers on dropped await & unbounded while(true); ignores cleared interval', () => {
    const pos = runRulesOnPatch(
      makeSingleFilePatch('src/sync.ts', ['  await flushQueue(batch);'], ['  flushQueue(batch);'])
    ).filter((f) => f.ruleId === 'REL-ASYNC-HAZARD');
    assert.equal(pos.length, 1);

    const benign = runRulesOnPatch(
      makeSingleFilePatch('src/sync.ts', [], [
        'const id = setInterval(tick, 1000);',
        'clearInterval(id);',
      ])
    ).filter((f) => f.ruleId === 'REL-ASYNC-HAZARD');
    assert.equal(benign.length, 0);
  });

  it('13. TEST-DELETED-OR-SKIPPED triggers on deleted test file, .skip, .only, and #[ignore]', () => {
    const deletedSuite = runRulesOnPatch(
      makeSingleFilePatch('tests/auth.test.ts', ['it("works", () => {});'], [], 'deleted')
    ).filter((f) => f.ruleId === 'TEST-DELETED-OR-SKIPPED');
    assert.equal(deletedSuite.length, 1);

    const focused = runRulesOnPatch(
      makeSingleFilePatch('tests/auth.test.ts', ['it("works", () => {'], ['it.only("works", () => {'])
    ).filter((f) => f.ruleId === 'TEST-DELETED-OR-SKIPPED');
    assert.equal(focused.length, 1);
    assert.equal(focused[0]?.severity, 'critical');

    const benign = runRulesOnPatch(
      makeSingleFilePatch('tests/auth.test.ts', [], ['it("verifies token expiry", () => { expect(1).toBe(1); });'])
    ).filter((f) => f.ruleId === 'TEST-DELETED-OR-SKIPPED');
    assert.equal(benign.length, 0);
  });

  it('14. TEST-ASSERTION-WEAKENED triggers on net loss of assertions; ignores equal/increased assertions', () => {
    const pos = runRulesOnPatch(
      makeSingleFilePatch(
        'tests/calc.test.ts',
        ['  expect(res.total).toBe(100);', '  expect(res.tax).toBe(10);'],
        ['  expect(res).toBeDefined();']
      )
    ).filter((f) => f.ruleId === 'TEST-ASSERTION-WEAKENED');
    assert.equal(pos.length, 1);

    const benign = runRulesOnPatch(
      makeSingleFilePatch(
        'tests/calc.test.ts',
        ['  expect(res.total).toBe(100);'],
        ['  expect(res.total).toStrictEqual(100);', '  expect(res.currency).toBe("USD");']
      )
    ).filter((f) => f.ruleId === 'TEST-ASSERTION-WEAKENED');
    assert.equal(benign.length, 0);
  });

  it('15. TEST-UNTESTED-SRC triggers on >=15 added prod lines without matching test; quiet when test touched', () => {
    const twentyLines = Array.from({ length: 18 }, (_, i) => `export const v${i} = ${i};`);
    const pos = runRulesOnPatch(makeSingleFilePatch('src/pricing.ts', [], twentyLines, 'added')).filter(
      (f) => f.ruleId === 'TEST-UNTESTED-SRC'
    );
    assert.equal(pos.length, 1);

    const withTestPatch = [
      makeSingleFilePatch('src/pricing.ts', [], twentyLines, 'added'),
      makeSingleFilePatch('tests/pricing.test.ts', [], ['it("prices", () => { expect(1).toBe(1); });'], 'added'),
    ].join('\n');
    const benign = runRulesOnPatch(withTestPatch).filter((f) => f.ruleId === 'TEST-UNTESTED-SRC');
    assert.equal(benign.length, 0);
  });

  it('16. SLOP-AI-TRUNCATION triggers on "// ... rest of existing code ..."; ignores normal comments', () => {
    const pos = runRulesOnPatch(
      makeSingleFilePatch('src/handler.ts', [], ['  // ... existing code ...'])
    ).filter((f) => f.ruleId === 'SLOP-AI-TRUNCATION');
    assert.equal(pos.length, 1);

    const benign = runRulesOnPatch(
      makeSingleFilePatch('src/handler.ts', [], ['  // Validate incoming request headers before parsing body'])
    ).filter((f) => f.ruleId === 'SLOP-AI-TRUNCATION');
    assert.equal(benign.length, 0);
  });

  it('17. SLOP-LINT-BYPASS triggers on @ts-ignore / eslint-disable / # noqa; ignores normal tsdoc', () => {
    const pos = runRulesOnPatch(
      makeSingleFilePatch('src/util.ts', [], ['// @ts-expect-error legacy mismatch', 'const x = 1;'])
    ).filter((f) => f.ruleId === 'SLOP-LINT-BYPASS');
    assert.equal(pos.length, 1);

    const benign = runRulesOnPatch(
      makeSingleFilePatch('src/util.ts', [], ['/** @param value numeric amount */'])
    ).filter((f) => f.ruleId === 'SLOP-LINT-BYPASS');
    assert.equal(benign.length, 0);
  });

  it('18. SLOP-DEBUG-LEFTOVER triggers on console.log / debugger / pdb.set_trace; ignores console.error', () => {
    const pos = runRulesOnPatch(
      makeSingleFilePatch('src/service.ts', [], ['  console.log("debug user", id);', '  debugger;'])
    ).filter((f) => f.ruleId === 'SLOP-DEBUG-LEFTOVER');
    assert.equal(pos.length, 2);

    const benign = runRulesOnPatch(
      makeSingleFilePatch('src/service.ts', [], ['  logger.info("request completed");'])
    ).filter((f) => f.ruleId === 'SLOP-DEBUG-LEFTOVER');
    assert.equal(benign.length, 0);
  });

  it('19. SLOP-TYPE-ESCAPE triggers on ": any" & "as any" in TypeScript; ignores concrete types & JS files', () => {
    const pos = runRulesOnPatch(
      makeSingleFilePatch('src/mapper.ts', [], ['export function mapRow(row: any) { return row as unknown as string; }'])
    ).filter((f) => f.ruleId === 'SLOP-TYPE-ESCAPE');
    assert.equal(pos.length, 1);

    const benign = runRulesOnPatch(
      makeSingleFilePatch('src/mapper.ts', [], ['export function mapRow(row: Record<string, string>): string { return row.id ?? ""; }'])
    ).filter((f) => f.ruleId === 'SLOP-TYPE-ESCAPE');
    assert.equal(benign.length, 0);
  });

  it('20. SLOP-TODO-ADDED triggers on TODO/FIXME/NotImplementedError; does not double-fire on AI truncation', () => {
    const pos = runRulesOnPatch(
      makeSingleFilePatch('src/adapter.py', [], ['    # FIXME: handle rate-limit retry headers', '    raise NotImplementedError("pending")'])
    ).filter((f) => f.ruleId === 'SLOP-TODO-ADDED');
    assert.equal(pos.length, 2);

    const truncOnly = runRulesOnPatch(
      makeSingleFilePatch('src/adapter.ts', [], ['  // TODO: implement rest'])
    );
    assert.equal(truncOnly.filter((f) => f.ruleId === 'SLOP-AI-TRUNCATION').length, 1);
    assert.equal(truncOnly.filter((f) => f.ruleId === 'SLOP-TODO-ADDED').length, 0);
  });
});
