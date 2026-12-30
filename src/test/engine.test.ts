import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { getDemoUnifiedDiff } from '../demo/fixtures.js';
import {
  analyzeRawDiff,
  exceedsFailThreshold,
  isGeneratedOrNoiseFile,
} from '../engine/analyze.js';

describe('Scoring, Blast-Radius Ranking & Reading-Order Engine', () => {
  it('ranks the 10-file demo PR as BLOCK, populates all 6 categories, and sinks noise files last', () => {
    const report = analyzeRawDiff(getDemoUnifiedDiff(), {
      sourceLabel: 'demo',
      generatedAt: '2026-12-30T00:00:00.000Z',
    });

    assert.equal(report.totalFiles, 10);
    assert.equal(report.verdict, 'BLOCK');
    assert.equal(report.overallRiskTier, 'critical');
    assert.ok(report.overallRiskScore >= 85 && report.overallRiskScore <= 100);
    assert.equal(report.diffHash.length, 12);

    // Every single one of the 6 categories is hit by the demo fixture
    assert.ok(report.categoryCounts.security > 0);
    assert.ok(report.categoryCounts.schema > 0);
    assert.ok(report.categoryCounts.api > 0);
    assert.ok(report.categoryCounts.reliability > 0);
    assert.ok(report.categoryCounts.testing > 0);
    assert.ok(report.categoryCounts.hygiene > 0);

    // Reading order is monotonically non-increasing in riskScore AND noise files are last (#9 and #10)
    for (let i = 0; i < report.files.length - 1; i++) {
      const curr = report.files[i];
      const next = report.files[i + 1];
      assert.ok(curr && next);
      assert.ok(
        curr.riskScore >= next.riskScore,
        `Expected ${curr.path} (${curr.riskScore}) >= ${next.path} (${next.riskScore})`
      );
    }

    const lastTwo = report.files.slice(-2).map((f) => f.path).sort();
    assert.deepEqual(lastTwo, ['docs/changelog.md', 'package-lock.json']);
    assert.equal(report.files[8]?.isGeneratedOrNoise, true);
    assert.equal(report.files[9]?.isGeneratedOrNoise, true);
  });

  it('treats lockfiles and docs as noise, but NEVER treats AGENTS.md / CLAUDE.md / SKILL.md as noise', () => {
    assert.equal(isGeneratedOrNoiseFile('package-lock.json'), true);
    assert.equal(isGeneratedOrNoiseFile('pnpm-lock.yaml'), true);
    assert.equal(isGeneratedOrNoiseFile('docs/guide.md'), true);
    assert.equal(isGeneratedOrNoiseFile('dist/bundle.min.js'), true);

    assert.equal(isGeneratedOrNoiseFile('AGENTS.md'), false);
    assert.equal(isGeneratedOrNoiseFile('CLAUDE.md'), false);
    assert.equal(isGeneratedOrNoiseFile('skills/diff-radar/SKILL.md'), false);
    assert.equal(isGeneratedOrNoiseFile('src/index.ts'), false);
  });

  it('evaluates LOOKS GOOD, REVIEW CAREFULLY, BLOCK verdicts and --fail-on thresholds accurately', () => {
    const emptyReport = analyzeRawDiff('');
    assert.equal(emptyReport.verdict, 'LOOKS GOOD');
    assert.equal(emptyReport.overallRiskScore, 0);
    assert.equal(exceedsFailThreshold(emptyReport, 'low'), false);

    const benignPatch = [
      'diff --git a/src/add.ts b/src/add.ts',
      'index 1111111..2222222 100644',
      '--- a/src/add.ts',
      '+++ b/src/add.ts',
      '@@ -1,1 +1,2 @@',
      ' export const a = 1;',
      '+export const b = 2;',
    ].join('\n');
    const cleanReport = analyzeRawDiff(benignPatch);
    assert.equal(cleanReport.verdict, 'LOOKS GOOD');
    assert.equal(cleanReport.overallRiskTier, 'low');
    assert.equal(cleanReport.findings.length, 0);
    assert.equal(exceedsFailThreshold(cleanReport, 'low'), false);

    const lowFindingPatch = [
      'diff --git a/src/add.ts b/src/add.ts',
      'index 1111111..2222222 100644',
      '--- a/src/add.ts',
      '+++ b/src/add.ts',
      '@@ -1,1 +1,2 @@',
      ' export const a = 1;',
      '+// TODO: refine naming',
    ].join('\n');
    const lowReport = analyzeRawDiff(lowFindingPatch);
    assert.equal(lowReport.verdict, 'LOOKS GOOD');
    assert.equal(exceedsFailThreshold(lowReport, 'low'), true);
    assert.equal(exceedsFailThreshold(lowReport, 'medium'), false);

    const highPatch = [
      'diff --git a/src/ui.tsx b/src/ui.tsx',
      'index 1111111..2222222 100644',
      '--- a/src/ui.tsx',
      '+++ b/src/ui.tsx',
      '@@ -1,1 +1,2 @@',
      ' export function View({ html }: { html: string }) {',
      '+  return <div dangerouslySetInnerHTML={{ __html: html }} />;',
    ].join('\n');
    const highReport = analyzeRawDiff(highPatch);
    assert.equal(highReport.verdict, 'REVIEW CAREFULLY');
    assert.equal(highReport.overallRiskTier, 'high');
    assert.equal(exceedsFailThreshold(highReport, 'high'), true);
    assert.equal(exceedsFailThreshold(highReport, 'critical'), false);
  });
});
