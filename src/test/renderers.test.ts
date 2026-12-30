import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { getDemoUnifiedDiff } from '../demo/fixtures.js';
import { analyzeRawDiff } from '../engine/analyze.js';
import { renderHtmlReport } from '../render/html.js';
import { renderMarkdownReport } from '../render/markdown.js';
import { renderSvgCard } from '../render/svg.js';
import { renderTerminalReport } from '../render/terminal.js';

describe('Terminal, Interactive HTML, 860x400 SVG, and PR Markdown Renderers', () => {
  it('renders NO_COLOR terminal output with zero ANSI escapes and redacted credentials', () => {
    const report = analyzeRawDiff(getDemoUnifiedDiff(), { sourceLabel: 'demo' });
    const term = renderTerminalReport(report, { noColor: true });

    assert.equal(term.includes('\x1b['), false, 'Must not emit ANSI escape codes when noColor=true');
    assert.match(term, /RISK \d+\/100 \[BLOCK\]/);
    assert.match(term, /RECOMMENDED REVIEWER READING ORDER \(#1 → #10\)/);
    assert.match(term, /\[REDACTED\]/);
    assert.equal(term.includes('DemoSyntheticPatToken'), false, 'Must never leak raw synthetic secret');
  });

  it('renders zero-CDN interactive HTML report with strict XSS escaping, hunks, inline callouts, and checklist', () => {
    const xssPatch = [
      'diff --git "a/src/<img src=x onerror=alert(1)>.ts" "b/src/<img src=x onerror=alert(1)>.ts"',
      'new file mode 100644',
      '--- /dev/null',
      '+++ "b/src/<img src=x onerror=alert(1)>.ts"',
      '@@ -0,0 +1,2 @@',
      '+const payload = "</script><script>alert(\'pwned\')</script>";',
      '+eval(payload);',
    ].join('\n');

    const report = analyzeRawDiff(xssPatch, {
      sourceLabel: '<script>alert("title")</script>',
    });
    const html = renderHtmlReport(report);

    assert.ok(html.startsWith('<!DOCTYPE html>'));
    // Must NOT contain raw unescaped payloads anywhere in the document
    assert.equal(html.includes('<script>alert('), false);
    assert.equal(html.includes('<img src=x onerror=alert(1)>'), false);
    // Must contain escaped entities
    assert.ok(html.includes('&lt;img src=x onerror=alert(1)&gt;'));
    assert.ok(html.includes('&lt;/script&gt;&lt;script&gt;'));

    // Zero external CDN script/stylesheet tags
    assert.equal(/<(?:script|link)\b[^>]+(?:https?:)?\/\//i.test(html), false);

    // Interactive checklist keyed by diffHash + inline callout banner
    assert.ok(html.includes(`diff-radar:reviewed:${report.diffHash}`));
    assert.ok(html.includes('Reviewed 0/1'));
    assert.ok(html.includes('SEC-DANGEROUS-EXEC'));
    assert.ok(html.includes('class="finding-callout sev-critical"'));
  });

  it('renders valid 860x400 SVG with every <text> and <rect> coordinate strictly within bounds', () => {
    const report = analyzeRawDiff(getDemoUnifiedDiff(), {
      sourceLabel:
        'very-long-branch-name/feature/multi-tenant-invoice-migration-and-security-audit-2026 & <tag>',
    });
    const svg = renderSvgCard(report);

    assert.ok(svg.includes('viewBox="0 0 860 400"'));
    assert.ok(svg.includes('width="860" height="400"'));
    assert.ok(svg.includes('&amp; &lt;tag&gt;') || svg.includes('…'));

    // Mathematically verify every <text x="..." y="..."> lies cleanly inside [16, 844] x [16, 388]
    const textMatches = [...svg.matchAll(/<text\b([^>]*)>/g)];
    assert.ok(textMatches.length >= 15);
    for (const m of textMatches) {
      const attrs = m[1] ?? '';
      const x = Number(/\bx="([0-9.]+)"/.exec(attrs)?.[1] ?? NaN);
      const y = Number(/\by="([0-9.]+)"/.exec(attrs)?.[1] ?? NaN);
      assert.ok(!Number.isNaN(x) && x >= 16 && x <= 844, `SVG <text> x=${x} out of bounds`);
      assert.ok(!Number.isNaN(y) && y >= 16 && y <= 388, `SVG <text> y=${y} out of bounds`);
    }

    // Mathematically verify every <rect> fits inside 860x400
    const rectMatches = [...svg.matchAll(/<rect\b([^>]*)>/g)];
    for (const m of rectMatches) {
      const attrs = m[1] ?? '';
      const x = Number(/\bx="([0-9.]+)"/.exec(attrs)?.[1] ?? 0);
      const y = Number(/\by="([0-9.]+)"/.exec(attrs)?.[1] ?? 0);
      const w = Number(/\bwidth="([0-9.]+)"/.exec(attrs)?.[1] ?? 0);
      const h = Number(/\bheight="([0-9.]+)"/.exec(attrs)?.[1] ?? 0);
      assert.ok(x >= 0 && x + w <= 860, `SVG <rect> x+w=${x + w} exceeds 860`);
      assert.ok(y >= 0 && y + h <= 400, `SVG <rect> y+h=${y + h} exceeds 400`);
    }
  });

  it('renders ready-to-paste GitHub PR Review Markdown with table and collapsible findings', () => {
    const report = analyzeRawDiff(getDemoUnifiedDiff(), { sourceLabel: 'main..HEAD' });
    const md = renderMarkdownReport(report);

    assert.match(md, /## 🛑 Diff Radar: \*\*BLOCK\*\* — Risk Score \*\*\d+\/100\*\*/);
    assert.match(md, /\| # \| File \| Risk \| Churn \| Est\. \| Signals \|/);
    assert.match(md, /<details open>/);
    assert.match(md, /`SEC-CREDENTIAL-ADDED`/);
    assert.equal(md.includes('DemoSyntheticPatToken'), false);
  });
});
