import { redactSecretsInLine } from '../analyzers/rules.js';
import type {
  DiffFile,
  DiffFinding,
  FileReviewSummary,
  FindingCategory,
  RadarReport,
  RiskTier,
} from '../types.js';

export function escapeHtml(input: string): string {
  return input
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function escapeJsonForScript(value: unknown): string {
  return JSON.stringify(value)
    .replace(/</g, '\\u003c')
    .replace(/>/g, '\\u003e')
    .replace(/&/g, '\\u0026')
    .replace(/\u2028/g, '\\u2028')
    .replace(/\u2029/g, '\\u2029');
}

function tierColor(tier: RiskTier): string {
  switch (tier) {
    case 'critical':
      return '#ff4d6a';
    case 'high':
      return '#ff8b3d';
    case 'medium':
      return '#f5c451';
    case 'low':
      return '#3dd68c';
  }
}

const CATEGORY_TITLES: Record<FindingCategory, string> = {
  security: 'Security',
  schema: 'Data & Schema',
  api: 'API & Dependencies',
  reliability: 'Reliability',
  testing: 'Test Integrity',
  hygiene: 'AI-Slop & Hygiene',
};

function renderInlineCallout(finding: DiffFinding): string {
  const sev = escapeHtml(finding.severity);
  return `<tr class="finding-callout sev-${sev}" data-severity="${sev}" data-category="${escapeHtml(finding.category)}" data-rule="${escapeHtml(finding.ruleId.toLowerCase())}">
    <td class="gutter" colspan="2">⚑</td>
    <td class="callout-body">
      <div class="callout-head">
        <span class="sev-pill sev-${sev}">${escapeHtml(finding.severity.toUpperCase())}</span>
        <code class="rule-code">${escapeHtml(finding.ruleId)}</code>
        <strong>${escapeHtml(finding.title)}</strong>
      </div>
      <div class="callout-msg">${escapeHtml(finding.message)}</div>
      <div class="callout-fix"><span>Remediation:</span> ${escapeHtml(finding.remediation)}</div>
    </td>
  </tr>`;
}

function renderFileDiffHunks(rawFile: DiffFile | undefined, findings: DiffFinding[]): string {
  if (!rawFile) {
    return '<div class="empty-hunk">No diff hunks available.</div>';
  }
  if (rawFile.isBinary) {
    return '<div class="empty-hunk">Binary file changed.</div>';
  }
  if (rawFile.hunks.length === 0) {
    return '<div class="empty-hunk">Metadata-only change (0 text hunks).</div>';
  }

  const addLineFindings = new Map<number, DiffFinding[]>();
  const delLineFindings = new Map<number, DiffFinding[]>();
  for (const f of findings) {
    if (f.line === undefined) {
      continue;
    }
    if (f.side === 'add') {
      const list = addLineFindings.get(f.line) ?? [];
      list.push(f);
      addLineFindings.set(f.line, list);
    } else if (f.side === 'del') {
      const list = delLineFindings.get(f.line) ?? [];
      list.push(f);
      delLineFindings.set(f.line, list);
    }
  }

  const parts: string[] = ['<div class="diff-table-wrap"><table class="diff-table"><tbody>'];
  for (const hunk of rawFile.hunks) {
    parts.push(
      `<tr class="hunk-row"><td class="gutter" colspan="2">@@</td><td class="hunk-header">${escapeHtml(hunk.header)}</td></tr>`
    );
    for (const line of hunk.lines) {
      const oldNum = line.oldLine !== undefined ? String(line.oldLine) : '';
      const newNum = line.newLine !== undefined ? String(line.newLine) : '';
      const rowClass =
        line.type === 'add' ? 'line-add' : line.type === 'del' ? 'line-del' : 'line-ctx';
      const prefix = line.type === 'add' ? '+' : line.type === 'del' ? '-' : ' ';
      const safeCode = escapeHtml(
        line.type === 'add' ? redactSecretsInLine(line.content) : line.content
      );
      parts.push(
        `<tr class="${rowClass}"><td class="gutter">${oldNum}</td><td class="gutter">${newNum}</td><td class="code-cell"><span class="prefix">${prefix}</span>${safeCode}</td></tr>`
      );

      if (line.type === 'add' && line.newLine !== undefined) {
        const matched = addLineFindings.get(line.newLine);
        if (matched) {
          for (const f of matched) {
            parts.push(renderInlineCallout(f));
          }
        }
      } else if (line.type === 'del' && line.oldLine !== undefined) {
        const matched = delLineFindings.get(line.oldLine);
        if (matched) {
          for (const f of matched) {
            parts.push(renderInlineCallout(f));
          }
        }
      }
    }
  }
  parts.push('</tbody></table></div>');
  return parts.join('\n');
}

function renderFileCard(
  summary: FileReviewSummary,
  rank: number,
  rawFile: DiffFile | undefined
): string {
  const fileLevelFindings = summary.findings.filter(
    (f) => f.side === 'file' || f.line === undefined
  );
  const categories = Array.from(new Set([summary.primaryCategory, ...summary.findings.map((f) => f.category)]));
  const severities = Array.from(new Set([summary.riskTier, ...summary.findings.map((f) => f.severity)]));
  const ruleIds = summary.findings.map((f) => f.ruleId).join(' ');
  const searchHaystack = `${summary.path} ${summary.oldPath ?? ''} ${ruleIds} ${summary.tags.join(' ')}`.toLowerCase();
  const openAttr =
    !summary.isGeneratedOrNoise && (summary.riskTier === 'critical' || summary.riskTier === 'high')
      ? ' open'
      : '';

  const tagsHtml = summary.tags
    .map((t) => `<span class="tag-chip">${escapeHtml(t)}</span>`)
    .join('');

  const fileBannersHtml = fileLevelFindings
    .map(
      (f) => `<div class="file-finding-banner sev-${escapeHtml(f.severity)}">
        <span class="sev-pill sev-${escapeHtml(f.severity)}">${escapeHtml(f.severity.toUpperCase())}</span>
        <code class="rule-code">${escapeHtml(f.ruleId)}</code>
        <strong>${escapeHtml(f.title)}</strong> — ${escapeHtml(f.message)}
        <div class="callout-fix"><span>Remediation:</span> ${escapeHtml(f.remediation)}</div>
      </div>`
    )
    .join('\n');

  const displayPath = summary.oldPath
    ? `${escapeHtml(summary.oldPath)} → ${escapeHtml(summary.path)}`
    : escapeHtml(summary.path);

  return `<section class="file-card${summary.isGeneratedOrNoise ? ' is-noise' : ''}"
    data-path="${escapeHtml(summary.path)}"
    data-tier="${escapeHtml(summary.riskTier)}"
    data-severities="${escapeHtml(severities.join(','))}"
    data-categories="${escapeHtml(categories.join(','))}"
    data-noise="${summary.isGeneratedOrNoise ? 'true' : 'false'}"
    data-search="${escapeHtml(searchHaystack)}">
    <div class="file-card-header">
      <label class="check-wrap" title="Mark file reviewed">
        <input type="checkbox" class="review-checkbox" data-file-key="${escapeHtml(summary.path)}" />
        <span class="rank-badge">#${rank}</span>
      </label>
      <span class="score-pill sev-${escapeHtml(summary.riskTier)}">${summary.riskScore}/100 · ${escapeHtml(summary.riskTier.toUpperCase())}</span>
      <span class="file-path">${displayPath}</span>
      <span class="status-chip status-${escapeHtml(summary.status)}">${escapeHtml(summary.status)}</span>
      <span class="churn-stat"><span class="add">+${summary.additions}</span> <span class="del">-${summary.deletions}</span></span>
      <span class="time-stat">~${summary.isGeneratedOrNoise ? '<1' : Math.ceil(summary.estimatedMinutes)}m</span>
      <div class="tags-wrap">${tagsHtml}</div>
    </div>
    ${fileBannersHtml}
    <details class="diff-details"${openAttr}>
      <summary class="diff-summary">
        <span>Unified Diff &amp; Inline Risk Annotations (${rawFile?.hunks.length ?? 0} hunk${(rawFile?.hunks.length ?? 0) === 1 ? '' : 's'}, ${summary.findings.length} finding${summary.findings.length === 1 ? '' : 's'})</span>
      </summary>
      ${renderFileDiffHunks(rawFile, summary.findings)}
    </details>
  </section>`;
}

export function renderHtmlReport(report: RadarReport): string {
  const rawByPath = new Map<string, DiffFile>();
  for (const rf of report.rawDiffFiles) {
    rawByPath.set(rf.path, rf);
  }

  const gaugeRadius = 52;
  const circumference = 2 * Math.PI * gaugeRadius;
  const offset = circumference - (report.overallRiskScore / 100) * circumference;
  const gaugeStroke = tierColor(report.overallRiskTier);

  const verdictClass =
    report.verdict === 'BLOCK'
      ? 'verdict-block'
      : report.verdict === 'REVIEW CAREFULLY'
        ? 'verdict-warn'
        : 'verdict-good';

  const categoryRows = (Object.keys(CATEGORY_TITLES) as FindingCategory[])
    .map((cat) => {
      const count = report.categoryCounts[cat];
      const maxCat = Math.max(1, ...Object.values(report.categoryCounts));
      const pct = count === 0 ? 0 : Math.max(8, Math.round((count / maxCat) * 100));
      return `<div class="cat-row">
        <span class="cat-name">${escapeHtml(CATEGORY_TITLES[cat])}</span>
        <div class="cat-track"><div class="cat-fill" style="width:${pct}%"></div></div>
        <span class="cat-count">${count}</span>
      </div>`;
    })
    .join('\n');

  const fileCardsHtml = report.files
    .map((f, idx) => renderFileCard(f, idx + 1, rawByPath.get(f.path)))
    .join('\n');

  const storageKey = `diff-radar:reviewed:${report.diffHash}`;

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Diff Radar — ${escapeHtml(report.verdict)} (${report.overallRiskScore}/100) · ${escapeHtml(report.sourceLabel)}</title>
  <style>
    :root {
      --bg: #0b0f17;
      --panel: #121826;
      --panel-2: #182033;
      --border: #26314a;
      --text: #e6edf7;
      --muted: #8ea0c0;
      --crit: #ff4d6a;
      --high: #ff8b3d;
      --med: #f5c451;
      --low: #3dd68c;
      --accent: #58a6ff;
      --add-bg: rgba(46, 160, 67, 0.16);
      --add-fg: #7ee787;
      --del-bg: rgba(248, 81, 73, 0.16);
      --del-fg: #ffa198;
      --font-mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      background: var(--bg);
      color: var(--text);
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Inter, Roboto, sans-serif;
      line-height: 1.5;
    }
    .container { max-width: 1280px; margin: 0 auto; padding: 24px 20px 64px; }
    .hero {
      display: grid;
      grid-template-columns: 180px 1fr 320px;
      gap: 20px;
      background: linear-gradient(145deg, #131b2e 0%, #0f1523 100%);
      border: 1px solid var(--border);
      border-radius: 16px;
      padding: 22px;
      align-items: center;
      margin-bottom: 18px;
    }
    @media (max-width: 960px) { .hero { grid-template-columns: 1fr; } }
    .gauge-box { display: flex; flex-direction: column; align-items: center; }
    .verdict-badge {
      display: inline-flex;
      align-items: center;
      padding: 5px 12px;
      border-radius: 999px;
      font-weight: 700;
      font-size: 12px;
      letter-spacing: 0.06em;
      margin-bottom: 8px;
    }
    .verdict-block { background: rgba(255, 77, 106, 0.18); color: var(--crit); border: 1px solid var(--crit); }
    .verdict-warn { background: rgba(255, 139, 61, 0.18); color: var(--high); border: 1px solid var(--high); }
    .verdict-good { background: rgba(61, 214, 140, 0.18); color: var(--low); border: 1px solid var(--low); }
    .hero-title { margin: 0 0 6px; font-size: 22px; font-weight: 700; }
    .hero-meta { color: var(--muted); font-size: 13px; font-family: var(--font-mono); }
    .kpi-grid {
      display: grid;
      grid-template-columns: repeat(4, minmax(0, 1fr));
      gap: 12px;
      margin-top: 14px;
    }
    @media (max-width: 720px) { .kpi-grid { grid-template-columns: repeat(2, 1fr); } }
    .kpi-card {
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 10px 12px;
    }
    .kpi-label { color: var(--muted); font-size: 11px; text-transform: uppercase; letter-spacing: 0.05em; }
    .kpi-val { font-size: 18px; font-weight: 700; margin-top: 2px; font-family: var(--font-mono); }
    .cat-box {
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 12px 14px;
    }
    .cat-row { display: grid; grid-template-columns: 124px 1fr 28px; align-items: center; gap: 8px; font-size: 12px; margin: 5px 0; }
    .cat-name { color: var(--muted); }
    .cat-track { height: 7px; background: #1e2940; border-radius: 99px; overflow: hidden; }
    .cat-fill { height: 100%; background: linear-gradient(90deg, var(--accent), var(--crit)); border-radius: 99px; }
    .cat-count { text-align: right; font-family: var(--font-mono); font-weight: 600; }
    .toolbar {
      display: flex;
      flex-wrap: wrap;
      gap: 10px;
      align-items: center;
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 12px 14px;
      margin-bottom: 18px;
    }
    .pill-btn {
      background: var(--panel-2);
      color: var(--text);
      border: 1px solid var(--border);
      border-radius: 999px;
      padding: 5px 12px;
      font-size: 12px;
      cursor: pointer;
      font-weight: 600;
    }
    .pill-btn.active { background: var(--accent); color: #08101e; border-color: var(--accent); }
    .filter-select, .search-input {
      background: var(--panel-2);
      color: var(--text);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 6px 10px;
      font-size: 13px;
    }
    .search-input { flex: 1; min-width: 200px; }
    .noise-toggle { display: inline-flex; align-items: center; gap: 6px; font-size: 12px; color: var(--muted); cursor: pointer; }
    .progress-wrap { display: inline-flex; align-items: center; gap: 8px; margin-left: auto; font-size: 12px; font-family: var(--font-mono); }
    .file-card {
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: 12px;
      margin-bottom: 14px;
      overflow: hidden;
      transition: opacity 0.15s ease;
    }
    .file-card.reviewed { opacity: 0.62; border-color: #214e38; }
    .file-card.is-noise { border-style: dashed; }
    .file-card.hidden { display: none; }
    .file-card-header {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 10px;
      padding: 12px 16px;
      background: var(--panel-2);
      border-bottom: 1px solid var(--border);
    }
    .check-wrap { display: inline-flex; align-items: center; gap: 8px; cursor: pointer; }
    .rank-badge { font-family: var(--font-mono); font-weight: 700; color: var(--accent); }
    .score-pill, .sev-pill {
      font-family: var(--font-mono);
      font-size: 11px;
      font-weight: 700;
      padding: 2px 8px;
      border-radius: 999px;
    }
    .sev-critical { background: rgba(255, 77, 106, 0.2); color: var(--crit); border: 1px solid rgba(255, 77, 106, 0.5); }
    .sev-high { background: rgba(255, 139, 61, 0.2); color: var(--high); border: 1px solid rgba(255, 139, 61, 0.5); }
    .sev-medium { background: rgba(245, 196, 81, 0.2); color: var(--med); border: 1px solid rgba(245, 196, 81, 0.5); }
    .sev-low { background: rgba(61, 214, 140, 0.18); color: var(--low); border: 1px solid rgba(61, 214, 140, 0.4); }
    .file-path { font-family: var(--font-mono); font-weight: 600; font-size: 14px; word-break: break-all; }
    .status-chip, .tag-chip {
      font-size: 11px;
      padding: 2px 7px;
      border-radius: 6px;
      background: #101726;
      border: 1px solid var(--border);
      color: var(--muted);
      font-family: var(--font-mono);
    }
    .churn-stat, .time-stat { font-family: var(--font-mono); font-size: 12px; }
    .churn-stat .add { color: var(--add-fg); }
    .churn-stat .del { color: var(--del-fg); }
    .time-stat { color: var(--muted); }
    .tags-wrap { display: flex; flex-wrap: wrap; gap: 5px; margin-left: auto; }
    .file-finding-banner {
      padding: 10px 16px;
      font-size: 13px;
      border-bottom: 1px solid var(--border);
      background: rgba(255, 139, 61, 0.08);
    }
    .diff-summary {
      padding: 9px 16px;
      font-size: 12px;
      color: var(--muted);
      cursor: pointer;
      user-select: none;
    }
    .diff-table-wrap { overflow-x: auto; border-top: 1px solid var(--border); }
    .diff-table { width: 100%; border-collapse: collapse; font-family: var(--font-mono); font-size: 12.5px; }
    .diff-table td { padding: 2px 10px; vertical-align: top; }
    .diff-table .gutter {
      width: 44px;
      text-align: right;
      color: #5b6b88;
      user-select: none;
      border-right: 1px solid #1e283d;
      background: #0e1421;
    }
    .hunk-row td { background: #162038; color: #8ab4f8; font-size: 12px; padding: 4px 10px; }
    .code-cell { white-space: pre-wrap; word-break: break-word; }
    .prefix { display: inline-block; width: 14px; user-select: none; opacity: 0.75; }
    .line-add .code-cell { background: var(--add-bg); color: var(--add-fg); }
    .line-del .code-cell { background: var(--del-bg); color: var(--del-fg); }
    .finding-callout td.callout-body {
      background: #1a1525;
      border-top: 1px solid rgba(255, 77, 106, 0.35);
      border-bottom: 1px solid rgba(255, 77, 106, 0.35);
      padding: 9px 14px;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
    }
    .callout-head { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; margin-bottom: 4px; }
    .rule-code { font-family: var(--font-mono); font-size: 12px; color: #9ecbff; }
    .callout-msg { font-size: 13px; color: var(--text); }
    .callout-fix { font-size: 12px; color: var(--muted); margin-top: 4px; }
    .callout-fix span { color: var(--low); font-weight: 600; }
    .empty-hunk { padding: 12px 16px; color: var(--muted); font-size: 13px; }
  </style>
</head>
<body>
  <div class="container">
    <header class="hero">
      <div class="gauge-box">
        <svg width="136" height="136" viewBox="0 0 136 136" aria-label="Overall Risk Gauge">
          <circle cx="68" cy="68" r="${gaugeRadius}" fill="none" stroke="#1e2940" stroke-width="11" />
          <circle cx="68" cy="68" r="${gaugeRadius}" fill="none" stroke="${gaugeStroke}" stroke-width="11"
            stroke-linecap="round"
            stroke-dasharray="${circumference.toFixed(2)}"
            stroke-dashoffset="${offset.toFixed(2)}"
            transform="rotate(-90 68 68)" />
          <text x="68" y="66" text-anchor="middle" fill="#e6edf7" font-size="28" font-weight="800">${report.overallRiskScore}</text>
          <text x="68" y="85" text-anchor="middle" fill="#8ea0c0" font-size="11">/ 100 RISK</text>
        </svg>
      </div>
      <div>
        <span class="verdict-badge ${verdictClass}">${escapeHtml(report.verdict)}</span>
        <h1 class="hero-title">Diff Radar Review Queue</h1>
        <div class="hero-meta">Source: ${escapeHtml(report.sourceLabel)} · Hash: ${escapeHtml(report.diffHash)} · v${escapeHtml(report.version)}</div>
        <div class="kpi-grid">
          <div class="kpi-card">
            <div class="kpi-label">Files &amp; Churn</div>
            <div class="kpi-val">${report.totalFiles} <span style="font-size:13px;color:#7ee787">+${report.totalAdditions}</span>/<span style="font-size:13px;color:#ffa198">-${report.totalDeletions}</span></div>
          </div>
          <div class="kpi-card">
            <div class="kpi-label">Est. Review Time</div>
            <div class="kpi-val">~${report.estimatedReviewMinutes} min</div>
          </div>
          <div class="kpi-card">
            <div class="kpi-label">Crit / High / Med / Low</div>
            <div class="kpi-val"><span style="color:var(--crit)">${report.severityCounts.critical}</span> / <span style="color:var(--high)">${report.severityCounts.high}</span> / <span style="color:var(--med)">${report.severityCounts.medium}</span> / <span style="color:var(--low)">${report.severityCounts.low}</span></div>
          </div>
          <div class="kpi-card">
            <div class="kpi-label">Checklist Progress</div>
            <div class="kpi-val" id="reviewed-counter">Reviewed 0/${report.totalFiles}</div>
          </div>
        </div>
      </div>
      <div class="cat-box">
        ${categoryRows}
      </div>
    </header>

    <div class="toolbar" role="region" aria-label="Diff filters">
      <button type="button" class="pill-btn active" data-sev-filter="all">All (${report.totalFiles})</button>
      <button type="button" class="pill-btn" data-sev-filter="critical">Critical</button>
      <button type="button" class="pill-btn" data-sev-filter="high">High</button>
      <button type="button" class="pill-btn" data-sev-filter="medium">Medium</button>
      <button type="button" class="pill-btn" data-sev-filter="low">Low</button>

      <select id="category-filter" class="filter-select" aria-label="Filter by category">
        <option value="all">All Categories</option>
        <option value="security">Security</option>
        <option value="schema">Data &amp; Schema</option>
        <option value="testing">Test Integrity</option>
        <option value="api">API &amp; Dependencies</option>
        <option value="reliability">Reliability</option>
        <option value="hygiene">AI-Slop &amp; Hygiene</option>
      </select>

      <input type="search" id="search-filter" class="search-input" placeholder="Search filename, rule ID, or tag..." />

      <label class="noise-toggle">
        <input type="checkbox" id="hide-noise-toggle" />
        Hide noise / lockfiles
      </label>

      <button type="button" class="pill-btn" id="expand-all-btn">Expand All</button>
      <button type="button" class="pill-btn" id="collapse-all-btn">Collapse All</button>

      <div class="progress-wrap">
        <button type="button" class="pill-btn" id="reset-checklist-btn">Reset Checklist</button>
      </div>
    </div>

    <main id="file-list">
      ${fileCardsHtml || '<div class="empty-hunk">No changed files in this diff.</div>'}
    </main>
  </div>

  <script>
    (function () {
      const STORAGE_KEY = ${escapeJsonForScript(storageKey)};
      const TOTAL_FILES = ${report.totalFiles};
      const cards = Array.from(document.querySelectorAll('.file-card'));
      const checkboxes = Array.from(document.querySelectorAll('.review-checkbox'));
      const counterEl = document.getElementById('reviewed-counter');
      const sevButtons = Array.from(document.querySelectorAll('[data-sev-filter]'));
      const catSelect = document.getElementById('category-filter');
      const searchInput = document.getElementById('search-filter');
      const hideNoiseToggle = document.getElementById('hide-noise-toggle');

      let activeSev = 'all';

      function loadReviewed() {
        try {
          const raw = window.localStorage.getItem(STORAGE_KEY);
          return raw ? JSON.parse(raw) : {};
        } catch (_e) {
          return {};
        }
      }

      function saveReviewed(map) {
        try {
          window.localStorage.setItem(STORAGE_KEY, JSON.stringify(map));
        } catch (_e) {}
      }

      let reviewedMap = loadReviewed();

      function syncChecklistUI() {
        let count = 0;
        checkboxes.forEach(function (cb) {
          const key = cb.getAttribute('data-file-key') || '';
          const checked = Boolean(reviewedMap[key]);
          cb.checked = checked;
          if (checked) count++;
          const card = cb.closest('.file-card');
          if (card) card.classList.toggle('reviewed', checked);
        });
        if (counterEl) {
          counterEl.textContent = 'Reviewed ' + count + '/' + TOTAL_FILES;
        }
      }

      checkboxes.forEach(function (cb) {
        cb.addEventListener('change', function () {
          const key = cb.getAttribute('data-file-key') || '';
          if (cb.checked) {
            reviewedMap[key] = true;
          } else {
            delete reviewedMap[key];
          }
          saveReviewed(reviewedMap);
          syncChecklistUI();
        });
      });

      const resetBtn = document.getElementById('reset-checklist-btn');
      if (resetBtn) {
        resetBtn.addEventListener('click', function () {
          reviewedMap = {};
          saveReviewed(reviewedMap);
          syncChecklistUI();
        });
      }

      function applyFilters() {
        const cat = catSelect ? catSelect.value : 'all';
        const query = searchInput ? searchInput.value.trim().toLowerCase() : '';
        const hideNoise = hideNoiseToggle ? hideNoiseToggle.checked : false;

        cards.forEach(function (card) {
          const sevs = (card.getAttribute('data-severities') || '').split(',');
          const cats = (card.getAttribute('data-categories') || '').split(',');
          const isNoise = card.getAttribute('data-noise') === 'true';
          const hay = card.getAttribute('data-search') || '';

          const matchSev = activeSev === 'all' || sevs.indexOf(activeSev) >= 0;
          const matchCat = cat === 'all' || cats.indexOf(cat) >= 0;
          const matchNoise = !hideNoise || !isNoise;
          const matchQuery = !query || hay.indexOf(query) >= 0;

          card.classList.toggle('hidden', !(matchSev && matchCat && matchNoise && matchQuery));
        });
      }

      sevButtons.forEach(function (btn) {
        btn.addEventListener('click', function () {
          activeSev = btn.getAttribute('data-sev-filter') || 'all';
          sevButtons.forEach(function (b) { b.classList.toggle('active', b === btn); });
          applyFilters();
        });
      });

      if (catSelect) catSelect.addEventListener('change', applyFilters);
      if (searchInput) searchInput.addEventListener('input', applyFilters);
      if (hideNoiseToggle) hideNoiseToggle.addEventListener('change', applyFilters);

      const expandBtn = document.getElementById('expand-all-btn');
      if (expandBtn) {
        expandBtn.addEventListener('click', function () {
          document.querySelectorAll('.diff-details').forEach(function (d) { d.setAttribute('open', ''); });
        });
      }
      const collapseBtn = document.getElementById('collapse-all-btn');
      if (collapseBtn) {
        collapseBtn.addEventListener('click', function () {
          document.querySelectorAll('.diff-details').forEach(function (d) { d.removeAttribute('open'); });
        });
      }

      syncChecklistUI();
    })();
  </script>
</body>
</html>`;
}
