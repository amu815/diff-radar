import type { FindingCategory, RadarReport, RiskTier } from '../types.js';

function escapeXml(input: string): string {
  return input
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;');
}

function truncateMiddle(text: string, maxLen: number): string {
  if (text.length <= maxLen) {
    return text;
  }
  if (maxLen <= 5) {
    return text.slice(0, maxLen);
  }
  const head = Math.ceil((maxLen - 1) / 2);
  const tail = Math.floor((maxLen - 1) / 2);
  return `${text.slice(0, head)}…${text.slice(text.length - tail)}`;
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

const CATEGORIES: ReadonlyArray<{ key: FindingCategory; label: string }> = [
  { key: 'security', label: 'Security' },
  { key: 'schema', label: 'Data & Schema' },
  { key: 'testing', label: 'Test Integrity' },
  { key: 'api', label: 'API & Deps' },
  { key: 'reliability', label: 'Reliability' },
  { key: 'hygiene', label: 'AI-Slop' },
];

export function renderSvgCard(report: RadarReport): string {
  const width = 860;
  const height = 400;

  const ringRadius = 56;
  const ringCircumference = 2 * Math.PI * ringRadius;
  const ringOffset = ringCircumference - (report.overallRiskScore / 100) * ringCircumference;
  const accentColor = tierColor(report.overallRiskTier);

  const verdictBg =
    report.verdict === 'BLOCK'
      ? '#3a1420'
      : report.verdict === 'REVIEW CAREFULLY'
        ? '#3a2412'
        : '#123526';

  const maxCatCount = Math.max(1, ...Object.values(report.categoryCounts));
  const categoryBarsSvg = CATEGORIES.map((cat, idx) => {
    const y = 148 + idx * 38;
    const count = report.categoryCounts[cat.key];
    const barMaxW = 122;
    const barW = count === 0 ? 0 : Math.max(8, Math.round((count / maxCatCount) * barMaxW));
    const fill = count >= 3 ? '#ff4d6a' : count >= 2 ? '#ff8b3d' : count >= 1 ? '#58a6ff' : '#243049';
    return `
    <text x="292" y="${y}" fill="#9fb0ce" font-size="12" font-family="ui-monospace, SFMono-Regular, Menlo, monospace">${escapeXml(cat.label)}</text>
    <rect x="400" y="${y - 10}" width="${barMaxW}" height="10" rx="5" fill="#1b2438" />
    ${barW > 0 ? `<rect x="400" y="${y - 10}" width="${barW}" height="10" rx="5" fill="${fill}" />` : ''}
    <text x="536" y="${y}" text-anchor="end" fill="#e6edf7" font-size="12" font-weight="700" font-family="ui-monospace, SFMono-Regular, Menlo, monospace">${count}</text>`;
  }).join('');

  const topFiles = report.files.slice(0, 5);
  const queueRowsSvg =
    topFiles.length === 0
      ? `<text x="572" y="146" fill="#8ea0c0" font-size="12" font-family="ui-monospace, SFMono-Regular, Menlo, monospace">No changed files</text>`
      : topFiles
          .map((file, idx) => {
            const y = 148 + idx * 45;
            const c = tierColor(file.riskTier);
            const shortPath = truncateMiddle(file.path, 24);
            return `
    <rect x="566" y="${y - 20}" width="262" height="36" rx="7" fill="#151d2e" stroke="#243049" stroke-width="1" />
    <text x="576" y="${y + 2}" fill="#58a6ff" font-size="12" font-weight="700" font-family="ui-monospace, SFMono-Regular, Menlo, monospace">#${idx + 1}</text>
    <text x="600" y="${y + 2}" fill="#e6edf7" font-size="11.5" font-family="ui-monospace, SFMono-Regular, Menlo, monospace">${escapeXml(shortPath)}</text>
    <text x="818" y="${y + 2}" text-anchor="end" fill="${c}" font-size="12" font-weight="700" font-family="ui-monospace, SFMono-Regular, Menlo, monospace">${file.riskScore}</text>`;
          })
          .join('');

  const safeSource = truncateMiddle(report.sourceLabel, 38);

  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${width} ${height}" width="${width}" height="${height}" role="img" aria-label="Diff Radar Risk Card">
  <defs>
    <linearGradient id="bgGrad" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="#0d1320" />
      <stop offset="100%" stop-color="#090d16" />
    </linearGradient>
  </defs>

  <rect x="0" y="0" width="860" height="400" rx="16" fill="url(#bgGrad)" stroke="#26324c" stroke-width="2" />

  <!-- Top Header -->
  <text x="32" y="40" fill="#e6edf7" font-size="19" font-weight="800" font-family="-apple-system, BlinkMacSystemFont, Segoe UI, sans-serif">DIFF-RADAR</text>
  <text x="160" y="40" fill="#6f82a3" font-size="12" font-family="ui-monospace, SFMono-Regular, Menlo, monospace">v${escapeXml(report.version)} · #${escapeXml(report.diffHash)}</text>
  <text x="32" y="62" fill="#8ea0c0" font-size="12" font-family="ui-monospace, SFMono-Regular, Menlo, monospace">${escapeXml(safeSource)}</text>

  <!-- Verdict Pill -->
  <rect x="614" y="20" width="214" height="36" rx="18" fill="${verdictBg}" stroke="${accentColor}" stroke-width="1.5" />
  <text x="721" y="43" text-anchor="middle" fill="${accentColor}" font-size="13" font-weight="800" font-family="ui-monospace, SFMono-Regular, Menlo, monospace">${escapeXml(report.verdict)}</text>

  <line x1="28" y1="78" x2="832" y2="78" stroke="#1f2940" stroke-width="1" />

  <!-- Left Panel: Overall Risk Gauge -->
  <rect x="28" y="92" width="236" height="280" rx="12" fill="#111827" stroke="#222e46" stroke-width="1" />
  <circle cx="146" cy="182" r="${ringRadius}" fill="none" stroke="#1e2940" stroke-width="10" />
  <circle cx="146" cy="182" r="${ringRadius}" fill="none" stroke="${accentColor}" stroke-width="10"
    stroke-linecap="round"
    stroke-dasharray="${ringCircumference.toFixed(2)}"
    stroke-dashoffset="${ringOffset.toFixed(2)}"
    transform="rotate(-90 146 182)" />
  <text x="146" y="184" text-anchor="middle" fill="#e6edf7" font-size="30" font-weight="800" font-family="-apple-system, BlinkMacSystemFont, Segoe UI, sans-serif">${report.overallRiskScore}</text>
  <text x="146" y="204" text-anchor="middle" fill="#8ea0c0" font-size="11" font-family="ui-monospace, SFMono-Regular, Menlo, monospace">/ 100 RISK</text>

  <text x="48" y="276" fill="#ff4d6a" font-size="12" font-weight="700" font-family="ui-monospace, SFMono-Regular, Menlo, monospace">CRIT: ${report.severityCounts.critical}</text>
  <text x="152" y="276" fill="#ff8b3d" font-size="12" font-weight="700" font-family="ui-monospace, SFMono-Regular, Menlo, monospace">HIGH: ${report.severityCounts.high}</text>
  <text x="48" y="302" fill="#f5c451" font-size="12" font-weight="700" font-family="ui-monospace, SFMono-Regular, Menlo, monospace">MED:  ${report.severityCounts.medium}</text>
  <text x="152" y="302" fill="#3dd68c" font-size="12" font-weight="700" font-family="ui-monospace, SFMono-Regular, Menlo, monospace">LOW:  ${report.severityCounts.low}</text>

  <text x="146" y="344" text-anchor="middle" fill="#8ea0c0" font-size="11.5" font-family="ui-monospace, SFMono-Regular, Menlo, monospace">${report.totalFiles} files · +${report.totalAdditions}/-${report.totalDeletions} · ~${report.estimatedReviewMinutes}m</text>

  <!-- Center Panel: 6-Category Breakdown -->
  <rect x="278" y="92" width="272" height="280" rx="12" fill="#111827" stroke="#222e46" stroke-width="1" />
  <text x="292" y="114" fill="#e6edf7" font-size="12" font-weight="700" font-family="-apple-system, BlinkMacSystemFont, Segoe UI, sans-serif">RISK BY CATEGORY</text>
  ${categoryBarsSvg}

  <!-- Right Panel: Priority Reading Queue -->
  <rect x="560" y="92" width="274" height="280" rx="12" fill="#111827" stroke="#222e46" stroke-width="1" />
  <text x="572" y="114" fill="#e6edf7" font-size="12" font-weight="700" font-family="-apple-system, BlinkMacSystemFont, Segoe UI, sans-serif">PRIORITY READING ORDER</text>
  ${queueRowsSvg}
</svg>`;
}
