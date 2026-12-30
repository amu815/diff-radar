import type { RadarReport, RiskTier, Verdict } from '../types.js';

function escapeMdTable(text: string): string {
  return text.replace(/\|/g, '\\|').replace(/\r?\n/g, ' ');
}

function verdictIcon(verdict: Verdict): string {
  if (verdict === 'BLOCK') {
    return '🛑';
  }
  if (verdict === 'REVIEW CAREFULLY') {
    return '⚠️';
  }
  return '✅';
}

function tierBadge(tier: RiskTier): string {
  switch (tier) {
    case 'critical':
      return '🔴 CRITICAL';
    case 'high':
      return '🟠 HIGH';
    case 'medium':
      return '🟡 MEDIUM';
    case 'low':
      return '🟢 LOW';
  }
}

export function renderMarkdownReport(report: RadarReport): string {
  const lines: string[] = [];

  lines.push(
    `## ${verdictIcon(report.verdict)} Diff Radar: **${report.verdict}** — Risk Score **${report.overallRiskScore}/100**`
  );
  lines.push('');
  lines.push(
    `> **Source:** \`${report.sourceLabel}\` · **Files:** ${report.totalFiles} (\`+${report.totalAdditions}\` / \`-${report.totalDeletions}\`) · **Est. Review:** ~${report.estimatedReviewMinutes} min · **Hash:** \`${report.diffHash}\``
  );
  lines.push('');
  lines.push(
    `**Findings:** 🔴 **${report.severityCounts.critical}** Critical · 🟠 **${report.severityCounts.high}** High · 🟡 **${report.severityCounts.medium}** Medium · 🟢 **${report.severityCounts.low}** Low`
  );
  lines.push('');

  if (report.totalFiles === 0) {
    lines.push('_No file changes detected in this diff._');
    return lines.join('\n');
  }

  lines.push('### 📋 Recommended Reviewer Reading Order');
  lines.push('');
  lines.push('| # | File | Risk | Churn | Est. | Signals |');
  lines.push('| :-: | :--- | :--- | :---: | :---: | :--- |');

  for (let i = 0; i < report.files.length; i++) {
    const f = report.files[i];
    if (!f) {
      continue;
    }
    const displayPath = f.oldPath ? `\`${escapeMdTable(f.oldPath)}\` → \`${escapeMdTable(f.path)}\`` : `\`${escapeMdTable(f.path)}\``;
    const est = f.isGeneratedOrNoise ? '<1m' : `~${Math.ceil(f.estimatedMinutes)}m`;
    const signals = f.isGeneratedOrNoise
      ? '_noise / lockfile (skim last)_'
      : f.findings.length > 0
        ? escapeMdTable(
            Array.from(new Set(f.findings.map((item) => `\`${item.ruleId}\``))).join(', ')
          )
        : f.tags.length > 0
          ? escapeMdTable(f.tags.join(', '))
          : 'clean';

    lines.push(
      `| **#${i + 1}** | ${displayPath} | ${tierBadge(f.riskTier)} (**${f.riskScore}**) | \`+${f.additions}\` / \`-${f.deletions}\` | ${est} | ${signals} |`
    );
  }
  lines.push('');

  if (report.findings.length === 0) {
    lines.push('✅ **Zero security, reliability, test-integrity, or AI-slop findings detected.**');
    return lines.join('\n');
  }

  lines.push(`<details open>`);
  lines.push(`<summary><strong>🔍 Detailed Findings (${report.findings.length})</strong></summary>`);
  lines.push('');

  for (const finding of report.findings) {
    const loc = finding.line !== undefined ? `${finding.file}:${finding.line}` : finding.file;
    lines.push(
      `- ${tierBadge(finding.severity)} **\`${finding.ruleId}\`** in \`${escapeMdTable(loc)}\` — **${escapeMdTable(finding.title)}**`
    );
    lines.push(`  - ${finding.message}`);
    if (finding.evidence) {
      const prefix = finding.side === 'add' ? '+' : finding.side === 'del' ? '-' : ' ';
      lines.push(`  - Evidence: \`${prefix} ${finding.evidence.replace(/`/g, "'")}\``);
    }
    lines.push(`  - *Remediation:* ${finding.remediation}`);
  }

  lines.push('');
  lines.push('</details>');
  lines.push('');
  lines.push(`_Generated locally offline by \`diff-radar v${report.version}\`._`);

  return lines.join('\n');
}
