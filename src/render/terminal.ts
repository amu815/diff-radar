import type { FindingCategory, RadarReport, RiskTier, Verdict } from '../types.js';

export interface TerminalRenderOptions {
  noColor?: boolean;
}

interface Palette {
  reset: string;
  bold: string;
  dim: string;
  red: string;
  brightRed: string;
  yellow: string;
  green: string;
  cyan: string;
  blue: string;
  magenta: string;
  gray: string;
  bgRed: string;
  bgYellow: string;
  bgGreen: string;
}

function createPalette(useColor: boolean): Palette {
  if (!useColor) {
    return {
      reset: '',
      bold: '',
      dim: '',
      red: '',
      brightRed: '',
      yellow: '',
      green: '',
      cyan: '',
      blue: '',
      magenta: '',
      gray: '',
      bgRed: '',
      bgYellow: '',
      bgGreen: '',
    };
  }
  return {
    reset: '\x1b[0m',
    bold: '\x1b[1m',
    dim: '\x1b[2m',
    red: '\x1b[31m',
    brightRed: '\x1b[91m',
    yellow: '\x1b[33m',
    green: '\x1b[32m',
    cyan: '\x1b[36m',
    blue: '\x1b[34m',
    magenta: '\x1b[35m',
    gray: '\x1b[90m',
    bgRed: '\x1b[41;97;1m',
    bgYellow: '\x1b[43;30;1m',
    bgGreen: '\x1b[42;30;1m',
  };
}

const CATEGORY_LABELS: ReadonlyArray<{ key: FindingCategory; label: string }> = [
  { key: 'security', label: 'Security      ' },
  { key: 'schema', label: 'Data & Schema ' },
  { key: 'testing', label: 'Test Integrity' },
  { key: 'api', label: 'API & Deps    ' },
  { key: 'reliability', label: 'Reliability   ' },
  { key: 'hygiene', label: 'AI-Slop       ' },
];

function tierBadge(tier: RiskTier, score: number, c: Palette): string {
  const padded = String(score).padStart(3, ' ');
  switch (tier) {
    case 'critical':
      return `${c.brightRed}${c.bold}[CRIT ${padded}]${c.reset}`;
    case 'high':
      return `${c.red}${c.bold}[HIGH ${padded}]${c.reset}`;
    case 'medium':
      return `${c.yellow}[MED  ${padded}]${c.reset}`;
    case 'low':
      return `${c.green}[LOW  ${padded}]${c.reset}`;
  }
}

function severityLabel(tier: RiskTier, c: Palette): string {
  switch (tier) {
    case 'critical':
      return `${c.brightRed}${c.bold}CRITICAL${c.reset}`;
    case 'high':
      return `${c.red}${c.bold}HIGH    ${c.reset}`;
    case 'medium':
      return `${c.yellow}${c.bold}MEDIUM  ${c.reset}`;
    case 'low':
      return `${c.cyan}LOW     ${c.reset}`;
  }
}

function verdictBanner(verdict: Verdict, score: number, c: Palette): string {
  const text = ` RISK ${score}/100 [${verdict}] `;
  if (verdict === 'BLOCK') {
    return `${c.bgRed}${text}${c.reset}`;
  }
  if (verdict === 'REVIEW CAREFULLY') {
    return `${c.bgYellow}${text}${c.reset}`;
  }
  return `${c.bgGreen}${text}${c.reset}`;
}

function renderBar(count: number, maxCount: number, width: number, c: Palette): string {
  const filled = count === 0 ? 0 : Math.max(1, Math.round((count / Math.max(1, maxCount)) * width));
  const empty = Math.max(0, width - filled);
  const color = count >= 3 ? c.brightRed : count >= 2 ? c.yellow : count >= 1 ? c.cyan : c.gray;
  return `${color}${'█'.repeat(filled)}${c.gray}${'░'.repeat(empty)}${c.reset}`;
}

export function renderTerminalReport(
  report: RadarReport,
  options: TerminalRenderOptions = {}
): string {
  const envNoColor = process.env['NO_COLOR'] !== undefined;
  const useColor = !(options.noColor === true || envNoColor);
  const c = createPalette(useColor);
  const lines: string[] = [];

  const divider = `${c.gray}${'─'.repeat(76)}${c.reset}`;

  lines.push(`${c.cyan}${c.bold}╭──────────────────────────────────────────────────────────────────────────╮${c.reset}`);
  lines.push(
    `${c.cyan}${c.bold}│${c.reset}  ${c.bold}DIFF-RADAR${c.reset} ${c.gray}v${report.version}${c.reset}  ·  Local Risk-Ranked Diff & AI-PR Reviewer           ${c.cyan}${c.bold}│${c.reset}`
  );
  lines.push(`${c.cyan}${c.bold}╰──────────────────────────────────────────────────────────────────────────╯${c.reset}`);

  lines.push(
    `  ${verdictBanner(report.verdict, report.overallRiskScore, c)}   ` +
      `${c.bold}${report.totalFiles}${c.reset} files  ` +
      `${c.green}+${report.totalAdditions}${c.reset}/${c.red}-${report.totalDeletions}${c.reset}  ` +
      `~${c.bold}${report.estimatedReviewMinutes} min${c.reset} review`
  );
  lines.push(
    `  ${c.gray}Source:${c.reset} ${report.sourceLabel}   ${c.gray}Hash:${c.reset} ${report.diffHash}   ` +
      `${c.gray}Findings:${c.reset} ` +
      `${c.brightRed}${report.severityCounts.critical} critical${c.reset}, ` +
      `${c.red}${report.severityCounts.high} high${c.reset}, ` +
      `${c.yellow}${report.severityCounts.medium} medium${c.reset}, ` +
      `${c.cyan}${report.severityCounts.low} low${c.reset}`
  );
  lines.push('');

  if (report.totalFiles === 0) {
    lines.push(`  ${c.green}✓ No diff changes detected.${c.reset}`);
    return lines.join('\n');
  }

  // 6-Category Breakdown
  lines.push(`  ${c.bold}6-CATEGORY RISK RADAR${c.reset}`);
  lines.push(`  ${divider}`);
  const maxCat = Math.max(1, ...Object.values(report.categoryCounts));
  for (let i = 0; i < CATEGORY_LABELS.length; i += 2) {
    const left = CATEGORY_LABELS[i];
    const right = CATEGORY_LABELS[i + 1];
    if (!left) {
      continue;
    }
    const leftCount = report.categoryCounts[left.key];
    const leftCol = `${left.label} ${renderBar(leftCount, maxCat, 10, c)} ${String(leftCount).padStart(2, ' ')}`;
    if (right) {
      const rightCount = report.categoryCounts[right.key];
      const rightCol = `${right.label} ${renderBar(rightCount, maxCat, 10, c)} ${String(rightCount).padStart(2, ' ')}`;
      lines.push(`  ${leftCol}    ${rightCol}`);
    } else {
      lines.push(`  ${leftCol}`);
    }
  }
  lines.push('');

  // Recommended Reviewer Reading Order
  lines.push(`  ${c.bold}RECOMMENDED REVIEWER READING ORDER (#1 → #${report.files.length})${c.reset}`);
  lines.push(`  ${divider}`);
  for (let i = 0; i < report.files.length; i++) {
    const f = report.files[i];
    if (!f) {
      continue;
    }
    const rank = `#${i + 1}`.padEnd(3, ' ');
    const badge = tierBadge(f.riskTier, f.riskScore, c);
    const churn = `${c.green}+${f.additions}${c.reset}/${c.red}-${f.deletions}${c.reset}`;
    const displayPath = f.oldPath ? `${f.oldPath} → ${f.path}` : f.path;
    const noiseSuffix = f.isGeneratedOrNoise
      ? ` ${c.gray}[noise — skim last]${c.reset}`
      : f.tags.length > 0
        ? ` ${c.gray}[${f.tags.slice(0, 2).join(', ')}]${c.reset}`
        : '';
    const mins = f.isGeneratedOrNoise ? '<1m' : `~${Math.ceil(f.estimatedMinutes)}m`;
    lines.push(
      `  ${c.bold}${rank}${c.reset} ${badge}  ${displayPath}  (${churn}, ${c.gray}${mins}${c.reset})${noiseSuffix}`
    );
  }
  lines.push('');

  // Findings Detail
  if (report.findings.length === 0) {
    lines.push(`  ${c.green}${c.bold}✓ Zero risk or AI-slop findings detected across ${report.totalFiles} file(s).${c.reset}`);
    return lines.join('\n');
  }

  lines.push(`  ${c.bold}DETAILED FINDINGS (${report.findings.length})${c.reset}`);
  lines.push(`  ${divider}`);
  for (const finding of report.findings) {
    const loc = finding.line !== undefined ? `${finding.file}:${finding.line}` : finding.file;
    const sidePrefix = finding.side === 'add' ? '+' : finding.side === 'del' ? '-' : '•';
    const sideColor =
      finding.side === 'add' ? c.green : finding.side === 'del' ? c.red : c.gray;
    lines.push(
      `  ${severityLabel(finding.severity, c)} ${c.bold}${finding.ruleId}${c.reset}  ${c.cyan}${loc}${c.reset}`
    );
    lines.push(`           ${finding.title}`);
    if (finding.evidence) {
      lines.push(`           ${sideColor}${sidePrefix} ${finding.evidence}${c.reset}`);
    }
    lines.push(`           ${c.gray}Fix: ${finding.remediation}${c.reset}`);
    lines.push('');
  }

  return lines.join('\n').trimEnd();
}
