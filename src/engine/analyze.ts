import { createHash } from 'node:crypto';
import { basename, extname } from 'node:path';
import { analyzeDiffFiles, isTestFile } from '../analyzers/rules.js';
import { parseUnifiedDiff } from '../parser/unified.js';
import {
  PACKAGE_VERSION,
  type AnalyzeOptions,
  type DiffFile,
  type DiffFinding,
  type FileReviewSummary,
  type FindingCategory,
  type RadarReport,
  type RiskTier,
  type Verdict,
} from '../types.js';

const LOCKFILES = new Set([
  'package-lock.json',
  'npm-shrinkwrap.json',
  'yarn.lock',
  'pnpm-lock.yaml',
  'bun.lock',
  'bun.lockb',
  'cargo.lock',
  'poetry.lock',
  'uv.lock',
  'pipfile.lock',
  'gemfile.lock',
  'composer.lock',
  'go.sum',
]);

const AGENT_DOC_FILES = new Set(['agents.md', 'claude.md', 'skill.md']);

export function isGeneratedOrNoiseFile(filePath: string): boolean {
  const norm = filePath.replace(/\\/g, '/');
  const base = basename(norm);
  const lowerBase = base.toLowerCase();

  if (LOCKFILES.has(lowerBase)) {
    return true;
  }

  if (
    /(?:^|\/)(?:dist|build|coverage|vendor|__snapshots__|\.next)\//i.test(norm) ||
    /\.(?:min\.js|min\.css|map|snap|pb\.go|generated\.[A-Za-z0-9]+)$/i.test(lowerBase) ||
    /_pb2\.py$/i.test(lowerBase)
  ) {
    return true;
  }

  if (AGENT_DOC_FILES.has(lowerBase)) {
    return false;
  }

  const ext = extname(lowerBase);
  if (
    ext === '.md' ||
    ext === '.mdx' ||
    ext === '.txt' ||
    ext === '.rst' ||
    lowerBase === 'license' ||
    lowerBase.startsWith('changelog')
  ) {
    return true;
  }

  return false;
}

interface PathSensitivity {
  bonus: number;
  tags: string[];
  fallbackCategory: FindingCategory;
}

function inspectPathSensitivity(filePath: string, isNoise: boolean): PathSensitivity {
  const norm = filePath.replace(/\\/g, '/');
  const lower = norm.toLowerCase();
  const base = basename(lower);
  const tags: string[] = [];
  let bonus = 0;
  let fallbackCategory: FindingCategory = 'hygiene';

  if (isNoise) {
    if (LOCKFILES.has(base)) {
      tags.push('noise:lockfile');
    } else if (/\.(?:md|mdx|txt|rst)$/.test(base) || base.startsWith('changelog')) {
      tags.push('noise:docs');
    } else {
      tags.push('noise:generated');
    }
    return { bonus: 0, tags, fallbackCategory: 'hygiene' };
  }

  if (isTestFile(norm)) {
    tags.push('test');
    fallbackCategory = 'testing';
  }

  if (
    /(?:^|\/|[._-])(?:auth|login|oauth|jwt|token|session|permission|rbac|crypto|secret|security)(?:$|\/|[._-])/.test(
      lower
    )
  ) {
    bonus += 8;
    tags.push('sensitive:auth');
    fallbackCategory = 'security';
  }

  if (
    /(?:^|\/|[._-])(?:billing|payment|stripe|invoice|checkout|ledger|wallet)(?:$|\/|[._-])/.test(
      lower
    )
  ) {
    bonus += 7;
    tags.push('sensitive:billing');
    if (fallbackCategory === 'hygiene') {
      fallbackCategory = 'reliability';
    }
  }

  if (
    /(?:^|\/)(?:migrations?|schema|prisma|drizzle|alembic)\//.test(lower) ||
    /\.sql$/.test(lower)
  ) {
    bonus += 8;
    tags.push('sensitive:db');
    fallbackCategory = 'schema';
  }

  if (
    /(?:^|\/|[._-])(?:routes?|router|controllers?|endpoints?|openapi|graphql)(?:$|\/|[._-])/.test(
      lower
    ) ||
    /\.proto$/.test(lower)
  ) {
    bonus += 5;
    tags.push('surface:api');
    if (fallbackCategory === 'hygiene') {
      fallbackCategory = 'api';
    }
  }

  if (
    base === 'package.json' ||
    base === 'dockerfile' ||
    base.startsWith('docker-compose') ||
    /\.tf(?:vars)?$/.test(base) ||
    base === '.mcp.json' ||
    AGENT_DOC_FILES.has(base)
  ) {
    bonus += 5;
    tags.push('surface:infra');
    if (fallbackCategory === 'hygiene') {
      fallbackCategory = base === 'package.json' ? 'api' : 'schema';
    }
  }

  return { bonus: Math.min(14, bonus), tags, fallbackCategory };
}

const TIER_RANK: Record<RiskTier, number> = {
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

function sortFindings(a: DiffFinding, b: DiffFinding): number {
  const sevDiff = TIER_RANK[b.severity] - TIER_RANK[a.severity];
  if (sevDiff !== 0) {
    return sevDiff;
  }
  if (b.weight !== a.weight) {
    return b.weight - a.weight;
  }
  return (a.line ?? 0) - (b.line ?? 0);
}

function computeFileRiskScore(
  file: DiffFile,
  findings: DiffFinding[],
  sensitivityBonus: number,
  isNoise: boolean
): number {
  const churn = file.additions + file.deletions;

  if (isNoise && findings.length === 0) {
    return churn === 0 ? 0 : Math.min(2, Math.ceil(churn / 400));
  }

  const sorted = [...findings].sort(sortFindings);
  let findingScore = 0;
  for (let i = 0; i < sorted.length; i++) {
    const f = sorted[i];
    if (!f) {
      continue;
    }
    const factor = i === 0 ? 1.0 : i === 1 ? 0.6 : i === 2 ? 0.45 : 0.3;
    findingScore += f.weight * factor;
  }

  const churnBonus = file.isBinary ? 4 : Math.min(12, Math.ceil(churn / 25));
  let raw = Math.round(findingScore + sensitivityBonus + Math.max(4, churnBonus));

  const hasCritical = findings.some((f) => f.severity === 'critical');
  const hasHigh = findings.some((f) => f.severity === 'high');
  const hasMedium = findings.some((f) => f.severity === 'medium');

  if (hasCritical) {
    raw = Math.max(82, raw);
  } else if (hasHigh) {
    raw = Math.max(56, raw);
  } else if (hasMedium) {
    raw = Math.max(28, raw);
  }

  return Math.max(0, Math.min(100, raw));
}

function determineFileRiskTier(score: number, findings: DiffFinding[]): RiskTier {
  if (findings.some((f) => f.severity === 'critical') || score >= 80) {
    return 'critical';
  }
  if (findings.some((f) => f.severity === 'high') || score >= 55) {
    return 'high';
  }
  if (findings.some((f) => f.severity === 'medium') || score >= 25) {
    return 'medium';
  }
  return 'low';
}

function determinePrimaryCategory(
  findings: DiffFinding[],
  fallback: FindingCategory
): FindingCategory {
  if (findings.length === 0) {
    return fallback;
  }
  const weights: Record<FindingCategory, number> = {
    security: 0,
    schema: 0,
    api: 0,
    reliability: 0,
    testing: 0,
    hygiene: 0,
  };
  for (const f of findings) {
    weights[f.category] += f.weight;
  }
  let best: FindingCategory = fallback;
  let bestWeight = -1;
  const order: FindingCategory[] = ['security', 'schema', 'testing', 'api', 'reliability', 'hygiene'];
  for (const cat of order) {
    if (weights[cat] > bestWeight) {
      bestWeight = weights[cat];
      best = cat;
    }
  }
  return best;
}

function computeDiffHash(rawDiff: string, files: DiffFile[]): string {
  const canonical =
    rawDiff.trim().length > 0
      ? rawDiff.replace(/\r\n/g, '\n').trim()
      : JSON.stringify(files.map((f) => [f.path, f.status, f.additions, f.deletions]));
  return createHash('sha256').update(canonical).digest('hex').slice(0, 12);
}

export function analyzeDiff(
  files: DiffFile[],
  options: AnalyzeOptions = {},
  rawDiffForHash = ''
): RadarReport {
  const sourceLabel = options.sourceLabel ?? 'git diff';
  const generatedAt = options.generatedAt ?? new Date().toISOString();
  const diffHash = computeDiffHash(rawDiffForHash, files);

  const allFindings = analyzeDiffFiles(files);
  const findingsByFile = new Map<string, DiffFinding[]>();
  for (const finding of allFindings) {
    const existing = findingsByFile.get(finding.file);
    if (existing) {
      existing.push(finding);
    } else {
      findingsByFile.set(finding.file, [finding]);
    }
  }

  const categoryCounts: Record<FindingCategory, number> = {
    security: 0,
    schema: 0,
    api: 0,
    reliability: 0,
    testing: 0,
    hygiene: 0,
  };
  const severityCounts: Record<RiskTier, number> = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
  };

  for (const f of allFindings) {
    categoryCounts[f.category]++;
    severityCounts[f.severity]++;
  }

  let totalAdditions = 0;
  let totalDeletions = 0;

  const summaries: FileReviewSummary[] = files.map((file) => {
    totalAdditions += file.additions;
    totalDeletions += file.deletions;

    const fileFindings = [...(findingsByFile.get(file.path) ?? [])].sort(sortFindings);
    const hasHighOrCrit = fileFindings.some(
      (f) => f.severity === 'critical' || f.severity === 'high'
    );
    const isNoise = isGeneratedOrNoiseFile(file.path) && !hasHighOrCrit;
    const sensitivity = inspectPathSensitivity(file.path, isNoise);
    const riskScore = computeFileRiskScore(file, fileFindings, sensitivity.bonus, isNoise);
    const riskTier = determineFileRiskTier(riskScore, fileFindings);
    const primaryCategory = determinePrimaryCategory(fileFindings, sensitivity.fallbackCategory);

    const tags = [...sensitivity.tags];
    if (file.isBinary) {
      tags.push('binary');
    }
    for (const f of fileFindings) {
      const catTag = `risk:${f.category}`;
      if (!tags.includes(catTag)) {
        tags.push(catTag);
      }
    }

    const churn = file.additions + file.deletions;
    const estimatedMinutes = isNoise
      ? 0.5
      : Math.max(
          1,
          Math.round((churn / 35 + fileFindings.length * 1.1 + (riskTier === 'critical' ? 1.5 : 0)) * 2) / 2
        );

    const summary: FileReviewSummary = {
      path: file.path,
      status: file.status,
      additions: file.additions,
      deletions: file.deletions,
      riskScore,
      riskTier,
      primaryCategory,
      isGeneratedOrNoise: isNoise,
      estimatedMinutes,
      findings: fileFindings,
      tags,
    };
    if (file.oldPath !== undefined) {
      summary.oldPath = file.oldPath;
    }
    if (file.isBinary) {
      summary.isBinary = true;
    }
    return summary;
  });

  // Sort by riskScore desc, with noise files sunk cleanly to the bottom
  summaries.sort((a, b) => {
    if (a.isGeneratedOrNoise !== b.isGeneratedOrNoise) {
      return a.isGeneratedOrNoise ? 1 : -1;
    }
    if (b.riskScore !== a.riskScore) {
      return b.riskScore - a.riskScore;
    }
    const tierDiff = TIER_RANK[b.riskTier] - TIER_RANK[a.riskTier];
    if (tierDiff !== 0) {
      return tierDiff;
    }
    const churnA = a.additions + a.deletions;
    const churnB = b.additions + b.deletions;
    if (churnB !== churnA) {
      return churnB - churnA;
    }
    return a.path.localeCompare(b.path);
  });

  // Order global findings in reviewer reading order
  const orderedFindings: DiffFinding[] = [];
  for (const s of summaries) {
    orderedFindings.push(...s.findings);
  }

  let overallRiskScore = 0;
  if (summaries.length > 0) {
    const nonNoiseScores = summaries
      .filter((s) => !s.isGeneratedOrNoise)
      .map((s) => s.riskScore)
      .sort((a, b) => b - a);

    if (nonNoiseScores.length === 0) {
      overallRiskScore = Math.max(...summaries.map((s) => s.riskScore));
    } else {
      const top = nonNoiseScores[0] ?? 0;
      const second = nonNoiseScores[1] ?? 0;
      const third = nonNoiseScores[2] ?? 0;
      const restSum = nonNoiseScores.slice(3).reduce((acc, v) => acc + v, 0);
      const composite =
        top +
        second * 0.16 +
        third * 0.08 +
        Math.min(8, restSum * 0.025) +
        Math.min(10, severityCounts.critical * 2 + severityCounts.high * 1);
      overallRiskScore = Math.max(0, Math.min(100, Math.round(composite)));

      if (severityCounts.critical > 0) {
        overallRiskScore = Math.max(78, overallRiskScore);
      } else if (severityCounts.high > 0) {
        overallRiskScore = Math.max(55, overallRiskScore);
      } else if (severityCounts.medium > 0) {
        overallRiskScore = Math.max(25, overallRiskScore);
      }
    }
  }

  let overallRiskTier: RiskTier = 'low';
  if (severityCounts.critical > 0 || overallRiskScore >= 75) {
    overallRiskTier = 'critical';
  } else if (severityCounts.high > 0 || overallRiskScore >= 50) {
    overallRiskTier = 'high';
  } else if (severityCounts.medium > 0 || overallRiskScore >= 25) {
    overallRiskTier = 'medium';
  }

  let verdict: Verdict = 'LOOKS GOOD';
  if (severityCounts.critical > 0 || overallRiskScore >= 75) {
    verdict = 'BLOCK';
  } else if (severityCounts.high > 0 || overallRiskScore >= 35) {
    verdict = 'REVIEW CAREFULLY';
  }

  const rawMinutes = summaries.reduce((acc, f) => acc + f.estimatedMinutes, 0);
  const estimatedReviewMinutes = summaries.length === 0 ? 0 : Math.max(1, Math.ceil(rawMinutes));

  return {
    version: PACKAGE_VERSION,
    generatedAt,
    sourceLabel,
    diffHash,
    totalFiles: summaries.length,
    totalAdditions,
    totalDeletions,
    overallRiskScore,
    overallRiskTier,
    verdict,
    estimatedReviewMinutes,
    categoryCounts,
    severityCounts,
    files: summaries,
    findings: orderedFindings,
    rawDiffFiles: files,
  };
}

export function analyzeRawDiff(rawDiff: string, options: AnalyzeOptions = {}): RadarReport {
  const parsed = parseUnifiedDiff(rawDiff);
  return analyzeDiff(parsed, options, rawDiff);
}

export function exceedsFailThreshold(report: RadarReport, failOn: RiskTier): boolean {
  if (report.totalFiles === 0) {
    return false;
  }
  const threshold = TIER_RANK[failOn];
  if (report.findings.some((f) => TIER_RANK[f.severity] >= threshold)) {
    return true;
  }
  if (failOn === 'low') {
    return report.overallRiskScore >= 25;
  }
  return TIER_RANK[report.overallRiskTier] >= threshold;
}
