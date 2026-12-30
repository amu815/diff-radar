export const PACKAGE_VERSION = '0.1.0';

export type RiskTier = 'critical' | 'high' | 'medium' | 'low';

export type FindingCategory =
  | 'security'
  | 'schema'
  | 'api'
  | 'reliability'
  | 'testing'
  | 'hygiene';

export type Verdict = 'BLOCK' | 'REVIEW CAREFULLY' | 'LOOKS GOOD';

export type DiffFileStatus = 'added' | 'modified' | 'deleted' | 'renamed';

export interface DiffLine {
  type: 'add' | 'del' | 'context';
  oldLine?: number;
  newLine?: number;
  content: string;
}

export interface DiffHunk {
  header: string;
  oldStart: number;
  oldCount: number;
  newStart: number;
  newCount: number;
  lines: DiffLine[];
}

export interface DiffFile {
  path: string;
  oldPath?: string;
  status: DiffFileStatus;
  isBinary: boolean;
  additions: number;
  deletions: number;
  hunks: DiffHunk[];
}

export interface DiffFinding {
  ruleId: string;
  category: FindingCategory;
  severity: RiskTier;
  file: string;
  line?: number;
  side: 'add' | 'del' | 'file';
  title: string;
  message: string;
  evidence?: string;
  remediation: string;
  weight: number;
}

export interface FileReviewSummary {
  path: string;
  oldPath?: string;
  status: DiffFileStatus;
  isBinary?: boolean;
  additions: number;
  deletions: number;
  riskScore: number;
  riskTier: RiskTier;
  primaryCategory: FindingCategory;
  isGeneratedOrNoise: boolean;
  estimatedMinutes: number;
  findings: DiffFinding[];
  tags: string[];
}

export interface RadarReport {
  version: string;
  generatedAt: string;
  sourceLabel: string;
  diffHash: string;
  totalFiles: number;
  totalAdditions: number;
  totalDeletions: number;
  overallRiskScore: number;
  overallRiskTier: RiskTier;
  verdict: Verdict;
  estimatedReviewMinutes: number;
  categoryCounts: Record<FindingCategory, number>;
  severityCounts: Record<RiskTier, number>;
  files: FileReviewSummary[];
  findings: DiffFinding[];
  rawDiffFiles: DiffFile[];
}

export interface CollectDiffOptions {
  cwd?: string;
  staged?: boolean;
  range?: string;
  file?: string;
  stdin?: boolean;
  stdinContent?: string;
  demo?: boolean;
}

export interface CollectedDiff {
  rawDiff: string;
  sourceLabel: string;
  emptyReason?: string;
}

export interface AnalyzeOptions {
  sourceLabel?: string;
  generatedAt?: string;
}
