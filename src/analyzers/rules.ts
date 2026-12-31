import { basename, extname } from 'node:path';
import type { DiffFile, DiffFinding, FindingCategory, RiskTier } from '../types.js';

export interface RuleDefinition {
  ruleId: string;
  category: FindingCategory;
  defaultSeverity: RiskTier;
  title: string;
}

export const RULE_DEFINITIONS: readonly RuleDefinition[] = [
  { ruleId: 'SEC-CREDENTIAL-ADDED', category: 'security', defaultSeverity: 'critical', title: 'Hardcoded secret or credential added' },
  { ruleId: 'SEC-DANGEROUS-EXEC', category: 'security', defaultSeverity: 'critical', title: 'Dangerous dynamic execution or shell invocation' },
  { ruleId: 'SEC-SQL-INJECTION', category: 'security', defaultSeverity: 'critical', title: 'Interpolated or concatenated SQL query' },
  { ruleId: 'SEC-XSS-UNSAFE-HTML', category: 'security', defaultSeverity: 'high', title: 'Unescaped raw HTML sink added' },
  { ruleId: 'SEC-AUTH-CORS-WEAKENED', category: 'security', defaultSeverity: 'critical', title: 'Authentication, TLS, or CORS security boundary weakened' },
  { ruleId: 'SEC-INFRA-PERMISSION-WEAKENED', category: 'security', defaultSeverity: 'high', title: 'Broad infrastructure or CI privileges added' },
  { ruleId: 'SCHEMA-DESTRUCTIVE-SQL', category: 'schema', defaultSeverity: 'critical', title: 'Destructive SQL schema or table operation' },
  { ruleId: 'SCHEMA-INFRA-CONFIG', category: 'schema', defaultSeverity: 'high', title: 'Sensitive infrastructure, environment, or AI-agent config changed' },
  { ruleId: 'API-BREAKING-REMOVAL', category: 'api', defaultSeverity: 'high', title: 'Public export or HTTP route removed without replacement' },
  { ruleId: 'DEP-SUPPLY-CHAIN', category: 'api', defaultSeverity: 'high', title: 'Package lifecycle script or new external dependency added' },
  { ruleId: 'REL-SWALLOWED-ERROR', category: 'reliability', defaultSeverity: 'high', title: 'Exception silently swallowed in empty catch handler' },
  { ruleId: 'REL-GUARD-REMOVED', category: 'reliability', defaultSeverity: 'medium', title: 'Error throw, try block, or validation guard removed' },
  { ruleId: 'REL-ASYNC-HAZARD', category: 'reliability', defaultSeverity: 'medium', title: 'Unbounded loop/timer or dropped await on async call' },
  { ruleId: 'TEST-DELETED-OR-SKIPPED', category: 'testing', defaultSeverity: 'critical', title: 'Test deleted, skipped, or narrowed with .only' },
  { ruleId: 'TEST-ASSERTION-WEAKENED', category: 'testing', defaultSeverity: 'high', title: 'Net reduction in test assertions' },
  { ruleId: 'TEST-UNTESTED-SRC', category: 'testing', defaultSeverity: 'medium', title: 'Substantial production code change without matching test update' },
  { ruleId: 'SLOP-AI-TRUNCATION', category: 'hygiene', defaultSeverity: 'critical', title: 'AI truncation placeholder comment left in code' },
  { ruleId: 'SLOP-LINT-BYPASS', category: 'hygiene', defaultSeverity: 'medium', title: 'Type-checker or linter suppression directive added' },
  { ruleId: 'SLOP-DEBUG-LEFTOVER', category: 'hygiene', defaultSeverity: 'low', title: 'Debug print or breakpoint statement left in code' },
  { ruleId: 'SLOP-TYPE-ESCAPE', category: 'hygiene', defaultSeverity: 'low', title: 'TypeScript any/unknown type-safety escape added' },
  { ruleId: 'SLOP-TODO-ADDED', category: 'hygiene', defaultSeverity: 'low', title: 'Unfinished TODO/FIXME/NotImplemented placeholder added' },
] as const;

// Construct secret regexes dynamically so zero literal key prefixes exist in source text.
const SECRET_PATTERNS: ReadonlyArray<{ label: string; regex: RegExp }> = [
  {
    label: 'AWS access key ID',
    regex: new RegExp(['\\b(?:AK', 'IA|AS', 'IA)[0-9A-Z]{16}\\b'].join(''), 'g'),
  },
  {
    label: 'GitHub access token',
    regex: new RegExp(
      ['\\b(?:(?:gh', 'p|gh', 'o|gh', 'u|gh', 's|gh', 'r)_[A-Za-z0-9]{20,}|github', '_pat_[A-Za-z0-9_]{20,})\\b'].join(''),
      'g'
    ),
  },
  {
    label: 'Anthropic API key',
    regex: new RegExp(['\\bsk', '-ant-[A-Za-z0-9_-]{16,}\\b'].join(''), 'g'),
  },
  {
    label: 'OpenAI API key',
    regex: new RegExp(['\\bsk', '-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}\\b'].join(''), 'g'),
  },
  {
    label: 'Stripe live secret key',
    regex: new RegExp(['\\b(?:sk|rk)', '_live_[A-Za-z0-9]{16,}\\b'].join(''), 'g'),
  },
  {
    label: 'Slack token',
    regex: new RegExp(['\\bxox', '[baprs]-[A-Za-z0-9-]{10,}\\b'].join(''), 'g'),
  },
  {
    label: 'PEM private key block',
    regex: new RegExp(
      ['-----BEGIN ', '(?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----'].join(''),
      'g'
    ),
  },
  {
    label: 'Hardcoded Bearer token',
    regex: /Bearer\s+[A-Za-z0-9._~+/=-]{20,}/g,
  },
];

const GENERIC_SECRET_ASSIGN_RE =
  /\b(api[_-]?key|api[_-]?secret|client[_-]?secret|access[_-]?token|auth[_-]?token|private[_-]?key|secret[_-]?key|jwt[_-]?secret|password|passwd)\s*([:=])\s*(['"`])([^'"`\s${}]{12,})\3/i;

const PLACEHOLDER_VALUE_RE =
  /(?:example|placeholder|changeme|dummy|mock|sample|redacted|your[_-]|<[^>]+>|xxxx|\*{4,}|000000|123456|test[_-]?key|test[_-]?secret|test[_-]?token)/i;

export function redactSecretsInLine(line: string): string {
  let redacted = line;
  for (const { regex } of SECRET_PATTERNS) {
    const clone = new RegExp(regex.source, regex.flags);
    redacted = redacted.replace(clone, '[REDACTED]');
  }
  redacted = redacted.replace(
    GENERIC_SECRET_ASSIGN_RE,
    (_full, keyName: string, sep: string, quote: string) =>
      `${keyName}${sep} ${quote}[REDACTED]${quote}`
  );
  return redacted.trim().slice(0, 180);
}

function formatEvidence(line: string): string {
  return redactSecretsInLine(line);
}

export function isTestFile(filePath: string): boolean {
  const normalized = filePath.replace(/\\/g, '/');
  if (/(?:^|\/)(?:__tests__|tests?|specs?)\//i.test(normalized)) {
    return true;
  }
  if (/\.(?:test|spec)\.[cm]?[jt]sx?$/i.test(normalized)) {
    return true;
  }
  const base = basename(normalized);
  if (/^test_[^/]+\.py$/i.test(base) || /_test\.py$/i.test(base)) {
    return true;
  }
  if (/_test\.go$/i.test(base) || /_spec\.rb$/i.test(base)) {
    return true;
  }
  return false;
}

function isDocFile(filePath: string): boolean {
  const ext = extname(filePath).toLowerCase();
  return ext === '.md' || ext === '.mdx' || ext === '.rst' || ext === '.txt';
}

function isTypeScriptFile(filePath: string): boolean {
  return /\.[cm]?tsx?$/i.test(filePath);
}

function isCodeLineComment(trimmed: string, filePath: string): boolean {
  if (trimmed.startsWith('//') || trimmed.startsWith('/*') || trimmed.startsWith('*')) {
    return true;
  }
  if (trimmed.startsWith('--') && /\.sql$/i.test(filePath)) {
    return true;
  }
  if (trimmed.startsWith('#') && !trimmed.startsWith('#!') && !trimmed.startsWith('#[') && /\.(?:py|rb|ya?ml|toml)$/i.test(filePath)) {
    return true;
  }
  return false;
}

const PRODUCTION_EXT_RE = /\.(?:[cm]?[jt]sx?|py|go|rs|rb|java|kt|cs|php|swift)$/i;
const GENERIC_DIRS = new Set([
  'src',
  'lib',
  'app',
  'pkg',
  'internal',
  'utils',
  'util',
  'common',
  'shared',
  'helpers',
  'helper',
  'core',
  'services',
  'modules',
  'components',
]);

function normalizeStem(stem: string): string {
  return stem
    .replace(/\.(?:test|spec)$/i, '')
    .replace(/^test_/i, '')
    .replace(/_(?:test|spec)$/i, '')
    .toLowerCase()
    .replace(/[^a-z0-9]/g, '');
}

function isProductionSourceCandidate(file: DiffFile): boolean {
  if (file.status === 'deleted' || file.isBinary) {
    return false;
  }
  if (isTestFile(file.path) || isDocFile(file.path)) {
    return false;
  }
  if (/\.d\.[cm]?ts$/i.test(file.path)) {
    return false;
  }
  if (/(?:^|\/)(?:dist|build|coverage|vendor|node_modules|examples?|demo|scripts?)\//i.test(file.path)) {
    return false;
  }
  const base = basename(file.path);
  if (/\.(?:config|setup)\.[cm]?[jt]s$/i.test(base)) {
    return false;
  }
  return PRODUCTION_EXT_RE.test(file.path);
}

function hasMatchingTestTouched(srcPath: string, touchedTestPaths: string[]): boolean {
  if (touchedTestPaths.length === 0) {
    return false;
  }
  const normalizedPath = srcPath.replace(/\\/g, '/');
  const srcBase = basename(normalizedPath, extname(normalizedPath));
  const srcStem = normalizeStem(srcBase);
  const segments = normalizedPath.split('/').slice(0, -1);
  const domainDirs = segments
    .map((s) => normalizeStem(s))
    .filter((s) => s.length >= 3 && !GENERIC_DIRS.has(s));

  for (const testPath of touchedTestPaths) {
    const testNorm = testPath.replace(/\\/g, '/');
    const testBase = basename(testNorm, extname(testNorm));
    const testStem = normalizeStem(testBase);
    if (!testStem) {
      continue;
    }
    if (srcStem && testStem === srcStem) {
      return true;
    }
    if (srcStem.length >= 4 && testStem.includes(srcStem)) {
      return true;
    }
    if (testStem.length >= 4 && srcStem.includes(testStem)) {
      return true;
    }
    if (domainDirs.some((dir) => testStem === dir || testStem.includes(dir))) {
      return true;
    }
  }
  return false;
}

// Rule patterns
const DANGEROUS_EXEC_PATTERNS: ReadonlyArray<{ label: string; regex: RegExp }> = [
  { label: 'eval()', regex: /\beval\s*\(/ },
  { label: 'new Function()', regex: /\bnew\s+Function\s*\(/ },
  { label: 'child_process.exec()', regex: /\b(?:child_process|cp)\s*\.\s*exec(?:Sync)?\s*\(/ },
  { label: 'execSync()', regex: /(?<![.\w])execSync\s*\(/ },
  { label: 'shell: true', regex: /\bshell\s*:\s*true\b/ },
  { label: 'subprocess shell=True', regex: /\bshell\s*=\s*True\b/ },
  { label: 'os.system()', regex: /\bos\.system\s*\(/ },
  { label: 'piped remote shell execution', regex: /\b(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:ba)?sh\b/ },
];

const SQL_TPL_INTERP_RE =
  /`[^`]*\b(?:SELECT\s+.+?\s+FROM|INSERT\s+INTO\s+\w+|UPDATE\s+\w+\s+SET|DELETE\s+FROM\s+\w+)\b[^`]*\$\{[^}]+\}[^`]*`/i;
const SQL_PY_FSTRING_RE =
  /\bf(['"])[^\n]*\b(?:SELECT\s+.+?\s+FROM|INSERT\s+INTO\s+\w+|UPDATE\s+\w+\s+SET|DELETE\s+FROM\s+\w+)\b[^\n]*\{[^}]+\}/i;
const SQL_CONCAT_RE =
  /(['"])\s*(?:SELECT\b[^'"]*\bFROM|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM)\b[^'"]*\1\s*\+\s*[A-Za-z_$(]/i;
const SQL_FORMAT_RE =
  /(['"])[^'"]*\b(?:SELECT\s+.+?\s+FROM|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM)\b[^'"]*\1\s*(?:\.format\s*\(|%\s*[A-Za-z_(])/i;

const XSS_PATTERNS: ReadonlyArray<{ label: string; regex: RegExp }> = [
  { label: 'dangerouslySetInnerHTML', regex: /\bdangerouslySetInnerHTML\b/ },
  { label: '.innerHTML assignment', regex: /\.(?:innerHTML|outerHTML)\s*[+]?=/ },
  { label: 'Vue v-html directive', regex: /\bv-html\s*=/ },
  { label: 'document.write()', regex: /\bdocument\.write(?:ln)?\s*\(/ },
];

const AUTH_GUARD_CALL_RE =
  /\b(requireAuth|ensureAuth|verifyToken|verifyJwtSignature|verifyJwt|verifySignature|checkPermission|hasPermission|hasRole|requireRole|isAuthenticated|isAuthorized|authorizeRequest|authenticateRequest)\s*\(/;
const AUTH_IF_GUARD_RE =
  /\bif\s*\(\s*!(?:req\.user|ctx\.user|session\.user|auth|isAuthenticated|isAuthorized|isAdmin|token)\b/;

const DESTRUCTIVE_SQL_PATTERNS: ReadonlyArray<{ label: string; regex: RegExp }> = [
  { label: 'DROP TABLE / COLUMN / SCHEMA', regex: /\bDROP\s+(?:TABLE|COLUMN|DATABASE|SCHEMA)\b/i },
  { label: 'TRUNCATE TABLE', regex: /\bTRUNCATE\s+(?:TABLE\s+)?[A-Za-z0-9_."`]+/i },
  { label: 'ALTER TABLE ... DROP', regex: /\bALTER\s+TABLE\b[^\n;]*\bDROP\b/i },
];

function hasUnfilteredDeleteSql(line: string): boolean {
  const trimmed = line.trim();
  if (!/\bDELETE\s+FROM\s+[A-Za-z0-9_."`]+/i.test(trimmed)) {
    return false;
  }
  // Trigger when statement ends with `;` on this line and has no WHERE clause
  if (/;\s*(?:--.*)?$/.test(trimmed) && !/\bWHERE\b/i.test(trimmed)) {
    return true;
  }
  return false;
}

const JS_EXPORT_RE =
  /^\s*export\s+(?:declare\s+)?(?:async\s+)?(?:function|const|let|class|type|interface|enum)\s+([A-Za-z_$][\w$]*)/;
const RUST_PUB_RE =
  /^\s*pub\s+(?:async\s+)?(?:fn|struct|enum|trait|type|const|mod)\s+([A-Za-z_]\w*)/;
const PY_PUBLIC_DEF_RE = /^(?:async\s+)?(?:def|class)\s+([A-Za-z][A-Za-z0-9_]*)\s*[(/:]/;
const HTTP_ROUTE_RE =
  /\b(?:app|router|server|bp)\s*\.\s*(get|post|put|patch|delete)\s*\(\s*['"`]([^'"`]+)['"`]/i;
const PY_DECORATOR_ROUTE_RE =
  /@(?:app|router|bp)\s*\.\s*(route|get|post|put|patch|delete)\s*\(\s*['"`]([^'"`]+)['"`]/i;

const SINGLE_LINE_EMPTY_CATCH_RE =
  /\bcatch\s*(?:\([^)]*\))?\s*\{\s*(?:\/\*[^*]*\*\/\s*|\/\/[^\n]*)?\}/;
const PROMISE_SWALLOW_CATCH_RE =
  /\.catch\s*\(\s*(?:async\s*)?(?:\([^)]*\)|[A-Za-z_$][\w$]*)\s*=>\s*(?:\{\s*(?:\/\*[^*]*\*\/\s*)?\}|null|undefined|void\s+0)\s*\)/;
const PY_EXCEPT_PASS_ONE_LINE_RE = /^\s*except(?:\s+[^:]+)?:\s*pass\b/;

const TEST_SKIP_ONLY_PATTERNS: ReadonlyArray<{ label: string; severity: RiskTier; weight: number; regex: RegExp }> = [
  {
    label: '.only() focused test (silently skips entire rest of suite)',
    severity: 'critical',
    weight: 38,
    regex: /\b(?:it|test|describe|context|suite)\.only\s*\(|\b(?:fit|fdescribe)\s*\(/,
  },
  {
    label: 'skipped test (.skip / xit / xdescribe)',
    severity: 'high',
    weight: 32,
    regex: /\b(?:it|test|describe|context|suite)\.skip\s*\(|\b(?:xit|xtest|xdescribe)\s*\(/,
  },
  {
    label: 'Python skipped test (@pytest.mark.skip / unittest.skip)',
    severity: 'high',
    weight: 32,
    regex: /@(?:pytest\.mark\.(?:skip|skipif)|unittest\.skip)\b|\bpytest\.skip\s*\(/,
  },
  {
    label: 'Rust #[ignore] test attribute',
    severity: 'high',
    weight: 32,
    regex: /#\[\s*ignore(?:\s*=|\s*\(|\s*\])/,
  },
  {
    label: 'Go t.Skip() test skip',
    severity: 'high',
    weight: 32,
    regex: /\bt\.Skip(?:f|Now)?\s*\(/,
  },
];

const TEST_DECL_RE =
  /\b(?:it|test)\s*\(\s*['"`]|\bdef\s+test_[A-Za-z0-9_]+\s*\(|\bfunc\s+Test[A-Za-z0-9_]+\s*\(|#\[(?:tokio::)?test\]/;

const ASSERTION_RE =
  /\bexpect\s*\(|\bassert(?:\.[A-Za-z_]\w*|\s*\(|\s+\S|_[a-z]+!\s*\()|\bshould\.|\bt\.(?:Error|Errorf|Fatal|Fatalf|Fail|FailNow)\s*\(/;

const AI_TRUNCATION_PATTERNS: ReadonlyArray<RegExp> = [
  /(?:\/\/|\/\*+|#|--)\s*\.\.\.\s*(?:existing|rest\s+of|remaining|unchanged|previous|other|keep|same|omitted)\b/i,
  /(?:\/\/|\/\*+|#|--)\s*(?:rest\s+of\s+(?:the\s+)?(?:existing\s+)?(?:code|file|implementation|function|class|methods?)|existing\s+(?:code|implementation)\s+(?:here|unchanged|remains)|unchanged\s+code|code\s+remains\s+(?:the\s+)?same|omitted\s+for\s+brevity)\b/i,
  /(?:\/\/|\/\*+|#|--)\s*TODO:\s*implement\s+rest\b/i,
];

const LINT_BYPASS_RE =
  /@ts-(?:ignore|expect-error|nocheck)\b|eslint-disable(?:-next-line|-line)?\b|biome-ignore\b|#\s*noqa\b|#\s*type:\s*ignore\b|#!?\[\s*allow\s*\(|\/\/\s*nolint\b/;

const DEBUG_LEFTOVER_RE =
  /\bconsole\.(?:log|debug|trace)\s*\(|^\s*debugger\s*;?\s*$|\bbreakpoint\s*\(\s*\)|\bi?pdb\.set_trace\s*\(/;

const TS_TYPE_ESCAPE_RE = /:\s*any\b|\bas\s+any\b|\bas\s+unknown\s+as\b|<any>/;

const TODO_ADDED_RE =
  /(?:\/\/|\/\*+|#|--)\s*(?:TODO|FIXME|HACK|XXX)\b|\bNotImplementedError\b|\b(?:todo|unimplemented)!\s*\(/;

function checkInfraConfigFile(file: DiffFile, findings: DiffFinding[]): void {
  const norm = file.path.replace(/\\/g, '/');
  const base = basename(norm);
  const lowerBase = base.toLowerCase();

  // AI agent / MCP configuration files
  if (
    base === '.mcp.json' ||
    norm.endsWith('.cursor/mcp.json') ||
    norm.endsWith('.claude/settings.json') ||
    norm.endsWith('.claude/settings.local.json') ||
    base === 'AGENTS.md' ||
    base === 'CLAUDE.md'
  ) {
    findings.push({
      ruleId: 'SCHEMA-INFRA-CONFIG',
      category: 'schema',
      severity: 'high',
      file: file.path,
      side: 'file',
      title: 'AI agent / MCP execution config modified',
      message: `"${file.path}" controls coding-agent permissions, prompts, or MCP servers; untrusted edits can hijack developer tooling.`,
      remediation: 'Inspect every command, server binary, and permission grant line-by-line before merging.',
      weight: 26,
    });
    return;
  }

  // Environment files
  if (lowerBase === '.env' || (lowerBase.startsWith('.env.') && !/\.(?:example|sample|template)$/.test(lowerBase))) {
    findings.push({
      ruleId: 'SCHEMA-INFRA-CONFIG',
      category: 'schema',
      severity: 'high',
      file: file.path,
      side: 'file',
      title: 'Environment configuration file modified in Git diff',
      message: `"${file.path}" is tracked in this diff; live environment files often leak secrets or alter runtime behavior.`,
      remediation: 'Move real environment files to .gitignore and commit only sanitized .env.example templates.',
      weight: 24,
    });
    return;
  }

  if (lowerBase.startsWith('.env.')) {
    findings.push({
      ruleId: 'SCHEMA-INFRA-CONFIG',
      category: 'schema',
      severity: 'medium',
      file: file.path,
      side: 'file',
      title: 'Environment template changed',
      message: `"${file.path}" modifies environment variables required at deploy/startup time.`,
      remediation: 'Confirm deployment pipelines and team secrets managers include any newly required variables.',
      weight: 14,
    });
    return;
  }

  // Container / Kubernetes / Terraform infrastructure
  if (
    lowerBase === 'dockerfile' ||
    lowerBase.startsWith('dockerfile.') ||
    lowerBase.endsWith('.dockerfile') ||
    /^docker-compose.*\.ya?ml$/i.test(base) ||
    /^compose.*\.ya?ml$/i.test(base) ||
    /\.tf(?:vars)?$/i.test(base) ||
    /(?:^|\/)(?:k8s|kubernetes|helm|terraform|infra)\/.*\.ya?ml$/i.test(norm)
  ) {
    const isHigh = /\.tf(?:vars)?$/i.test(base) || /(?:^|\/)(?:k8s|kubernetes|helm)\//i.test(norm);
    findings.push({
      ruleId: 'SCHEMA-INFRA-CONFIG',
      category: 'schema',
      severity: isHigh ? 'high' : 'medium',
      file: file.path,
      side: 'file',
      title: 'Infrastructure or container deployment config changed',
      message: `"${file.path}" alters runtime container, cluster, or cloud infrastructure configuration.`,
      remediation: 'Verify exposed ports, IAM/RBAC roles, base image tags, and rollout compatibility.',
      weight: isHigh ? 22 : 16,
    });
  }
}

// Look only at literals visible on the added side of the diff. These are
// review signals, not a full IAM policy, Kubernetes, or Actions parser.
function checkInfraPermissionChanges(file: DiffFile, findings: DiffFinding[]): void {
  if (file.status === 'deleted' || isTestFile(file.path)) return;
  const path = file.path.replace(/\\/g, '/');
  const yaml = /\.ya?ml$/i.test(path);
  const terraform = /\.tf(?:\.json)?$/i.test(path);
  const workflow = /^\.github\/workflows\/[^/]+\.ya?ml$/i.test(path);
  const iamPath = /(?:^|[-_./])(?:iam|polic(?:y|ies)|cloudformation)(?:[-_./]|$)/i.test(path);
  const k8sPath = /(?:^|\/)(?:k8s|kubernetes|helm|charts|manifests)\//i.test(path);

  const visible = file.hunks.flatMap(hunk => hunk.lines).filter(line => line.type !== 'del').map(line => line.content);
  const hasKind = visible.some(line => /^\s*kind\s*:/.test(line));
  const workloadKind = visible.some(line => /^\s*kind\s*:\s*(?:Pod|Deployment|StatefulSet|DaemonSet|ReplicaSet|Job|CronJob|ReplicationController)\s*(?:#.*)?$/.test(line));
  const manifest = visible.some(line => /^\s*apiVersion\s*:/.test(line)) && workloadKind;
  const securityContext = visible.some(line => /^\s*securityContext\s*:/.test(line));
  const kubernetes = yaml && !workflow && (manifest || (!hasKind && (k8sPath || securityContext)) || (k8sPath && workloadKind));
  const iam = terraform || ((yaml || /\.json$/i.test(path)) && (iamPath || visible.some(line => /^\s*["']?Effect["']?\s*:/.test(line))));
  const iamHclContext = iamPath || visible.some(line => /\baws_iam_(?:policy|role_policy|policy_document)\b/.test(line));
  if (!workflow && !kubernetes && !iam) return;

  function emit(line: { content: string; newLine?: number }, title: string, message: string, remediation: string, severity: RiskTier = 'high') {
    findings.push({
      ruleId: 'SEC-INFRA-PERMISSION-WEAKENED',
      category: 'security',
      severity,
      file: file.path,
      line: line.newLine,
      side: 'add',
      title,
      message,
      evidence: formatEvidence(line.content),
      remediation,
      weight: severity === 'critical' ? 38 : 28,
    });
  }

  const actionKey = /^\s*(?:["']?Action["']?\s*[:=]|actions\s*=)\s*(.*)$/;
  const exactWildcard = /^\s*["']\*["']\s*(?=$|[,}\]#]|\/\/)/;
  const wildcardItem = /(?:^|,)\s*["']\*["']\s*(?=$|[,\]#]|\/\/)/;
  const permission = /^\s*["']?permissions["']?\s*:\s*(?:write-all|"write-all"|'write-all')\s*(?:#.*)?$/;
  const targetName = /^(?:pull_request_target|"pull_request_target"|'pull_request_target')$/;
  const targetMapping = /^\s*["']?pull_request_target["']?\s*:/;
  const targetListItem = /^\s*-\s*(?:pull_request_target|"pull_request_target"|'pull_request_target')\s*(?:#.*)?$/;

  for (const hunk of file.hunks) {
    // Never call a clearly explicit deny policy permissive. If a diff hunk
    // shows mixed effects, report the wildcard as a review signal instead.
    const effects = hunk.lines.filter(line => line.type !== 'del').map(line =>
      /^\s*["']?effect["']?\s*[:=]\s*["']?(Allow|Deny)["']?\s*(?:[,#]|$)/i.exec(line.content)?.[1]?.toLowerCase()
    ).filter(Boolean);
    const denyOnly = effects.length > 0 && effects.every(effect => effect === 'deny');
    let inActionList = false;
    let yamlActionIndent: number | undefined;
    let scalarIndent: number | undefined;
    let blockComment = false;
    const yamlParents: Array<{ indent: number; key: string }> = [];
    for (const line of hunk.lines) {
      if (line.type === 'del') continue;
      const raw = line.content;
      const trimmed = raw.trim();
      if (blockComment) {
        if (trimmed.includes('*/')) blockComment = false;
        continue;
      }
      if (trimmed.startsWith('/*')) {
        blockComment = !trimmed.includes('*/');
        continue;
      }
      if (!trimmed || /^#|^\/\/|^\*/.test(trimmed)) continue;
      const indent = raw.length - raw.trimStart().length;

      // YAML scripts, ConfigMap data, descriptions may contain literal YAML.
      if (yaml) {
        if (scalarIndent !== undefined) {
          if (indent > scalarIndent) continue;
          scalarIndent = undefined;
        }
        if (/^[^:#]+:\s*[|>][+-]?[1-9]?\s*(?:#.*)?$/.test(trimmed)) {
          scalarIndent = indent;
          continue;
        }
      }

      // Preserve visible YAML ancestry to distinguish event keys from job
      // names, and workload settings from labels or data. Context may be
      // missing at a diff boundary, so a literal remains a review signal.
      if (yaml) {
        const listItem = /^-\s/.test(trimmed);
        while (yamlParents.length > 0 &&
          (yamlParents.at(-1)!.indent > indent ||
            (yamlParents.at(-1)!.indent === indent && !listItem))) {
          yamlParents.pop();
        }
      }
      const parentKeys = yamlParents.map(item => item.key);
      const mapping = yaml ? /^["']?([A-Za-z_][A-Za-z0-9_-]*)["']?\s*:\s*(?:#.*)?$/.exec(trimmed) : null;

      if (iam && !denyOnly) {
        const action = actionKey.exec(raw);
        let wildcard = false;
        if (yamlActionIndent !== undefined && (indent < yamlActionIndent || (indent === yamlActionIndent && !trimmed.startsWith('-')))) yamlActionIndent = undefined;
        if (action && (!/^\s*actions\s*=/.test(raw) || (terraform && iamHclContext))) {
          const value = action[1]!.trim();
          if (value.startsWith('[')) {
            // An added wildcard in a multiline array is found below even
            // when the opening key was unchanged diff context.
            inActionList = !value.includes(']');
            wildcard = wildcardItem.test(value.slice(1).split(']')[0]!);
          } else {
            inActionList = false;
            wildcard = exactWildcard.test(value);
            if (yaml && value === '') yamlActionIndent = indent;
          }
        } else if (yamlActionIndent !== undefined && /^-\s+/.test(trimmed)) {
          wildcard = exactWildcard.test(trimmed.replace(/^-\s+/, ''));
        } else if (inActionList) {
          wildcard = wildcardItem.test(trimmed.split(']')[0]!);
          if (trimmed.includes(']')) inActionList = false;
        }
        if (wildcard && line.type === 'add') {
          emit(line, 'IAM wildcard action added',
            'A literal wildcard action can grant every operation allowed by this statement; review its effect and scope.',
            'Replace the wildcard with specific actions and restrict resources and conditions to least privilege.');
        }
      }

      if (mapping?.[1]) yamlParents.push({ indent, key: mapping[1] });
      if (line.type !== 'add') continue;
      if (kubernetes && !parentKeys.some(key => ['metadata', 'labels', 'annotations', 'data', 'stringData'].includes(key))) {
        const directPrivileged = /^\s*["']?privileged["']?\s*:\s*true\s*(?:#.*)?$/.test(raw);
        const directRoot = /^\s*["']?runAsUser["']?\s*:\s*0\s*(?:#.*)?$/.test(raw);
        const flow = /^\s*securityContext\s*:\s*\{([^}]*)\}/.exec(raw)?.[1] ?? '';
        if (directPrivileged || /(?:^|,)\s*privileged\s*:\s*true\s*(?=,|$)/.test(flow)) {
          emit(line, 'Privileged Kubernetes container enabled',
            'Privileged containers can access host capabilities and devices beyond the normal container boundary.',
            'Remove privileged mode; grant only necessary capabilities and use a restrictive securityContext.', 'critical');
        }
        if (directRoot || /(?:^|,)\s*runAsUser\s*:\s*0\s*(?=,|$)/.test(flow)) {
          emit(line, 'Kubernetes workload set to run as root',
            'runAsUser: 0 explicitly selects the root UID, widening the impact of a container compromise.',
            'Use a non-root UID and set runAsNonRoot: true where compatible.');
        }
      }

      if (workflow) {
        if (permission.test(raw) && !parentKeys.some(key => ['env', 'with', 'outputs', 'secrets', 'matrix'].includes(key))) {
          emit(line, 'GitHub Actions write-all permissions added',
            'This setting grants write permissions across the available GITHUB_TOKEN scopes.',
            'Set explicit permissions with only the read/write scopes required by this workflow or job.');
        }
        const event = /^\s*["']?on["']?\s*:\s*(.*?)\s*(?:#.*)?$/.exec(raw)?.[1];
        const trigger = event !== undefined && (targetName.test(event) ||
          (event.startsWith('[') && event.endsWith(']') && event.slice(1, -1).split(',').some(item => targetName.test(item.trim()))));
        const eventContext = parentKeys.length === 0 || parentKeys.includes('on');
        if ((trigger && parentKeys.length === 0) || (eventContext && (targetMapping.test(raw) || targetListItem.test(raw)))) {
          emit(line, 'GitHub Actions pull_request_target trigger added',
            'This event runs in the base repository context and may access privileged credentials or tokens.',
            'Review token scopes and avoid checking out or executing untrusted pull request code; prefer pull_request when possible.');
        }
      }
    }
  }
}

function checkDependencySupplyChain(file: DiffFile, findings: DiffFinding[]): void {
  const norm = file.path.replace(/\\/g, '/');
  const base = basename(norm);

  if (base === 'package.json') {
    const deletedPkgNames = new Set<string>();
    for (const hunk of file.hunks) {
      for (const line of hunk.lines) {
        if (line.type === 'del') {
          const m = /^\s*"(@?[A-Za-z0-9._/-]+)"\s*:\s*"[^"]*"/.exec(line.content);
          if (m?.[1]) {
            deletedPkgNames.add(m[1]);
          }
        }
      }
    }

    const LIFECYCLE_SCRIPT_RE =
      /^\s*"(preinstall|install|postinstall|prepare|prepublish)"\s*:\s*"([^"]+)"/;
    const DEP_SECTION_RE =
      /^\s*"(dependencies|devDependencies|optionalDependencies|peerDependencies)"\s*:\s*\{/;
    const NON_DEP_SECTION_RE =
      /^\s*"(scripts|exports|bin|engines|repository|bugs|keywords|files|publishConfig|overrides|resolutions)"\s*:/;

    for (const hunk of file.hunks) {
      // Infer if hunk header context indicates we are inside a dependency block
      let inDepSection = /"(?:dependencies|devDependencies|optionalDependencies|peerDependencies)"/.test(
        hunk.header
      );

      for (const line of hunk.lines) {
        if (DEP_SECTION_RE.test(line.content)) {
          inDepSection = true;
          continue;
        }
        if (NON_DEP_SECTION_RE.test(line.content) || /^\s*\}\s*,?\s*$/.test(line.content)) {
          if (/^\s*\}\s*,?\s*$/.test(line.content)) {
            inDepSection = false;
          } else {
            inDepSection = false;
          }
        }

        if (line.type !== 'add') {
          continue;
        }

        const scriptMatch = LIFECYCLE_SCRIPT_RE.exec(line.content);
        if (scriptMatch) {
          const hook = scriptMatch[1] ?? 'postinstall';
          findings.push({
            ruleId: 'DEP-SUPPLY-CHAIN',
            category: 'api',
            severity: 'high',
            file: file.path,
            line: line.newLine,
            side: 'add',
            title: `npm "${hook}" lifecycle hook script added`,
            message: `Lifecycle script "${hook}" executes arbitrary commands automatically during package installation.`,
            evidence: formatEvidence(line.content),
            remediation: 'Verify the script target is local, deterministic, and strictly required during install.',
            weight: 34,
          });
          continue;
        }

        const pkgEntryMatch = /^\s*"(@?[A-Za-z0-9._/-]+)"\s*:\s*"((?:[\^~>=<*]|workspace:|npm:|git\+|https?:|\d)[^"]*)"/.exec(
          line.content
        );
        if (pkgEntryMatch) {
          const pkgName = pkgEntryMatch[1] ?? '';
          const versionSpec = pkgEntryMatch[2] ?? '';
          const nonPkgKeys = new Set([
            'version',
            'node',
            'npm',
            'pnpm',
            'yarn',
            'name',
            'main',
            'module',
            'types',
            'type',
            'license',
          ]);
          if (
            (inDepSection || !nonPkgKeys.has(pkgName)) &&
            !nonPkgKeys.has(pkgName) &&
            !deletedPkgNames.has(pkgName)
          ) {
            findings.push({
              ruleId: 'DEP-SUPPLY-CHAIN',
              category: 'api',
              severity: 'medium',
              file: file.path,
              line: line.newLine,
              side: 'add',
              title: `New package dependency "${pkgName}" (${versionSpec}) added`,
              message: `AI coding agents frequently hallucinate or pull unvetted packages ("slopsquatting" supply-chain risk).`,
              evidence: formatEvidence(line.content),
              remediation: `Verify "${pkgName}" exists, is actively maintained, has minimal transitive dependencies, and uses a compatible license.`,
              weight: 16,
            });
          }
        }
      }
    }
    return;
  }

  if (/^requirements.*\.txt$/i.test(base)) {
    const deletedReqs = new Set<string>();
    for (const hunk of file.hunks) {
      for (const line of hunk.lines) {
        if (line.type === 'del') {
          const m = /^\s*([A-Za-z0-9_.-]+)/.exec(line.content);
          if (m?.[1]) {
            deletedReqs.add(m[1].toLowerCase());
          }
        }
      }
    }
    for (const hunk of file.hunks) {
      for (const line of hunk.lines) {
        if (line.type !== 'add') {
          continue;
        }
        const trimmed = line.content.trim();
        if (!trimmed || trimmed.startsWith('#') || trimmed.startsWith('-')) {
          continue;
        }
        const m = /^([A-Za-z0-9_.-]+)\s*(?:[=<>!~]=|\[|$)/.exec(trimmed);
        const pkg = m?.[1];
        if (pkg && !deletedReqs.has(pkg.toLowerCase())) {
          findings.push({
            ruleId: 'DEP-SUPPLY-CHAIN',
            category: 'api',
            severity: 'medium',
            file: file.path,
            line: line.newLine,
            side: 'add',
            title: `New Python dependency "${pkg}" added`,
            message: `New external package "${pkg}" added to ${base}.`,
            evidence: formatEvidence(line.content),
            remediation: `Verify "${pkg}" on PyPI (check maintainer, download history, and typosquatting risk).`,
            weight: 16,
          });
        }
      }
    }
    return;
  }

  if (base === 'pyproject.toml' || base === 'Cargo.toml') {
    const deletedNames = new Set<string>();
    for (const hunk of file.hunks) {
      for (const line of hunk.lines) {
        if (line.type === 'del') {
          const m = /^\s*(?:"([A-Za-z0-9_.-]+)|([A-Za-z0-9_-]+)\s*=)/.exec(line.content);
          const name = m?.[1] ?? m?.[2];
          if (name) {
            deletedNames.add(name.toLowerCase());
          }
        }
      }
    }
    for (const hunk of file.hunks) {
      let inDeps = /dependencies/i.test(hunk.header);
      for (const line of hunk.lines) {
        const trimmed = line.content.trim();
        if (/^\[.*dependencies.*\]/i.test(trimmed) || /^dependencies\s*=\s*\[/i.test(trimmed)) {
          inDeps = true;
          continue;
        }
        if (/^\[/.test(trimmed) && !/dependencies/i.test(trimmed)) {
          inDeps = false;
        }
        if (line.type !== 'add' || !inDeps || !trimmed || trimmed.startsWith('#')) {
          continue;
        }
        const m = /^(?:"([A-Za-z0-9_.-]+)|([A-Za-z0-9_-]+)\s*=)/.exec(trimmed);
        const pkg = m?.[1] ?? m?.[2];
        if (pkg && !deletedNames.has(pkg.toLowerCase())) {
          findings.push({
            ruleId: 'DEP-SUPPLY-CHAIN',
            category: 'api',
            severity: 'medium',
            file: file.path,
            line: line.newLine,
            side: 'add',
            title: `New dependency "${pkg}" added in ${base}`,
            message: `New external package "${pkg}" introduced in ${base}.`,
            evidence: formatEvidence(line.content),
            remediation: `Audit "${pkg}" for authenticity, maintenance health, and license compliance.`,
            weight: 16,
          });
        }
      }
    }
    return;
  }

  if (base === 'go.mod') {
    const deletedMods = new Set<string>();
    for (const hunk of file.hunks) {
      for (const line of hunk.lines) {
        if (line.type === 'del') {
          const m = /^\s*(?:require\s+)?([A-Za-z0-9._/-]+\/[A-Za-z0-9._/-]+)\s+v\d/.exec(line.content);
          if (m?.[1]) {
            deletedMods.add(m[1]);
          }
        }
      }
    }
    for (const hunk of file.hunks) {
      for (const line of hunk.lines) {
        if (line.type !== 'add') {
          continue;
        }
        const m = /^\s*(?:require\s+)?([A-Za-z0-9._/-]+\/[A-Za-z0-9._/-]+)\s+(v\d[^\s/]*)/.exec(
          line.content
        );
        const modName = m?.[1];
        if (modName && !deletedMods.has(modName) && !line.content.includes('// indirect')) {
          findings.push({
            ruleId: 'DEP-SUPPLY-CHAIN',
            category: 'api',
            severity: 'medium',
            file: file.path,
            line: line.newLine,
            side: 'add',
            title: `New Go module "${modName}" added`,
            message: `Direct Go module dependency "${modName}" added to go.mod.`,
            evidence: formatEvidence(line.content),
            remediation: `Confirm "${modName}" provenance and review go.sum checksum changes.`,
            weight: 16,
          });
        }
      }
    }
  }
}

export function analyzeDiffFiles(files: DiffFile[]): DiffFinding[] {
  const findings: DiffFinding[] = [];
  const touchedTestPaths = files
    .filter((f) => isTestFile(f.path) && f.status !== 'deleted')
    .map((f) => f.path);

  for (const file of files) {
    if (file.isBinary) {
      continue;
    }

    const fileIsTest = isTestFile(file.path);
    const fileIsDoc = isDocFile(file.path);
    const fileIsTs = isTypeScriptFile(file.path);
    const fileIsPy = /\.py$/i.test(file.path);
    const fileIsRs = /\.rs$/i.test(file.path);

    // 7. SCHEMA-INFRA-CONFIG
    checkInfraConfigFile(file, findings);
    checkInfraPermissionChanges(file, findings);

    // 9. DEP-SUPPLY-CHAIN
    checkDependencySupplyChain(file, findings);

    // 13A. TEST-DELETED-OR-SKIPPED: whole test file deleted
    if (fileIsTest && file.status === 'deleted') {
      findings.push({
        ruleId: 'TEST-DELETED-OR-SKIPPED',
        category: 'testing',
        severity: 'critical',
        file: file.path,
        side: 'file',
        title: 'Entire test file deleted',
        message: `Test suite "${file.path}" was deleted (${file.deletions} lines removed). AI agents sometimes delete failing tests instead of fixing regressions.`,
        remediation: 'Restore the test suite or document why the tested feature itself was intentionally decommissioned.',
        weight: 42,
      });
    }

    // Collect file-wide added symbols, routes, auth guards, assertions, and test declarations
    const addedExports = new Set<string>();
    const addedRoutes = new Set<string>();
    const addedAuthGuards = new Set<string>();
    let addedAuthIfGuard = false;
    let addedAssertions = 0;
    let deletedAssertions = 0;
    let firstDeletedAssertion: { line?: number; content: string } | null = null;
    let addedTestDecls = 0;
    let deletedTestDecls = 0;
    let firstDeletedTestDecl: { line?: number; content: string } | null = null;
    let addedSkipCount = 0;
    let fileHasClearInterval = false;

    for (const hunk of file.hunks) {
      for (const line of hunk.lines) {
        if (line.type === 'add') {
          const jsExp = JS_EXPORT_RE.exec(line.content);
          if (jsExp?.[1]) {
            addedExports.add(jsExp[1]);
          }
          if (fileIsRs) {
            const rsPub = RUST_PUB_RE.exec(line.content);
            if (rsPub?.[1]) {
              addedExports.add(rsPub[1]);
            }
          }
          if (fileIsPy) {
            const pyDef = PY_PUBLIC_DEF_RE.exec(line.content);
            if (pyDef?.[1] && !pyDef[1].startsWith('_')) {
              addedExports.add(pyDef[1]);
            }
          }
          const routeM = HTTP_ROUTE_RE.exec(line.content) ?? PY_DECORATOR_ROUTE_RE.exec(line.content);
          if (routeM?.[1] && routeM[2]) {
            addedRoutes.add(`${routeM[1].toUpperCase()} ${routeM[2]}`);
          }
          const authCall = AUTH_GUARD_CALL_RE.exec(line.content);
          if (authCall?.[1]) {
            addedAuthGuards.add(authCall[1]);
          }
          if (AUTH_IF_GUARD_RE.test(line.content)) {
            addedAuthIfGuard = true;
          }
          if (/\bclearInterval\s*\(|\.unref\s*\(/.test(line.content)) {
            fileHasClearInterval = true;
          }
          if (fileIsTest) {
            if (ASSERTION_RE.test(line.content)) {
              addedAssertions++;
            }
            if (TEST_DECL_RE.test(line.content)) {
              addedTestDecls++;
            }
            if (TEST_SKIP_ONLY_PATTERNS.some((p) => p.regex.test(line.content))) {
              addedSkipCount++;
            }
          }
        } else if (line.type === 'del') {
          if (fileIsTest && file.status !== 'deleted') {
            if (ASSERTION_RE.test(line.content)) {
              deletedAssertions++;
              if (!firstDeletedAssertion) {
                firstDeletedAssertion = { line: line.oldLine, content: line.content };
              }
            }
            if (TEST_DECL_RE.test(line.content)) {
              deletedTestDecls++;
              if (!firstDeletedTestDecl) {
                firstDeletedTestDecl = { line: line.oldLine, content: line.content };
              }
            }
          }
        }
      }
    }

    // Per-hunk and per-line analysis
    for (const hunk of file.hunks) {
      const hunkAddedLines = hunk.lines.filter((l) => l.type === 'add');
      const hunkHasAddedThrow = hunkAddedLines.some((l) => /\bthrow\s+/.test(l.content));
      const hunkHasAddedTry = hunkAddedLines.some((l) => /\btry\s*\{/.test(l.content));
      const hunkHasAddedIfGuard = hunkAddedLines.some((l) =>
        /\bif\s*\([^)]*\)\s*(?:\{\s*)?(?:return|throw)\b/.test(l.content)
      );
      const hunkHasLoopExit = hunkAddedLines.some((l) =>
        /\b(?:break|return|throw)\b|aborted/.test(l.content)
      );

      // Track awaited calls removed in this hunk (`await foo(...)` -> `foo(...)`)
      const deletedAwaitedCallees = new Map<string, number | undefined>();
      for (const line of hunk.lines) {
        if (line.type === 'del') {
          const awaitMatches = line.content.matchAll(/\bawait\s+([A-Za-z_$][\w$.]*)\s*\(/g);
          for (const m of awaitMatches) {
            if (m[1]) {
              deletedAwaitedCallees.set(m[1], line.oldLine);
            }
          }
        }
      }

      for (let i = 0; i < hunk.lines.length; i++) {
        const line = hunk.lines[i];
        if (!line) {
          continue;
        }
        const raw = line.content;
        const trimmed = raw.trim();

        if (line.type === 'add') {
          // 1. SEC-CREDENTIAL-ADDED
          if (
            trimmed.length > 0 &&
            !/\bprocess\.env\b|\bos\.environ\b|\bos\.getenv\b/.test(raw)
          ) {
            let matchedSecretLabel: string | null = null;
            for (const { label, regex } of SECRET_PATTERNS) {
              const clone = new RegExp(regex.source);
              if (clone.test(raw)) {
                matchedSecretLabel = label;
                break;
              }
            }
            if (!matchedSecretLabel) {
              const genericMatch = GENERIC_SECRET_ASSIGN_RE.exec(raw);
              if (genericMatch?.[4] && !PLACEHOLDER_VALUE_RE.test(genericMatch[4])) {
                matchedSecretLabel = `hardcoded ${genericMatch[1] ?? 'secret'} literal`;
              }
            }
            if (matchedSecretLabel) {
              findings.push({
                ruleId: 'SEC-CREDENTIAL-ADDED',
                category: 'security',
                severity: 'critical',
                file: file.path,
                line: line.newLine,
                side: 'add',
                title: `Hardcoded credential detected (${matchedSecretLabel})`,
                message: `Added line appears to embed a ${matchedSecretLabel} directly in source control (value redacted).`,
                evidence: formatEvidence(raw),
                remediation: 'Revoke/rotate the exposed credential immediately and load secrets from environment variables or a secret manager.',
                weight: 45,
              });
            }
          }

          // 16. SLOP-AI-TRUNCATION (check on comments BEFORE skipping comments!)
          let matchedTruncation = false;
          if (!fileIsDoc && AI_TRUNCATION_PATTERNS.some((re) => re.test(trimmed))) {
            matchedTruncation = true;
            findings.push({
              ruleId: 'SLOP-AI-TRUNCATION',
              category: 'hygiene',
              severity: 'critical',
              file: file.path,
              line: line.newLine,
              side: 'add',
              title: 'AI code-truncation placeholder left in file',
              message: 'Placeholder comments such as "// ... rest of existing code ..." indicate an AI assistant elided real implementation lines.',
              evidence: formatEvidence(raw),
              remediation: 'Restore the omitted code from HEAD before committing.',
              weight: 38,
            });
          }

          // 17. SLOP-LINT-BYPASS (also appears in comments)
          if (!fileIsDoc && LINT_BYPASS_RE.test(raw)) {
            findings.push({
              ruleId: 'SLOP-LINT-BYPASS',
              category: 'hygiene',
              severity: 'medium',
              file: file.path,
              line: line.newLine,
              side: 'add',
              title: 'Linter or type-checker suppression added',
              message: 'Suppression directives (@ts-ignore, eslint-disable, # noqa, #[allow]) hide compile/lint errors rather than fixing root causes.',
              evidence: formatEvidence(raw),
              remediation: 'Fix the underlying type or lint violation, or add an explicit justification comment if unavoidable.',
              weight: 14,
            });
          }

          // 20. SLOP-TODO-ADDED (skip if already flagged as AI truncation)
          if (!fileIsDoc && !matchedTruncation && TODO_ADDED_RE.test(raw)) {
            findings.push({
              ruleId: 'SLOP-TODO-ADDED',
              category: 'hygiene',
              severity: 'low',
              file: file.path,
              line: line.newLine,
              side: 'add',
              title: 'TODO / FIXME / NotImplemented placeholder added',
              message: 'Unfinished placeholder left in newly added lines.',
              evidence: formatEvidence(raw),
              remediation: 'Complete the implementation or link an issue tracker ticket ID in the comment.',
              weight: 6,
            });
          }

          // 13B. TEST-DELETED-OR-SKIPPED: added .skip / .only / #[ignore] / @pytest.mark.skip
          if (!fileIsDoc && (fileIsTest || fileIsRs || fileIsPy)) {
            for (const pat of TEST_SKIP_ONLY_PATTERNS) {
              if (pat.regex.test(raw) && !isCodeLineComment(trimmed, file.path)) {
                findings.push({
                  ruleId: 'TEST-DELETED-OR-SKIPPED',
                  category: 'testing',
                  severity: pat.severity,
                  file: file.path,
                  line: line.newLine,
                  side: 'add',
                  title: `Test disabled or isolated: ${pat.label}`,
                  message: `Added ${pat.label} compromises test suite coverage in CI.`,
                  evidence: formatEvidence(raw),
                  remediation: 'Remove the skip/only modifier and make the underlying test pass cleanly.',
                  weight: pat.weight,
                });
                break;
              }
            }
          }

          // Skip pure comments and Markdown docs for code-execution/syntax rules below
          if (fileIsDoc || isCodeLineComment(trimmed, file.path)) {
            continue;
          }

          // 2. SEC-DANGEROUS-EXEC
          for (const { label, regex } of DANGEROUS_EXEC_PATTERNS) {
            if (regex.test(raw)) {
              findings.push({
                ruleId: 'SEC-DANGEROUS-EXEC',
                category: 'security',
                severity: 'critical',
                file: file.path,
                line: line.newLine,
                side: 'add',
                title: `Dangerous dynamic execution added (${label})`,
                message: `Use of ${label} enables arbitrary command or code injection if any untrusted input reaches it.`,
                evidence: formatEvidence(raw),
                remediation: 'Use execFile/spawn with an explicit argument array (shell: false) or structured parsers instead of dynamic evaluation.',
                weight: 38,
              });
              break;
            }
          }

          // 3. SEC-SQL-INJECTION
          if (
            SQL_TPL_INTERP_RE.test(raw) ||
            SQL_PY_FSTRING_RE.test(raw) ||
            SQL_CONCAT_RE.test(raw) ||
            SQL_FORMAT_RE.test(raw)
          ) {
            findings.push({
              ruleId: 'SEC-SQL-INJECTION',
              category: 'security',
              severity: 'critical',
              file: file.path,
              line: line.newLine,
              side: 'add',
              title: 'Dynamic SQL string interpolation / concatenation',
              message: 'Constructing SQL statements via template literals, f-strings, or string concatenation exposes the query to SQL injection.',
              evidence: formatEvidence(raw),
              remediation: 'Use parameterized queries / prepared statements ($1, ?, :param) instead of string interpolation.',
              weight: 42,
            });
          }

          // 4. SEC-XSS-UNSAFE-HTML
          for (const { label, regex } of XSS_PATTERNS) {
            if (regex.test(raw)) {
              findings.push({
                ruleId: 'SEC-XSS-UNSAFE-HTML',
                category: 'security',
                severity: 'high',
                file: file.path,
                line: line.newLine,
                side: 'add',
                title: `Unsafe raw HTML injection sink (${label})`,
                message: `Rendering unescaped strings via ${label} allows Cross-Site Scripting (XSS) if user-controlled content is passed.`,
                evidence: formatEvidence(raw),
                remediation: 'Render plain text nodes or sanitize HTML with a strict allowlist sanitizer before injection.',
                weight: 26,
              });
              break;
            }
          }

          // 5A. SEC-AUTH-CORS-WEAKENED (added weakened TLS / CORS / 0.0.0.0 bind)
          if (
            /\brejectUnauthorized\s*:\s*false\b/.test(raw) ||
            /NODE_TLS_REJECT_UNAUTHORIZED\s*[=:]\s*['"`]?0['"`]?/.test(raw)
          ) {
            findings.push({
              ruleId: 'SEC-AUTH-CORS-WEAKENED',
              category: 'security',
              severity: 'critical',
              file: file.path,
              line: line.newLine,
              side: 'add',
              title: 'TLS certificate verification disabled',
              message: 'Setting rejectUnauthorized: false disables TLS certificate validation and exposes connections to MITM interception.',
              evidence: formatEvidence(raw),
              remediation: 'Keep TLS verification enabled and configure the trusted CA bundle via the `ca` option if needed.',
              weight: 36,
            });
          } else if (/\bverify\s*=\s*False\b/.test(raw)) {
            findings.push({
              ruleId: 'SEC-AUTH-CORS-WEAKENED',
              category: 'security',
              severity: 'high',
              file: file.path,
              line: line.newLine,
              side: 'add',
              title: 'TLS verification disabled (verify=False)',
              message: 'Passing verify=False disables HTTPS certificate validation.',
              evidence: formatEvidence(raw),
              remediation: 'Remove verify=False and supply a valid CA certificate bundle.',
              weight: 30,
            });
          } else if (
            /Access-Control-Allow-Origin['"`\s,:]+['"`]\*['"`]/i.test(raw) ||
            /\bcors\s*\(\s*\{\s*origin\s*:\s*['"`]\*['"`]/i.test(raw)
          ) {
            findings.push({
              ruleId: 'SEC-AUTH-CORS-WEAKENED',
              category: 'security',
              severity: 'high',
              file: file.path,
              line: line.newLine,
              side: 'add',
              title: 'Wildcard CORS policy (Access-Control-Allow-Origin: *)',
              message: 'Permitting any origin (*) on authenticated or state-mutating API endpoints risks cross-origin data exposure.',
              evidence: formatEvidence(raw),
              remediation: 'Restrict allowed origins to an explicit allowlist of trusted frontend domains.',
              weight: 28,
            });
          } else if (
            /(?:host|hostname|bind)\s*[:=]\s*['"`]0\.0\.0\.0['"`]/i.test(raw) ||
            /\.listen\s*\([^)\n]*['"`]0\.0\.0\.0['"`]/.test(raw)
          ) {
            findings.push({
              ruleId: 'SEC-AUTH-CORS-WEAKENED',
              category: 'security',
              severity: 'high',
              file: file.path,
              line: line.newLine,
              side: 'add',
              title: 'Service bound to all network interfaces (0.0.0.0)',
              message: 'Binding a local dev or internal service to 0.0.0.0 exposes it to adjacent LAN clients.',
              evidence: formatEvidence(raw),
              remediation: 'Bind to 127.0.0.1 by default unless external exposure behind authentication is intentional.',
              weight: 24,
            });
          }

          // 6. SCHEMA-DESTRUCTIVE-SQL
          let destructiveLabel: string | null = null;
          for (const { label, regex } of DESTRUCTIVE_SQL_PATTERNS) {
            if (regex.test(raw)) {
              destructiveLabel = label;
              break;
            }
          }
          if (!destructiveLabel && hasUnfilteredDeleteSql(raw)) {
            destructiveLabel = 'DELETE FROM without WHERE clause';
          }
          if (destructiveLabel) {
            findings.push({
              ruleId: 'SCHEMA-DESTRUCTIVE-SQL',
              category: 'schema',
              severity: 'critical',
              file: file.path,
              line: line.newLine,
              side: 'add',
              title: `Destructive SQL operation (${destructiveLabel})`,
              message: `Statement performs an irreversible data or schema destructive operation (${destructiveLabel}).`,
              evidence: formatEvidence(raw),
              remediation: 'Verify backups, roll-forward/rollback migration safety, and two-phase deprecation before running in production.',
              weight: 44,
            });
          }

          // 10. REL-SWALLOWED-ERROR (single-line or multi-line empty catch / except: pass)
          let swallowed =
            SINGLE_LINE_EMPTY_CATCH_RE.test(raw) ||
            PROMISE_SWALLOW_CATCH_RE.test(raw) ||
            (fileIsPy && PY_EXCEPT_PASS_ONE_LINE_RE.test(raw));

          if (!swallowed && /\bcatch\s*(?:\([^)]*\))?\s*\{\s*$/.test(trimmed)) {
            let j = i + 1;
            while (j < hunk.lines.length) {
              const nextL = hunk.lines[j];
              if (!nextL || nextL.type !== 'add') {
                break;
              }
              const nextTrim = nextL.content.trim();
              if (nextTrim === '' || isCodeLineComment(nextTrim, file.path)) {
                j++;
                continue;
              }
              if (nextTrim === '}') {
                swallowed = true;
              }
              break;
            }
          }

          if (!swallowed && fileIsPy && /^\s*except(?:\s+[^:]+)?:\s*$/.test(raw)) {
            let j = i + 1;
            while (j < hunk.lines.length) {
              const nextL = hunk.lines[j];
              if (!nextL || nextL.type !== 'add') {
                break;
              }
              const nextTrim = nextL.content.trim();
              if (nextTrim === '' || nextTrim.startsWith('#')) {
                j++;
                continue;
              }
              if (/^pass\b/.test(nextTrim)) {
                swallowed = true;
              }
              break;
            }
          }

          if (swallowed) {
            findings.push({
              ruleId: 'REL-SWALLOWED-ERROR',
              category: 'reliability',
              severity: 'high',
              file: file.path,
              line: line.newLine,
              side: 'add',
              title: 'Exception silently swallowed in empty catch handler',
              message: 'Empty catch / except-pass hides runtime failures, leaving state corrupted without telemetry or caller awareness.',
              evidence: formatEvidence(raw),
              remediation: 'Log or propagate the error, or narrow the catch to a specific expected error code with an explanatory comment.',
              weight: 25,
            });
          }

          // 12. REL-ASYNC-HAZARD
          if (/\b(?:while\s*\(\s*(?:true|1)\s*\)|for\s*\(\s*;\s*;\s*\))/.test(raw) && !hunkHasLoopExit) {
            findings.push({
              ruleId: 'REL-ASYNC-HAZARD',
              category: 'reliability',
              severity: 'medium',
              file: file.path,
              line: line.newLine,
              side: 'add',
              title: 'Infinite loop without visible exit or abort condition',
              message: 'Added unbounded loop (while(true) / for(;;)) has no break, return, throw, or abort signal check in the hunk.',
              evidence: formatEvidence(raw),
              remediation: 'Ensure a bounded retry count, AbortSignal check, or explicit break condition prevents CPU/event-loop lockup.',
              weight: 18,
            });
          } else if (/\bsetInterval\s*\(/.test(raw) && !fileHasClearInterval) {
            findings.push({
              ruleId: 'REL-ASYNC-HAZARD',
              category: 'reliability',
              severity: 'medium',
              file: file.path,
              line: line.newLine,
              side: 'add',
              title: 'setInterval timer added without matching cleanup',
              message: 'Periodic timer added without clearInterval() or .unref() in the modified file risks timer/memory leaks.',
              evidence: formatEvidence(raw),
              remediation: 'Store the interval handle and clear it during teardown/dispose, or call .unref() for background timers.',
              weight: 18,
            });
          } else if (deletedAwaitedCallees.size > 0) {
            for (const [callee] of deletedAwaitedCallees) {
              const escaped = callee.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
              const callRe = new RegExp(`(?<!await\\s+)\\b${escaped}\\s*\\(`);
              const stillAwaitedRe = new RegExp(`\\bawait\\s+${escaped}\\s*\\(`);
              if (
                callRe.test(raw) &&
                !stillAwaitedRe.test(raw) &&
                !/\b(?:return|Promise\.all|Promise\.allSettled|void)\b/.test(raw)
              ) {
                findings.push({
                  ruleId: 'REL-ASYNC-HAZARD',
                  category: 'reliability',
                  severity: 'medium',
                  file: file.path,
                  line: line.newLine,
                  side: 'add',
                  title: `Dropped "await" on async call "${callee}()"`,
                  message: `Call to "${callee}()" previously used await; calling it unawaited creates floating promises and unhandled rejections.`,
                  evidence: formatEvidence(raw),
                  remediation: `Restore "await ${callee}(...)" or explicitly handle the returned Promise.`,
                  weight: 20,
                });
                break;
              }
            }
          }

          // 18. SLOP-DEBUG-LEFTOVER
          if (!fileIsTest && DEBUG_LEFTOVER_RE.test(raw)) {
            findings.push({
              ruleId: 'SLOP-DEBUG-LEFTOVER',
              category: 'hygiene',
              severity: 'low',
              file: file.path,
              line: line.newLine,
              side: 'add',
              title: 'Debug print or breakpoint leftover',
              message: 'Leftover console.log / debugger / breakpoint() statement added in production code.',
              evidence: formatEvidence(raw),
              remediation: 'Remove ad-hoc debug statements or route diagnostics through a structured logger.',
              weight: 8,
            });
          }

          // 19. SLOP-TYPE-ESCAPE
          if (fileIsTs && TS_TYPE_ESCAPE_RE.test(raw)) {
            findings.push({
              ruleId: 'SLOP-TYPE-ESCAPE',
              category: 'hygiene',
              severity: 'low',
              file: file.path,
              line: line.newLine,
              side: 'add',
              title: 'TypeScript type-safety escape (: any / as any / as unknown as)',
              message: 'Added explicit type escape bypasses compile-time type checking.',
              evidence: formatEvidence(raw),
              remediation: 'Replace `any` with a concrete interface, generic parameter, or runtime type guard over `unknown`.',
              weight: 8,
            });
          }
        } else if (line.type === 'del' && file.status !== 'deleted' && !fileIsDoc) {
          if (isCodeLineComment(trimmed, file.path)) {
            continue;
          }

          // 5B. SEC-AUTH-CORS-WEAKENED (removed auth/permission guard in `-` lines)
          let flaggedAuthGuardRemoval = false;
          if (!fileIsTest) {
            const authCall = AUTH_GUARD_CALL_RE.exec(raw);
            if (authCall?.[1] && !addedAuthGuards.has(authCall[1])) {
              flaggedAuthGuardRemoval = true;
              findings.push({
                ruleId: 'SEC-AUTH-CORS-WEAKENED',
                category: 'security',
                severity: 'critical',
                file: file.path,
                line: line.oldLine,
                side: 'del',
                title: `Authentication/permission check "${authCall[1]}()" removed`,
                message: `Security guard "${authCall[1]}()" was deleted without an equivalent guard added in this file.`,
                evidence: formatEvidence(raw),
                remediation: 'Confirm authorization is enforced upstream or restore the authentication/permission check.',
                weight: 36,
              });
            } else if (AUTH_IF_GUARD_RE.test(raw) && !addedAuthIfGuard && addedAuthGuards.size === 0) {
              flaggedAuthGuardRemoval = true;
              findings.push({
                ruleId: 'SEC-AUTH-CORS-WEAKENED',
                category: 'security',
                severity: 'critical',
                file: file.path,
                line: line.oldLine,
                side: 'del',
                title: 'Authentication guard condition removed',
                message: 'Conditional check validating authenticated user/token/session was removed without replacement.',
                evidence: formatEvidence(raw),
                remediation: 'Verify unauthenticated requests cannot reach protected logic after this removal.',
                weight: 36,
              });
            }
          }

          // 8. API-BREAKING-REMOVAL
          if (!fileIsTest) {
            const jsExp = JS_EXPORT_RE.exec(raw);
            const rsPub = fileIsRs ? RUST_PUB_RE.exec(raw) : null;
            const pyDef = fileIsPy ? PY_PUBLIC_DEF_RE.exec(raw) : null;
            const removedSymbol =
              jsExp?.[1] ??
              rsPub?.[1] ??
              (pyDef?.[1] && !pyDef[1].startsWith('_') ? pyDef[1] : undefined);

            if (removedSymbol && !addedExports.has(removedSymbol)) {
              findings.push({
                ruleId: 'API-BREAKING-REMOVAL',
                category: 'api',
                severity: 'high',
                file: file.path,
                line: line.oldLine,
                side: 'del',
                title: `Public export "${removedSymbol}" removed`,
                message: `Exported symbol "${removedSymbol}" was removed from "${file.path}", which may break downstream callers.`,
                evidence: formatEvidence(raw),
                remediation: 'Verify all internal/external consumers are migrated or keep a deprecated re-export shim.',
                weight: 26,
              });
            }

            const routeM = HTTP_ROUTE_RE.exec(raw) ?? PY_DECORATOR_ROUTE_RE.exec(raw);
            if (routeM?.[1] && routeM[2]) {
              const sig = `${routeM[1].toUpperCase()} ${routeM[2]}`;
              if (!addedRoutes.has(sig)) {
                findings.push({
                  ruleId: 'API-BREAKING-REMOVAL',
                  category: 'api',
                  severity: 'high',
                  file: file.path,
                  line: line.oldLine,
                  side: 'del',
                  title: `HTTP route "${sig}" removed or path changed`,
                  message: `Endpoint handler "${sig}" was removed or moved without a matching route definition.`,
                  evidence: formatEvidence(raw),
                  remediation: 'Ensure API clients are updated or retain backwards-compatible routing.',
                  weight: 28,
                });
              }
            }
          }

          // 11. REL-GUARD-REMOVED
          if (!fileIsTest && !flaggedAuthGuardRemoval) {
            if (/\bthrow\s+/.test(raw) && !hunkHasAddedThrow) {
              findings.push({
                ruleId: 'REL-GUARD-REMOVED',
                category: 'reliability',
                severity: 'medium',
                file: file.path,
                line: line.oldLine,
                side: 'del',
                title: 'Error throw statement removed without replacement',
                message: 'A defensive `throw` error path was removed in this hunk, allowing execution to continue past failure conditions.',
                evidence: formatEvidence(raw),
                remediation: 'Confirm invalid inputs or failure states are still rejected rather than silently falling through.',
                weight: 20,
              });
            } else if (/\btry\s*\{/.test(raw) && !hunkHasAddedTry) {
              findings.push({
                ruleId: 'REL-GUARD-REMOVED',
                category: 'reliability',
                severity: 'medium',
                file: file.path,
                line: line.oldLine,
                side: 'del',
                title: 'try { ... } error boundary removed',
                message: 'Removed try block without replacement in this hunk; unhandled exceptions may propagate unexpectedly.',
                evidence: formatEvidence(raw),
                remediation: 'Ensure callers handle exceptions thrown by the unwrapped operations.',
                weight: 18,
              });
            } else if (
              /\bif\s*\(\s*(?:![A-Za-z_$][\w$.]*|[A-Za-z_$][\w$.]*\s*[=!]==?\s*(?:null|undefined))\s*\)\s*(?:\{\s*)?(?:return|throw)\b/.test(
                raw
              ) &&
              !hunkHasAddedIfGuard
            ) {
              findings.push({
                ruleId: 'REL-GUARD-REMOVED',
                category: 'reliability',
                severity: 'medium',
                file: file.path,
                line: line.oldLine,
                side: 'del',
                title: 'Null/input validation guard removed',
                message: 'Early-exit guard checking null/undefined/falsy input was deleted without replacement.',
                evidence: formatEvidence(raw),
                remediation: 'Verify upstream types and runtime callers guarantee non-null valid values.',
                weight: 20,
              });
            }
          }
        }
      }
    }

    // 13C. TEST-DELETED-OR-SKIPPED: net removal of test cases inside a modified test file
    if (
      fileIsTest &&
      file.status !== 'deleted' &&
      deletedTestDecls > addedTestDecls + addedSkipCount &&
      firstDeletedTestDecl
    ) {
      const lostCount = deletedTestDecls - (addedTestDecls + addedSkipCount);
      findings.push({
        ruleId: 'TEST-DELETED-OR-SKIPPED',
        category: 'testing',
        severity: 'high',
        file: file.path,
        line: firstDeletedTestDecl.line,
        side: 'del',
        title: `${lostCount} test case(s) removed from "${basename(file.path)}"`,
        message: `Test file removed ${deletedTestDecls} test declaration(s) while adding only ${addedTestDecls}.`,
        evidence: formatEvidence(firstDeletedTestDecl.content),
        remediation: 'Verify deleted test cases were genuinely obsolete rather than removed to bypass failures.',
        weight: 32,
      });
    }

    // 14. TEST-ASSERTION-WEAKENED: net reduction in assertions inside a modified test file
    if (
      fileIsTest &&
      file.status === 'modified' &&
      deletedAssertions > addedAssertions &&
      firstDeletedAssertion
    ) {
      const netLost = deletedAssertions - addedAssertions;
      findings.push({
        ruleId: 'TEST-ASSERTION-WEAKENED',
        category: 'testing',
        severity: 'high',
        file: file.path,
        line: firstDeletedAssertion.line,
        side: 'del',
        title: `Test assertions weakened (-${netLost} net assertion${netLost === 1 ? '' : 's'})`,
        message: `"${file.path}" deleted ${deletedAssertions} assertion(s) and added ${addedAssertions}, reducing verification strength.`,
        evidence: formatEvidence(firstDeletedAssertion.content),
        remediation: 'Ensure critical postconditions and error assertions remain covered after refactoring tests.',
        weight: 28,
      });
    }

    // 15. TEST-UNTESTED-SRC: >= 15 added lines in production source file with no matching test touched
    if (
      isProductionSourceCandidate(file) &&
      file.additions >= 15 &&
      !hasMatchingTestTouched(file.path, touchedTestPaths)
    ) {
      findings.push({
        ruleId: 'TEST-UNTESTED-SRC',
        category: 'testing',
        severity: 'medium',
        file: file.path,
        side: 'file',
        title: `${file.additions} added lines in production source without matching test update`,
        message: `"${file.path}" has +${file.additions}/-${file.deletions} lines changed, but no matching test file was updated in this diff.`,
        remediation: 'Add or update unit/integration tests covering the new logic and edge cases.',
        weight: 14,
      });
    }
  }

  return findings;
}
