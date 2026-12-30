import { createInterface } from 'node:readline';
import { analyzeRawDiff } from '../engine/analyze.js';
import { collectGitDiff } from '../git/source.js';
import { PACKAGE_VERSION, type RadarReport } from '../types.js';

export interface JsonRpcRequest {
  jsonrpc?: string;
  id?: string | number | null;
  method?: string;
  params?: Record<string, unknown>;
}

export interface JsonRpcResponse {
  jsonrpc: '2.0';
  id: string | number | null;
  result?: unknown;
  error?: {
    code: number;
    message: string;
    data?: unknown;
  };
}

const SUPPORTED_PROTOCOL_VERSIONS = new Set([
  '2024-11-05',
  '2025-03-26',
  '2025-06-18',
  '2025-11-25',
]);

const DEFAULT_PROTOCOL_VERSION = '2024-11-05';

const MCP_TOOLS = [
  {
    name: 'radar_review_diff',
    description:
      'Run offline risk-ranked Git diff & AI-PR review on a repository working tree, staged index, or revision range. Detects credentials, dangerous exec/SQLi/XSS, destructive SQL, breaking API removals, skipped/deleted tests, weakened assertions, and AI code-truncation placeholders.',
    inputSchema: {
      type: 'object',
      properties: {
        cwd: {
          type: 'string',
          description: 'Optional Git repository working directory path.',
        },
        staged: {
          type: 'boolean',
          description: 'If true, inspect only staged (`git diff --cached`) changes.',
        },
        range: {
          type: 'string',
          description: 'Optional Git revision range or commit SHA (e.g. "main..HEAD", "HEAD~3..HEAD").',
        },
      },
      additionalProperties: false,
    },
    annotations: {
      title: 'Review Git Diff Risk',
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
  },
  {
    name: 'radar_review_patch',
    description:
      'Analyze a raw unified diff / patch string directly and return its risk score, verdict, reading order, and findings.',
    inputSchema: {
      type: 'object',
      properties: {
        patch: {
          type: 'string',
          description: 'Raw unified diff string (`diff --git ...` or `--- a/... +++ b/...`).',
        },
        sourceLabel: {
          type: 'string',
          description: 'Optional human-readable label for the patch.',
        },
      },
      required: ['patch'],
      additionalProperties: false,
    },
    annotations: {
      title: 'Review Raw Unified Patch',
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
  },
  {
    name: 'radar_reading_order',
    description:
      'Return the prioritized file review queue (#1 highest risk first, lockfiles/docs sunk to bottom) and top blocking findings for a repository diff.',
    inputSchema: {
      type: 'object',
      properties: {
        cwd: {
          type: 'string',
          description: 'Optional Git repository working directory path.',
        },
        staged: {
          type: 'boolean',
          description: 'If true, inspect only staged changes.',
        },
        range: {
          type: 'string',
          description: 'Optional Git revision range or commit SHA.',
        },
      },
      additionalProperties: false,
    },
    annotations: {
      title: 'Get Prioritized Diff Reading Order',
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
  },
] as const;

function formatCompactReviewPayload(report: RadarReport, emptyReason?: string): Record<string, unknown> {
  return {
    version: report.version,
    sourceLabel: report.sourceLabel,
    diffHash: report.diffHash,
    verdict: report.verdict,
    overallRiskScore: report.overallRiskScore,
    overallRiskTier: report.overallRiskTier,
    totalFiles: report.totalFiles,
    totalAdditions: report.totalAdditions,
    totalDeletions: report.totalDeletions,
    estimatedReviewMinutes: report.estimatedReviewMinutes,
    emptyReason,
    severityCounts: report.severityCounts,
    categoryCounts: report.categoryCounts,
    readingOrder: report.files.map((f, index) => ({
      rank: index + 1,
      path: f.path,
      oldPath: f.oldPath,
      status: f.status,
      riskScore: f.riskScore,
      riskTier: f.riskTier,
      primaryCategory: f.primaryCategory,
      isGeneratedOrNoise: f.isGeneratedOrNoise,
      additions: f.additions,
      deletions: f.deletions,
      estimatedMinutes: f.estimatedMinutes,
      tags: f.tags,
      findingCount: f.findings.length,
    })),
    findings: report.findings,
  };
}

function formatReadingOrderPayload(report: RadarReport, emptyReason?: string): Record<string, unknown> {
  return {
    sourceLabel: report.sourceLabel,
    diffHash: report.diffHash,
    verdict: report.verdict,
    overallRiskScore: report.overallRiskScore,
    overallRiskTier: report.overallRiskTier,
    totalFiles: report.totalFiles,
    estimatedReviewMinutes: report.estimatedReviewMinutes,
    emptyReason,
    queue: report.files.map((f, index) => ({
      rank: index + 1,
      path: f.path,
      status: f.status,
      riskScore: f.riskScore,
      riskTier: f.riskTier,
      isGeneratedOrNoise: f.isGeneratedOrNoise,
      churn: `+${f.additions}/-${f.deletions}`,
      estimatedMinutes: f.estimatedMinutes,
      tags: f.tags,
      findingRuleIds: Array.from(new Set(f.findings.map((item) => item.ruleId))),
    })),
    topBlockingFindings: report.findings
      .filter((f) => f.severity === 'critical' || f.severity === 'high')
      .slice(0, 15),
  };
}

function executeToolCall(
  name: string,
  rawArgs: Record<string, unknown>
): { payload?: unknown; errorMessage?: string; unknownTool?: boolean } {
  if (name === 'radar_review_diff') {
    const cwd = typeof rawArgs['cwd'] === 'string' ? rawArgs['cwd'] : undefined;
    const staged = typeof rawArgs['staged'] === 'boolean' ? rawArgs['staged'] : undefined;
    const range = typeof rawArgs['range'] === 'string' ? rawArgs['range'] : undefined;
    try {
      const collected = collectGitDiff({ cwd, staged, range });
      const report = analyzeRawDiff(collected.rawDiff, { sourceLabel: collected.sourceLabel });
      return { payload: formatCompactReviewPayload(report, collected.emptyReason) };
    } catch (err) {
      return { errorMessage: err instanceof Error ? err.message : String(err) };
    }
  }

  if (name === 'radar_review_patch') {
    const patch = rawArgs['patch'];
    if (typeof patch !== 'string') {
      return { errorMessage: 'Missing required string argument "patch".' };
    }
    const sourceLabel =
      typeof rawArgs['sourceLabel'] === 'string' && rawArgs['sourceLabel'].trim().length > 0
        ? rawArgs['sourceLabel']
        : 'raw patch';
    try {
      const report = analyzeRawDiff(patch, { sourceLabel });
      return { payload: formatCompactReviewPayload(report) };
    } catch (err) {
      return { errorMessage: err instanceof Error ? err.message : String(err) };
    }
  }

  if (name === 'radar_reading_order') {
    const cwd = typeof rawArgs['cwd'] === 'string' ? rawArgs['cwd'] : undefined;
    const staged = typeof rawArgs['staged'] === 'boolean' ? rawArgs['staged'] : undefined;
    const range = typeof rawArgs['range'] === 'string' ? rawArgs['range'] : undefined;
    try {
      const collected = collectGitDiff({ cwd, staged, range });
      const report = analyzeRawDiff(collected.rawDiff, { sourceLabel: collected.sourceLabel });
      return { payload: formatReadingOrderPayload(report, collected.emptyReason) };
    } catch (err) {
      return { errorMessage: err instanceof Error ? err.message : String(err) };
    }
  }

  return { unknownTool: true, errorMessage: `Unknown tool "${name}".` };
}

export function handleMcpRequest(message: unknown): JsonRpcResponse | null {
  if (typeof message !== 'object' || message === null || Array.isArray(message)) {
    return {
      jsonrpc: '2.0',
      id: null,
      error: { code: -32600, message: 'Invalid Request: expected JSON object.' },
    };
  }

  const req = message as JsonRpcRequest;
  const hasId = Object.prototype.hasOwnProperty.call(req, 'id') && req.id !== undefined;
  const id = hasId ? (req.id ?? null) : null;
  const method = req.method;

  if (typeof method !== 'string' || method.length === 0) {
    if (!hasId) {
      return null;
    }
    return {
      jsonrpc: '2.0',
      id,
      error: { code: -32600, message: 'Invalid Request: missing method.' },
    };
  }

  // Notifications (no `id`) never emit a response on stdout
  if (!hasId) {
    return null;
  }

  if (method === 'initialize') {
    const requestedVersion =
      typeof req.params?.['protocolVersion'] === 'string'
        ? req.params['protocolVersion']
        : DEFAULT_PROTOCOL_VERSION;
    const negotiated = SUPPORTED_PROTOCOL_VERSIONS.has(requestedVersion)
      ? requestedVersion
      : DEFAULT_PROTOCOL_VERSION;

    return {
      jsonrpc: '2.0',
      id,
      result: {
        protocolVersion: negotiated,
        capabilities: {
          tools: {},
        },
        serverInfo: {
          name: 'diff-radar',
          version: PACKAGE_VERSION,
        },
      },
    };
  }

  if (method === 'ping') {
    return {
      jsonrpc: '2.0',
      id,
      result: {},
    };
  }

  if (method === 'tools/list') {
    return {
      jsonrpc: '2.0',
      id,
      result: {
        tools: MCP_TOOLS,
      },
    };
  }

  if (method === 'tools/call') {
    const params = req.params ?? {};
    const toolName = params['name'];
    if (typeof toolName !== 'string' || toolName.length === 0) {
      return {
        jsonrpc: '2.0',
        id,
        error: { code: -32602, message: 'Invalid params: tool "name" is required.' },
      };
    }

    const rawArgs =
      typeof params['arguments'] === 'object' &&
      params['arguments'] !== null &&
      !Array.isArray(params['arguments'])
        ? (params['arguments'] as Record<string, unknown>)
        : {};

    const outcome = executeToolCall(toolName, rawArgs);
    if (outcome.unknownTool) {
      return {
        jsonrpc: '2.0',
        id,
        error: { code: -32602, message: outcome.errorMessage ?? `Unknown tool "${toolName}".` },
      };
    }

    if (outcome.errorMessage !== undefined) {
      return {
        jsonrpc: '2.0',
        id,
        result: {
          content: [{ type: 'text', text: `Error: ${outcome.errorMessage}` }],
          isError: true,
        },
      };
    }

    return {
      jsonrpc: '2.0',
      id,
      result: {
        content: [{ type: 'text', text: JSON.stringify(outcome.payload, null, 2) }],
        isError: false,
      },
    };
  }

  return {
    jsonrpc: '2.0',
    id,
    error: {
      code: -32601,
      message: `Method not found: ${method}`,
    },
  };
}

export function startMcpServer(): void {
  const rl = createInterface({
    input: process.stdin,
    crlfDelay: Infinity,
  });

  rl.on('line', (line) => {
    const trimmed = line.trim();
    if (trimmed.length === 0) {
      return;
    }

    let parsed: unknown;
    try {
      parsed = JSON.parse(trimmed);
    } catch (err) {
      const parseErr: JsonRpcResponse = {
        jsonrpc: '2.0',
        id: null,
        error: {
          code: -32700,
          message: `Parse error: ${err instanceof Error ? err.message : 'Invalid JSON'}`,
        },
      };
      process.stdout.write(`${JSON.stringify(parseErr)}\n`);
      return;
    }

    const response = handleMcpRequest(parsed);
    if (response !== null) {
      process.stdout.write(`${JSON.stringify(response)}\n`);
    }
  });

  rl.on('error', (err) => {
    process.stderr.write(`[diff-radar mcp] stdin error: ${err.message}\n`);
  });
}
