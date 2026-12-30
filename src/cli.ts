#!/usr/bin/env node
import { mkdirSync, realpathSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { analyzeRawDiff, exceedsFailThreshold } from './engine/analyze.js';
import { collectGitDiff } from './git/source.js';
import { startMcpServer } from './mcp/server.js';
import { renderHtmlReport } from './render/html.js';
import { renderMarkdownReport } from './render/markdown.js';
import { renderSvgCard } from './render/svg.js';
import { renderTerminalReport } from './render/terminal.js';
import {
  SUPPORTED_SKILL_AGENTS,
  getSkillMarkdown,
  installSkill,
  isSkillAgentTarget,
} from './skill/install.js';
import { PACKAGE_VERSION, type RiskTier } from './types.js';

const VALID_TIERS = new Set<RiskTier>(['critical', 'high', 'medium', 'low']);

function isRiskTier(value: string): value is RiskTier {
  return VALID_TIERS.has(value as RiskTier);
}

function printHelp(): void {
  const help = `diff-radar v${PACKAGE_VERSION} — Zero-dependency offline risk-ranked Git diff & AI-PR reviewer

USAGE
  diff-radar [range] [options]
  diff-radar mcp
  diff-radar skill [--print] [--install <${SUPPORTED_SKILL_AGENTS.join('|')}>] [--global]

DIFF SOURCES
  [range]                Git range or commit SHA (e.g. main..HEAD, HEAD~3..HEAD)
  -s, --staged           Review staged changes (git diff --cached)
  --demo                 Run on built-in 10-file AI-generated PR fixture
  -f, --file <path>      Review a unified diff / .patch file
  --stdin                Read unified diff from standard input
  -C, --cwd <dir>        Run Git commands inside <dir>

OUTPUTS & GATES
  --html <path>          Write interactive offline dark-mode HTML review report
  --svg <path>           Write 860x400 dark-theme SVG Risk Radar summary card
  --markdown, --md       Print ready-to-paste GitHub PR review comment Markdown
  --json                 Print machine-readable RadarReport JSON
  --no-color             Disable ANSI terminal colors
  --fail-on <tier>       Exit with code 1 if risk >= critical|high|medium|low

SUBCOMMANDS
  mcp                    Start NDJSON stdio JSON-RPC 2.0 MCP server
  skill                  Print or install cross-agent SKILL.md

GENERAL
  -h, --help             Show this help message
  -v, --version          Print version
`;
  process.stdout.write(help);
}

function runSkillCommand(args: string[]): number {
  let printOnly = false;
  let installTarget: string | undefined;
  let isGlobal = false;
  let cwd: string | undefined;

  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if (!arg) {
      continue;
    }
    if (arg === '--print') {
      printOnly = true;
    } else if (arg === '--global' || arg === '-g') {
      isGlobal = true;
    } else if (arg === '--install') {
      installTarget = args[++i];
      if (!installTarget) {
        process.stderr.write(
          `Error: --install requires an agent target (${SUPPORTED_SKILL_AGENTS.join('|')}).\n`
        );
        return 2;
      }
    } else if (arg.startsWith('--install=')) {
      installTarget = arg.slice('--install='.length);
    } else if (arg === '--cwd' || arg === '-C') {
      cwd = args[++i];
    } else if (arg === '--help' || arg === '-h') {
      process.stdout.write(
        `Usage: diff-radar skill [--print] [--install ${SUPPORTED_SKILL_AGENTS.join('|')}] [--global] [--cwd <dir>]\n`
      );
      return 0;
    } else {
      process.stderr.write(`Error: Unknown skill option "${arg}".\n`);
      return 2;
    }
  }

  if (installTarget !== undefined) {
    const normalized = installTarget.toLowerCase();
    if (!isSkillAgentTarget(normalized)) {
      process.stderr.write(
        `Error: Unsupported agent "${installTarget}". Expected one of: ${SUPPORTED_SKILL_AGENTS.join(', ')}.\n`
      );
      return 2;
    }
    const result = installSkill({
      agent: normalized,
      global: isGlobal,
      cwd,
    });
    process.stdout.write(
      `Installed diff-radar skill for ${result.agent} -> ${result.installedPath}\n`
    );
    if (printOnly) {
      process.stdout.write('\n' + getSkillMarkdown());
    }
    return 0;
  }

  // Default to printing the skill when `--print` or bare `diff-radar skill` is invoked
  process.stdout.write(getSkillMarkdown());
  return 0;
}

function writeArtifactFile(targetPath: string, content: string, cwd?: string): string {
  const abs = resolve(cwd ?? process.cwd(), targetPath);
  mkdirSync(dirname(abs), { recursive: true });
  writeFileSync(abs, content, 'utf8');
  return abs;
}

export function runCli(argv: string[]): number {
  const first = argv[0];

  if (first === 'mcp') {
    startMcpServer();
    return 0;
  }

  if (first === 'skill') {
    return runSkillCommand(argv.slice(1));
  }

  let range: string | undefined;
  let staged = false;
  let demo = false;
  let file: string | undefined;
  let stdin = false;
  let cwd: string | undefined;
  let htmlOut: string | undefined;
  let svgOut: string | undefined;
  let markdown = false;
  let json = false;
  let noColor = false;
  let failOn: RiskTier | undefined;

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === undefined) {
      continue;
    }

    if (arg === '-h' || arg === '--help') {
      printHelp();
      return 0;
    }
    if (arg === '-v' || arg === '--version') {
      process.stdout.write(`${PACKAGE_VERSION}\n`);
      return 0;
    }
    if (arg === '-s' || arg === '--staged') {
      staged = true;
      continue;
    }
    if (arg === '--demo') {
      demo = true;
      continue;
    }
    if (arg === '--stdin') {
      stdin = true;
      continue;
    }
    if (arg === '--markdown' || arg === '--md') {
      markdown = true;
      continue;
    }
    if (arg === '--json') {
      json = true;
      continue;
    }
    if (arg === '--no-color') {
      noColor = true;
      continue;
    }
    if (arg === '-f' || arg === '--file') {
      const val = argv[++i];
      if (!val) {
        process.stderr.write('Error: --file requires a patch file path.\n');
        return 2;
      }
      file = val;
      continue;
    }
    if (arg.startsWith('--file=')) {
      file = arg.slice('--file='.length);
      continue;
    }
    if (arg === '-C' || arg === '--cwd') {
      const val = argv[++i];
      if (!val) {
        process.stderr.write('Error: --cwd requires a directory path.\n');
        return 2;
      }
      cwd = val;
      continue;
    }
    if (arg.startsWith('--cwd=')) {
      cwd = arg.slice('--cwd='.length);
      continue;
    }
    if (arg === '--html') {
      const val = argv[++i];
      if (!val) {
        process.stderr.write('Error: --html requires an output file path.\n');
        return 2;
      }
      htmlOut = val;
      continue;
    }
    if (arg.startsWith('--html=')) {
      htmlOut = arg.slice('--html='.length);
      continue;
    }
    if (arg === '--svg') {
      const val = argv[++i];
      if (!val) {
        process.stderr.write('Error: --svg requires an output file path.\n');
        return 2;
      }
      svgOut = val;
      continue;
    }
    if (arg.startsWith('--svg=')) {
      svgOut = arg.slice('--svg='.length);
      continue;
    }
    if (arg === '--fail-on') {
      const val = (argv[++i] ?? '').toLowerCase();
      if (!isRiskTier(val)) {
        process.stderr.write(
          'Error: --fail-on must be one of: critical, high, medium, low.\n'
        );
        return 2;
      }
      failOn = val;
      continue;
    }
    if (arg.startsWith('--fail-on=')) {
      const val = arg.slice('--fail-on='.length).toLowerCase();
      if (!isRiskTier(val)) {
        process.stderr.write(
          'Error: --fail-on must be one of: critical, high, medium, low.\n'
        );
        return 2;
      }
      failOn = val;
      continue;
    }

    if (arg.startsWith('-')) {
      process.stderr.write(`Error: Unknown option "${arg}". Run "diff-radar --help" for usage.\n`);
      return 2;
    }

    if (range !== undefined) {
      process.stderr.write(
        `Error: Unexpected extra positional argument "${arg}" (range already set to "${range}").\n`
      );
      return 2;
    }
    range = arg;
  }

  try {
    const collected = collectGitDiff({
      cwd,
      staged,
      range,
      file,
      stdin,
      demo,
    });
    const report = analyzeRawDiff(collected.rawDiff, {
      sourceLabel: collected.sourceLabel,
    });

    if (htmlOut !== undefined) {
      const savedHtml = writeArtifactFile(htmlOut, renderHtmlReport(report), cwd);
      process.stderr.write(`Saved interactive HTML report -> ${savedHtml}\n`);
    }

    if (svgOut !== undefined) {
      const savedSvg = writeArtifactFile(svgOut, renderSvgCard(report), cwd);
      process.stderr.write(`Saved SVG risk card -> ${savedSvg}\n`);
    }

    if (json) {
      process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
    } else if (markdown) {
      process.stdout.write(`${renderMarkdownReport(report)}\n`);
    } else {
      process.stdout.write(`${renderTerminalReport(report, { noColor })}\n`);
      if (collected.emptyReason && report.totalFiles === 0) {
        process.stdout.write(`  (${collected.emptyReason})\n`);
      }
    }

    if (failOn !== undefined && exceedsFailThreshold(report, failOn)) {
      return 1;
    }
    return 0;
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    process.stderr.write(`Error: ${msg}\n`);
    return 2;
  }
}

function isDirectEntry(): boolean {
  const entry = process.argv[1];
  if (!entry) {
    return false;
  }
  try {
    return realpathSync(entry) === realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return fileURLToPath(import.meta.url) === resolve(entry);
  }
}

if (isDirectEntry()) {
  const code = runCli(process.argv.slice(2));
  if (process.argv[2] !== 'mcp') {
    process.exitCode = code;
  }
}
