import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';
import { getDemoUnifiedDiff } from '../demo/fixtures.js';
import {
  SUPPORTED_SKILL_AGENTS,
  getSkillMarkdown,
  installSkill,
} from '../skill/install.js';

const THIS_DIR = dirname(fileURLToPath(import.meta.url));
const CLI_PATH = resolve(THIS_DIR, '../cli.js');

describe('Skill Installer, CLI Exit Codes, and Stdio MCP JSON-RPC 2.0 Server E2E', () => {
  it('installs cross-agent SKILL.md for claude, codex, antigravity, and cursor (local & global)', () => {
    const tempProject = mkdtempSync(join(tmpdir(), 'diff-radar-skill-proj-'));
    const tempHome = mkdtempSync(join(tmpdir(), 'diff-radar-skill-home-'));
    try {
      const skillContent = getSkillMarkdown();
      assert.match(skillContent, /name:\s*diff-radar/);
      assert.match(skillContent, /radar_reading_order/);

      for (const agent of SUPPORTED_SKILL_AGENTS) {
        const localRes = installSkill({ agent, cwd: tempProject, global: false });
        assert.equal(existsSync(localRes.installedPath), true);
        assert.equal(readFileSync(localRes.installedPath, 'utf8'), skillContent);

        const globalRes = installSkill({ agent, homeDir: tempHome, global: true });
        assert.equal(existsSync(globalRes.installedPath), true);
        assert.equal(readFileSync(globalRes.installedPath, 'utf8'), skillContent);
      }
    } finally {
      rmSync(tempProject, { recursive: true, force: true });
      rmSync(tempHome, { recursive: true, force: true });
    }
  });

  it('executes CLI --demo, --stdin, --html, --svg, --json, and --fail-on exit codes accurately', () => {
    const outDir = mkdtempSync(join(tmpdir(), 'diff-radar-cli-'));
    try {
      const htmlPath = join(outDir, 'radar.html');
      const svgPath = join(outDir, 'radar.svg');

      // 1. --demo --json --html --svg --fail-on critical -> exits with code 1 (BLOCK) and pure JSON stdout
      const demoRun = spawnSync(
        process.execPath,
        [CLI_PATH, '--demo', '--json', '--html', htmlPath, '--svg', svgPath, '--fail-on', 'critical'],
        { encoding: 'utf8' }
      );
      assert.equal(demoRun.status, 1);
      const parsed = JSON.parse(demoRun.stdout) as { verdict: string; totalFiles: number };
      assert.equal(parsed.verdict, 'BLOCK');
      assert.equal(parsed.totalFiles, 10);
      assert.equal(existsSync(htmlPath), true);
      assert.equal(existsSync(svgPath), true);

      // 2. --stdin with benign patch and --fail-on high -> exits with code 0
      const cleanPatch = [
        'diff --git a/src/hello.ts b/src/hello.ts',
        'index 1111111..2222222 100644',
        '--- a/src/hello.ts',
        '+++ b/src/hello.ts',
        '@@ -1 +1,2 @@',
        ' export const a = 1;',
        '+export const b = 2;',
      ].join('\n');

      const stdinRun = spawnSync(
        process.execPath,
        [CLI_PATH, '--stdin', '--fail-on', 'high', '--no-color'],
        { input: cleanPatch, encoding: 'utf8' }
      );
      assert.equal(stdinRun.status, 0);
      assert.match(stdinRun.stdout, /LOOKS GOOD/);

      // 3. Unknown flag exits with code 2
      const badFlag = spawnSync(process.execPath, [CLI_PATH, '--unknown-flag'], {
        encoding: 'utf8',
      });
      assert.equal(badFlag.status, 2);
    } finally {
      rmSync(outDir, { recursive: true, force: true });
    }
  });

  it('serves strictly valid NDJSON JSON-RPC 2.0 over stdio in `diff-radar mcp` mode', async () => {
    const child = spawn(process.execPath, [CLI_PATH, 'mcp'], {
      stdio: ['pipe', 'pipe', 'pipe'],
    });

    const stdoutChunks: string[] = [];
    child.stdout.setEncoding('utf8');
    child.stdout.on('data', (chunk: string) => {
      stdoutChunks.push(chunk);
    });

    const requests = [
      {
        jsonrpc: '2.0',
        id: 1,
        method: 'initialize',
        params: {
          protocolVersion: '2025-03-26',
          capabilities: {},
          clientInfo: { name: 'test-client', version: '1.0.0' },
        },
      },
      {
        jsonrpc: '2.0',
        method: 'notifications/initialized',
      },
      {
        jsonrpc: '2.0',
        id: 2,
        method: 'tools/list',
      },
      {
        jsonrpc: '2.0',
        id: 3,
        method: 'tools/call',
        params: {
          name: 'radar_review_patch',
          arguments: {
            patch: getDemoUnifiedDiff(),
            sourceLabel: 'mcp-e2e-demo',
          },
        },
      },
      {
        jsonrpc: '2.0',
        id: 4,
        method: 'tools/call',
        params: {
          name: 'radar_reading_order',
          arguments: {
            range: '--flag-injection-attempt',
          },
        },
      },
    ];

    for (const msg of requests) {
      child.stdin.write(`${JSON.stringify(msg)}\n`);
    }
    child.stdin.end();

    await new Promise<void>((resolvePromise, rejectPromise) => {
      child.on('error', rejectPromise);
      child.on('close', () => resolvePromise());
    });

    const rawStdout = stdoutChunks.join('');
    const lines = rawStdout
      .split('\n')
      .map((l) => l.trim())
      .filter((l) => l.length > 0);

    // 4 requests with `id` (notification must NOT emit a response!)
    assert.equal(lines.length, 4, `Expected 4 NDJSON responses, got: ${rawStdout}`);

    const responses = lines.map((line) => JSON.parse(line) as Record<string, unknown>);
    for (const res of responses) {
      assert.equal(res['jsonrpc'], '2.0');
    }

    // Response 1: initialize
    assert.equal(responses[0]?.['id'], 1);
    const initResult = responses[0]?.['result'] as { protocolVersion: string; serverInfo: { name: string } };
    assert.equal(initResult.protocolVersion, '2025-03-26');
    assert.equal(initResult.serverInfo.name, 'diff-radar');

    // Response 2: tools/list
    const toolsResult = responses[1]?.['result'] as { tools: Array<{ name: string }> };
    assert.deepEqual(
      toolsResult.tools.map((t) => t.name),
      ['radar_review_diff', 'radar_review_patch', 'radar_reading_order']
    );

    // Response 3: radar_review_patch on demo diff
    const call3Result = responses[2]?.['result'] as {
      isError: boolean;
      content: Array<{ type: string; text: string }>;
    };
    assert.equal(call3Result.isError, false);
    const patchPayload = JSON.parse(call3Result.content[0]?.text ?? '{}') as {
      verdict: string;
      totalFiles: number;
    };
    assert.equal(patchPayload.verdict, 'BLOCK');
    assert.equal(patchPayload.totalFiles, 10);

    // Response 4: flag-injection ref safely caught and returned as isError: true
    const call4Result = responses[3]?.['result'] as {
      isError: boolean;
      content: Array<{ type: string; text: string }>;
    };
    assert.equal(call4Result.isError, true);
    assert.match(call4Result.content[0]?.text ?? '', /starting with "-"/);
  });
});
