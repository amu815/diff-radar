import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

export const SUPPORTED_SKILL_AGENTS = ['claude', 'codex', 'antigravity', 'cursor'] as const;
export type SkillAgentTarget = (typeof SUPPORTED_SKILL_AGENTS)[number];

export interface InstallSkillOptions {
  agent: SkillAgentTarget;
  cwd?: string;
  global?: boolean;
  homeDir?: string;
}

export interface InstallSkillResult {
  agent: SkillAgentTarget;
  installedPath: string;
  global: boolean;
}

const FALLBACK_SKILL_MD = `---
name: diff-radar
description: Run offline risk-ranked Git diff & AI-PR self-review before committing or opening a PR.
---

# Diff Radar

Run \`npx diff-radar --fail-on high\` before committing or concluding multi-file edits.
`;

export function isSkillAgentTarget(value: string): value is SkillAgentTarget {
  return (SUPPORTED_SKILL_AGENTS as readonly string[]).includes(value);
}

export function getSkillMarkdown(): string {
  const currentDir = dirname(fileURLToPath(import.meta.url));
  const candidates = [
    resolve(currentDir, '../../skills/diff-radar/SKILL.md'),
    resolve(currentDir, '../skills/diff-radar/SKILL.md'),
  ];
  for (const candidate of candidates) {
    if (existsSync(candidate)) {
      return readFileSync(candidate, 'utf8');
    }
  }
  return FALLBACK_SKILL_MD;
}

export function resolveSkillTargetPath(options: InstallSkillOptions): string {
  const isGlobal = options.global === true;
  const baseDir = isGlobal
    ? resolve(options.homeDir ?? homedir())
    : resolve(options.cwd ?? process.cwd());

  switch (options.agent) {
    case 'claude':
      return join(baseDir, '.claude', 'skills', 'diff-radar', 'SKILL.md');
    case 'codex':
      return join(baseDir, '.codex', 'skills', 'diff-radar', 'SKILL.md');
    case 'antigravity':
      return isGlobal
        ? join(baseDir, '.agents', 'skills', 'diff-radar', 'SKILL.md')
        : join(baseDir, '.agent', 'skills', 'diff-radar', 'SKILL.md');
    case 'cursor':
      return join(baseDir, '.cursor', 'skills', 'diff-radar', 'SKILL.md');
  }
}

export function installSkill(options: InstallSkillOptions): InstallSkillResult {
  const content = getSkillMarkdown();
  const installedPath = resolveSkillTargetPath(options);
  mkdirSync(dirname(installedPath), { recursive: true });
  writeFileSync(installedPath, content, 'utf8');
  return {
    agent: options.agent,
    installedPath,
    global: options.global === true,
  };
}
