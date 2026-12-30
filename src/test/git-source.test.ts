import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, it } from 'node:test';
import { collectGitDiff, validateGitRef } from '../git/source.js';

function git(cwd: string, args: string[]): string {
  return execFileSync('git', args, { cwd, encoding: 'utf8', shell: false });
}

describe('Safe Git Diff Collector (src/git/source.ts)', () => {
  it('blocks git option-injection refs starting with "-" or containing control characters', () => {
    assert.throws(() => validateGitRef('--exec=id'), /starting with "-"/);
    assert.throws(() => validateGitRef('-n'), /starting with "-"/);
    assert.throws(() => validateGitRef('--output=/tmp/leak'), /starting with "-"/);
    assert.throws(() => validateGitRef('main..--open-files-in-pager'), /must not start with "-"/);
    assert.throws(() => validateGitRef('HEAD\x00evil'), /control characters/);
    assert.throws(() => validateGitRef('   '), /must not be empty/);

    // Valid refs pass
    assert.doesNotThrow(() => validateGitRef('main..HEAD'));
    assert.doesNotThrow(() => validateGitRef('origin/main...HEAD'));
    assert.doesNotThrow(() => validateGitRef('HEAD~3..HEAD'));
    assert.doesNotThrow(() => validateGitRef('feat/risk-radar-v1'));
  });

  it('handles non-git directories gracefully with an actionable error message', () => {
    const nonGitDir = mkdtempSync(join(tmpdir(), 'diff-radar-nongit-'));
    try {
      assert.throws(
        () => collectGitDiff({ cwd: nonGitDir }),
        /not a Git repository/i
      );
      // Flag injection is still rejected immediately even in a non-git dir
      assert.throws(
        () => collectGitDiff({ cwd: nonGitDir, range: '--output=bad' }),
        /starting with "-"/
      );
    } finally {
      rmSync(nonGitDir, { recursive: true, force: true });
    }
  });

  it('collects staged, range, single-SHA, uncommitted auto-mode, and fallback HEAD~1..HEAD diffs in a real temp repo', () => {
    const repoDir = mkdtempSync(join(tmpdir(), 'diff-radar-repo-'));
    try {
      git(repoDir, ['init', '-b', 'main']);
      git(repoDir, ['config', 'user.name', 'amu815']);
      git(repoDir, ['config', 'user.email', 'amu815@users.noreply.github.com']);

      writeFileSync(join(repoDir, 'app.ts'), 'export const v = 1;\n', 'utf8');
      git(repoDir, ['add', 'app.ts']);
      git(repoDir, ['commit', '-m', 'init']);

      // Second commit
      writeFileSync(join(repoDir, 'app.ts'), 'export const v = 2;\n', 'utf8');
      git(repoDir, ['add', 'app.ts']);
      git(repoDir, ['commit', '-m', 'bump v to 2']);
      const secondSha = git(repoDir, ['rev-parse', 'HEAD']).trim();

      // 1. Clean working tree auto-mode falls back to HEAD~1..HEAD
      const autoFallback = collectGitDiff({ cwd: repoDir });
      assert.match(autoFallback.sourceLabel, /HEAD~1\.\.HEAD/);
      assert.match(autoFallback.rawDiff, /\+export const v = 2;/);

      // 2. Explicit range HEAD~1..HEAD
      const explicitRange = collectGitDiff({ cwd: repoDir, range: 'HEAD~1..HEAD' });
      assert.match(explicitRange.rawDiff, /-export const v = 1;/);
      assert.match(explicitRange.rawDiff, /\+export const v = 2;/);

      // 3. Single commit SHA
      const singleCommit = collectGitDiff({ cwd: repoDir, range: secondSha });
      assert.match(singleCommit.sourceLabel, /git commit/);
      assert.match(singleCommit.rawDiff, /\+export const v = 2;/);

      // 4. Staged diff
      writeFileSync(join(repoDir, 'app.ts'), 'export const v = 3;\n', 'utf8');
      git(repoDir, ['add', 'app.ts']);
      const staged = collectGitDiff({ cwd: repoDir, staged: true });
      assert.equal(staged.sourceLabel, 'git diff --staged');
      assert.match(staged.rawDiff, /\+export const v = 3;/);

      // 5. Dirty working tree + staged in auto-mode
      writeFileSync(join(repoDir, 'extra.ts'), 'export const extra = true;\n', 'utf8');
      git(repoDir, ['add', 'extra.ts']);
      const dirtyAuto = collectGitDiff({ cwd: repoDir });
      assert.match(dirtyAuto.sourceLabel, /uncommitted changes/);
      assert.match(dirtyAuto.rawDiff, /\+export const v = 3;/);
      assert.match(dirtyAuto.rawDiff, /\+export const extra = true;/);
    } finally {
      rmSync(repoDir, { recursive: true, force: true });
    }
  });
});
