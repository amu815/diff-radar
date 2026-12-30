import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { parseUnifiedDiff } from '../parser/unified.js';

describe('parseUnifiedDiff', () => {
  it('returns empty array for empty or whitespace-only diffs', () => {
    assert.deepEqual(parseUnifiedDiff(''), []);
    assert.deepEqual(parseUnifiedDiff('   \n\r\n  '), []);
  });

  it('parses new, modified, deleted, renamed, and binary files in a multi-file patch', () => {
    const patch = [
      'diff --git a/src/new-file.ts b/src/new-file.ts',
      'new file mode 100644',
      'index 0000000..1111111',
      '--- /dev/null',
      '+++ b/src/new-file.ts',
      '@@ -0,0 +1,2 @@',
      '+export const a = 1;',
      '+export const b = 2;',
      '\\ No newline at end of file',
      'diff --git a/src/old.ts b/src/old.ts',
      'deleted file mode 100644',
      'index 2222222..0000000',
      '--- a/src/old.ts',
      '+++ /dev/null',
      '@@ -1,2 +0,0 @@',
      '-const dead = true;',
      '-export default dead;',
      'diff --git a/src/before.ts b/src/after.ts',
      'similarity index 88%',
      'rename from src/before.ts',
      'rename to src/after.ts',
      'index 3333333..4444444 100644',
      '--- a/src/before.ts',
      '+++ b/src/after.ts',
      '@@ -10,3 +10,4 @@ function demo() {',
      '   const keep = 1;',
      '-  return keep;',
      '+  const next = keep + 1;',
      '+  return next;',
      ' }',
      'diff --git a/assets/logo.png b/assets/logo.png',
      'new file mode 100644',
      'index 0000000..5555555',
      'Binary files /dev/null and b/assets/logo.png differ',
    ].join('\n');

    const files = parseUnifiedDiff(patch);
    assert.equal(files.length, 4);

    const added = files[0];
    assert.ok(added);
    assert.equal(added.path, 'src/new-file.ts');
    assert.equal(added.status, 'added');
    assert.equal(added.additions, 2);
    assert.equal(added.deletions, 0);
    assert.equal(added.hunks[0]?.lines.length, 2);
    assert.equal(added.hunks[0]?.lines[0]?.newLine, 1);
    assert.equal(added.hunks[0]?.lines[1]?.newLine, 2);

    const deleted = files[1];
    assert.ok(deleted);
    assert.equal(deleted.path, 'src/old.ts');
    assert.equal(deleted.status, 'deleted');
    assert.equal(deleted.additions, 0);
    assert.equal(deleted.deletions, 2);
    assert.equal(deleted.hunks[0]?.lines[0]?.oldLine, 1);
    assert.equal(deleted.hunks[0]?.lines[1]?.oldLine, 2);

    const renamed = files[2];
    assert.ok(renamed);
    assert.equal(renamed.path, 'src/after.ts');
    assert.equal(renamed.oldPath, 'src/before.ts');
    assert.equal(renamed.status, 'renamed');
    assert.equal(renamed.additions, 2);
    assert.equal(renamed.deletions, 1);
    const hunkLines = renamed.hunks[0]?.lines ?? [];
    assert.deepEqual(
      hunkLines.map((l) => ({ type: l.type, oldLine: l.oldLine, newLine: l.newLine })),
      [
        { type: 'context', oldLine: 10, newLine: 10 },
        { type: 'del', oldLine: 11, newLine: undefined },
        { type: 'add', oldLine: undefined, newLine: 11 },
        { type: 'add', oldLine: undefined, newLine: 12 },
        { type: 'context', oldLine: 12, newLine: 13 },
      ]
    );

    const binary = files[3];
    assert.ok(binary);
    assert.equal(binary.path, 'assets/logo.png');
    assert.equal(binary.status, 'added');
    assert.equal(binary.isBinary, true);
  });

  it('handles quoted paths with spaces and deleted SQL comments starting with -- inside hunks', () => {
    const patch = [
      'diff --git "a/dir with spaces/schema.sql" "b/dir with spaces/schema.sql"',
      'index 1111111..2222222 100644',
      '--- "a/dir with spaces/schema.sql"',
      '+++ "b/dir with spaces/schema.sql"',
      '@@ -1,3 +1,3 @@',
      '--- old SQL comment that starts with two dashes',
      '+-- new SQL comment that starts with two dashes',
      ' SELECT 1;',
      ' SELECT 2;',
    ].join('\r\n');

    const files = parseUnifiedDiff(patch);
    assert.equal(files.length, 1);
    assert.equal(files[0]?.path, 'dir with spaces/schema.sql');
    assert.equal(files[0]?.additions, 1);
    assert.equal(files[0]?.deletions, 1);
    assert.equal(files[0]?.hunks[0]?.lines[0]?.type, 'del');
    assert.equal(files[0]?.hunks[0]?.lines[0]?.content, '-- old SQL comment that starts with two dashes');
    assert.equal(files[0]?.hunks[0]?.lines[1]?.type, 'add');
    assert.equal(files[0]?.hunks[0]?.lines[1]?.content, '-- new SQL comment that starts with two dashes');
  });

  it('parses plain GNU unified diffs without diff --git headers', () => {
    const patch = [
      '--- a/pkg/alpha.py\t2026-12-30 10:00:00',
      '+++ b/pkg/alpha.py\t2026-12-30 10:01:00',
      '@@ -1 +1,2 @@',
      ' x = 1',
      '+y = 2',
      '--- a/pkg/beta.py\t2026-12-30 10:00:00',
      '+++ b/pkg/beta.py\t2026-12-30 10:01:00',
      '@@ -1,2 +1 @@',
      ' a = 1',
      '-b = 2',
    ].join('\n');

    const files = parseUnifiedDiff(patch);
    assert.equal(files.length, 2);
    assert.equal(files[0]?.path, 'pkg/alpha.py');
    assert.equal(files[0]?.additions, 1);
    assert.equal(files[1]?.path, 'pkg/beta.py');
    assert.equal(files[1]?.deletions, 1);
  });
});
