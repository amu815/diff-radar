import type { DiffFile, DiffFileStatus, DiffHunk } from '../types.js';

function unquoteGitPath(raw: string): string {
  const trimmed = raw.trim();
  if (trimmed.length >= 2 && trimmed.startsWith('"') && trimmed.endsWith('"')) {
    const inner = trimmed.slice(1, -1);
    let out = '';
    for (let i = 0; i < inner.length; i++) {
      const ch = inner[i];
      if (ch === '\\' && i + 1 < inner.length) {
        const next = inner[i + 1];
        if (next === '"' || next === '\\') {
          out += next;
          i++;
          continue;
        }
        if (next === 't') {
          out += '\t';
          i++;
          continue;
        }
        if (next === 'n') {
          out += '\n';
          i++;
          continue;
        }
        if (next !== undefined && next >= '0' && next <= '7') {
          const oct = inner.slice(i + 1, i + 4);
          if (/^[0-7]{3}$/.test(oct)) {
            const bytes: number[] = [parseInt(oct, 8)];
            i += 3;
            while (
              i + 4 < inner.length &&
              inner[i + 1] === '\\' &&
              /^[0-7]{3}$/.test(inner.slice(i + 2, i + 5))
            ) {
              bytes.push(parseInt(inner.slice(i + 2, i + 5), 8));
              i += 4;
            }
            out += Buffer.from(bytes).toString('utf8');
            continue;
          }
        }
      }
      if (ch !== undefined) {
        out += ch;
      }
    }
    return out;
  }
  const tabIdx = trimmed.indexOf('\t');
  return tabIdx >= 0 ? trimmed.slice(0, tabIdx) : trimmed;
}

function stripABPrefix(rawPath: string, expectedPrefix: 'a/' | 'b/'): string {
  const unquoted = unquoteGitPath(rawPath);
  if (unquoted === '/dev/null') {
    return '/dev/null';
  }
  if (unquoted.startsWith(expectedPrefix)) {
    return unquoted.slice(2);
  }
  if (unquoted.startsWith('a/') || unquoted.startsWith('b/')) {
    return unquoted.slice(2);
  }
  return unquoted;
}

function parseDiffGitLine(line: string): { oldPath: string; newPath: string } | null {
  if (!line.startsWith('diff --git ')) {
    return null;
  }
  const rest = line.slice('diff --git '.length).trim();
  if (rest.startsWith('"')) {
    let i = 1;
    while (i < rest.length) {
      if (rest[i] === '\\') {
        i += 2;
        continue;
      }
      if (rest[i] === '"') {
        break;
      }
      i++;
    }
    if (i < rest.length) {
      const firstRaw = rest.slice(0, i + 1);
      const secondRaw = rest.slice(i + 1).trim();
      return {
        oldPath: stripABPrefix(firstRaw, 'a/'),
        newPath: stripABPrefix(secondRaw, 'b/'),
      };
    }
  }

  const bMarker = rest.indexOf(' b/');
  if (bMarker > 0) {
    const firstRaw = rest.slice(0, bMarker);
    const secondRaw = rest.slice(bMarker + 1);
    return {
      oldPath: stripABPrefix(firstRaw, 'a/'),
      newPath: stripABPrefix(secondRaw, 'b/'),
    };
  }

  const bQuoteMarker = rest.indexOf(' "b/');
  if (bQuoteMarker > 0) {
    const firstRaw = rest.slice(0, bQuoteMarker);
    const secondRaw = rest.slice(bQuoteMarker + 1);
    return {
      oldPath: stripABPrefix(firstRaw, 'a/'),
      newPath: stripABPrefix(secondRaw, 'b/'),
    };
  }

  const spaceIdx = rest.indexOf(' ');
  if (spaceIdx > 0) {
    return {
      oldPath: stripABPrefix(rest.slice(0, spaceIdx), 'a/'),
      newPath: stripABPrefix(rest.slice(spaceIdx + 1), 'b/'),
    };
  }
  return null;
}

const HUNK_HEADER_RE = /^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@(.*)$/;
const BINARY_DIFFER_RE = /^Binary files (.+) and (.+) differ$/;

export function parseUnifiedDiff(rawDiff: string): DiffFile[] {
  if (!rawDiff || rawDiff.trim().length === 0) {
    return [];
  }

  const normalized = rawDiff.replace(/\r\n/g, '\n');
  const lines = normalized.split('\n');
  const files: DiffFile[] = [];

  const state: {
    currentFile: DiffFile | null;
    currentHunk: DiffHunk | null;
  } = {
    currentFile: null,
    currentHunk: null,
  };
  let oldCursor = 0;
  let newCursor = 0;
  let consumedOld = 0;
  let consumedNew = 0;

  const isInsideUnfinishedHunk = (): boolean => {
    if (!state.currentHunk) {
      return false;
    }
    return consumedOld < state.currentHunk.oldCount || consumedNew < state.currentHunk.newCount;
  };

  const finalizeCurrentFile = (): void => {
    const file = state.currentFile;
    if (!file) {
      return;
    }
    if (
      file.status === 'modified' &&
      file.oldPath !== undefined &&
      file.oldPath !== file.path
    ) {
      file.status = 'renamed';
    }
    if (file.oldPath === file.path) {
      delete file.oldPath;
    }
    files.push(file);
    state.currentFile = null;
    state.currentHunk = null;
  };

  const startNewFile = (path: string, oldPath?: string, status: DiffFileStatus = 'modified'): DiffFile => {
    finalizeCurrentFile();
    const file: DiffFile = {
      path,
      status,
      isBinary: false,
      additions: 0,
      deletions: 0,
      hunks: [],
    };
    if (oldPath !== undefined && oldPath !== path) {
      file.oldPath = oldPath;
    }
    state.currentFile = file;
    state.currentHunk = null;
    return file;
  };

  for (let idx = 0; idx < lines.length; idx++) {
    const line = lines[idx];
    if (line === undefined) {
      continue;
    }

    if (line.startsWith('diff --git ')) {
      const parsed = parseDiffGitLine(line);
      if (parsed) {
        startNewFile(parsed.newPath, parsed.oldPath, 'modified');
      } else {
        startNewFile('unknown', undefined, 'modified');
      }
      continue;
    }

    if (isInsideUnfinishedHunk() && state.currentFile && state.currentHunk) {
      if (line.startsWith('+')) {
        state.currentHunk.lines.push({
          type: 'add',
          newLine: newCursor++,
          content: line.slice(1),
        });
        consumedNew++;
        state.currentFile.additions++;
        continue;
      }
      if (line.startsWith('-')) {
        state.currentHunk.lines.push({
          type: 'del',
          oldLine: oldCursor++,
          content: line.slice(1),
        });
        consumedOld++;
        state.currentFile.deletions++;
        continue;
      }
      if (line.startsWith(' ')) {
        state.currentHunk.lines.push({
          type: 'context',
          oldLine: oldCursor++,
          newLine: newCursor++,
          content: line.slice(1),
        });
        consumedOld++;
        consumedNew++;
        continue;
      }
      if (line.startsWith('\\')) {
        // "\ No newline at end of file"
        continue;
      }
      if (line === '' && consumedOld < state.currentHunk.oldCount && consumedNew < state.currentHunk.newCount) {
        state.currentHunk.lines.push({
          type: 'context',
          oldLine: oldCursor++,
          newLine: newCursor++,
          content: '',
        });
        consumedOld++;
        consumedNew++;
        continue;
      }
    }

    // Outside an unfinished hunk (or hunk counts satisfied)
    if (line.startsWith('\\')) {
      continue;
    }

    const hunkMatch = HUNK_HEADER_RE.exec(line);
    if (hunkMatch) {
      const activeFile = state.currentFile ?? startNewFile('unknown', undefined, 'modified');
      const oldStart = parseInt(hunkMatch[1] ?? '0', 10);
      const oldCount = hunkMatch[2] !== undefined ? parseInt(hunkMatch[2], 10) : 1;
      const newStart = parseInt(hunkMatch[3] ?? '0', 10);
      const newCount = hunkMatch[4] !== undefined ? parseInt(hunkMatch[4], 10) : 1;
      const hunk: DiffHunk = {
        header: line,
        oldStart,
        oldCount,
        newStart,
        newCount,
        lines: [],
      };
      state.currentHunk = hunk;
      oldCursor = oldStart;
      newCursor = newStart;
      consumedOld = 0;
      consumedNew = 0;
      activeFile.hunks.push(hunk);
      continue;
    }

    if (line.startsWith('new file mode ')) {
      if (state.currentFile) {
        state.currentFile.status = 'added';
      }
      continue;
    }

    if (line.startsWith('deleted file mode ')) {
      if (state.currentFile) {
        state.currentFile.status = 'deleted';
      }
      continue;
    }

    if (line.startsWith('rename from ')) {
      if (state.currentFile) {
        state.currentFile.oldPath = unquoteGitPath(line.slice('rename from '.length));
        state.currentFile.status = 'renamed';
      }
      continue;
    }

    if (line.startsWith('rename to ')) {
      if (state.currentFile) {
        state.currentFile.path = unquoteGitPath(line.slice('rename to '.length));
        state.currentFile.status = 'renamed';
      }
      continue;
    }

    if (line.startsWith('GIT binary patch')) {
      if (state.currentFile) {
        state.currentFile.isBinary = true;
      }
      continue;
    }

    const binMatch = BINARY_DIFFER_RE.exec(line);
    if (binMatch) {
      const rawA = binMatch[1] ?? '';
      const rawB = binMatch[2] ?? '';
      const pathA = stripABPrefix(rawA, 'a/');
      const pathB = stripABPrefix(rawB, 'b/');
      const resolvedPath = pathB === '/dev/null' ? pathA : pathB;
      const binStatus: DiffFileStatus =
        pathA === '/dev/null' ? 'added' : pathB === '/dev/null' ? 'deleted' : 'modified';
      const activeFile = state.currentFile ?? startNewFile(resolvedPath, undefined, binStatus);
      activeFile.isBinary = true;
      if (pathA === '/dev/null') {
        activeFile.status = 'added';
        activeFile.path = pathB;
      } else if (pathB === '/dev/null') {
        activeFile.status = 'deleted';
        activeFile.path = pathA;
      }
      continue;
    }

    if (line.startsWith('--- ')) {
      const oldRaw = line.slice(4);
      const parsedOld = stripABPrefix(oldRaw, 'a/');
      // If currentFile already has hunks, this `--- ` starts a plain (non-git) unified diff file entry
      if (!state.currentFile || state.currentFile.hunks.length > 0) {
        const nextLine = lines[idx + 1];
        const nextNew =
          nextLine !== undefined && nextLine.startsWith('+++ ')
            ? stripABPrefix(nextLine.slice(4), 'b/')
            : parsedOld;
        const primaryPath = nextNew === '/dev/null' ? parsedOld : nextNew;
        const status: DiffFileStatus =
          parsedOld === '/dev/null' ? 'added' : nextNew === '/dev/null' ? 'deleted' : 'modified';
        startNewFile(primaryPath, parsedOld !== '/dev/null' ? parsedOld : undefined, status);
      } else {
        if (parsedOld === '/dev/null') {
          state.currentFile.status = 'added';
        } else if (state.currentFile.status !== 'renamed') {
          state.currentFile.oldPath = parsedOld;
        }
      }
      continue;
    }

    if (line.startsWith('+++ ')) {
      const newRaw = line.slice(4);
      const parsedNew = stripABPrefix(newRaw, 'b/');
      const activeFile =
        state.currentFile ?? startNewFile(parsedNew === '/dev/null' ? 'unknown' : parsedNew);
      if (parsedNew === '/dev/null') {
        activeFile.status = 'deleted';
        if (activeFile.oldPath && activeFile.oldPath !== '/dev/null') {
          activeFile.path = activeFile.oldPath;
        }
      } else {
        activeFile.path = parsedNew;
      }
      continue;
    }

    // Fallback for slightly miscounted manual patches with extra +/- lines after declared hunk counts
    if (state.currentFile && state.currentHunk) {
      if (line.startsWith('+') && !line.startsWith('+++ ')) {
        state.currentHunk.lines.push({
          type: 'add',
          newLine: newCursor++,
          content: line.slice(1),
        });
        state.currentFile.additions++;
        continue;
      }
      if (line.startsWith('-') && !line.startsWith('--- ')) {
        state.currentHunk.lines.push({
          type: 'del',
          oldLine: oldCursor++,
          content: line.slice(1),
        });
        state.currentFile.deletions++;
        continue;
      }
    }
  }

  finalizeCurrentFile();
  return files;
}
