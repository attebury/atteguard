import { execFileSync } from 'node:child_process';
import { assertGitRef } from '../command-safety/index.js';

const GIT_TIMEOUT_MS = 10_000;

function gitSafetyError(code, message, details = {}) {
  const error = new Error(message);
  error.code = code;
  error.details = details;
  return error;
}

function gitCommandFailure(args, error) {
  return gitSafetyError('git_command_failed', 'Git command failed', {
    git_command: args[0] ?? null,
    status: Number.isInteger(error?.status) ? error.status : null,
    signal: error?.signal ?? null,
  });
}

function safeGitExec(cwd, args, timeoutMs = GIT_TIMEOUT_MS) {
  try {
    return execFileSync('git', args, {
      cwd,
      encoding: 'utf8',
      timeout: timeoutMs,
      stdio: 'pipe',
    }).trim();
  } catch (error) {
    throw gitCommandFailure(args, error);
  }
}

// NUL-separated porcelain records can legitimately start with a space
// (an unstaged-only status column), so trimming would silently eat a
// leading byte of the first record -- this variant leaves output as-is.
function safeGitExecRaw(cwd, args, timeoutMs = GIT_TIMEOUT_MS) {
  try {
    return execFileSync('git', args, {
      cwd,
      encoding: 'utf8',
      timeout: timeoutMs,
      stdio: 'pipe',
    });
  } catch (error) {
    throw gitCommandFailure(args, error);
  }
}

export function gitRevParseSafe(cwd, ref) {
  assertGitRef(ref, 'ref');
  return safeGitExec(cwd, ['rev-parse', '--verify', ref]);
}

export function gitCurrentBranchSafe(cwd) {
  return safeGitExec(cwd, ['rev-parse', '--abbrev-ref', 'HEAD']);
}

export function gitAheadBehindSafe(cwd, base, head) {
  assertGitRef(base, 'base');
  assertGitRef(head, 'head');
  const out = safeGitExec(cwd, ['rev-list', '--left-right', '--count', `${base}...${head}`]);
  const [behind, ahead] = out.split(/\s+/).map(Number);
  if (!Number.isSafeInteger(behind) || !Number.isSafeInteger(ahead)) {
    return { ahead_by: null, behind_by: null };
  }
  return { ahead_by: ahead, behind_by: behind };
}

export function gitDiffNameOnlySafe(cwd, base, head) {
  assertGitRef(base, 'base');
  assertGitRef(head, 'head');
  const out = safeGitExec(cwd, ['diff', '--name-only', base, head]);
  if (!out) return [];
  return out.split('\n').filter(Boolean);
}

export function gitStatusPorcelainSafe(cwd) {
  try {
    const raw = safeGitExecRaw(cwd, ['status', '--porcelain=v1', '-z']);
    const tokens = raw.split('\0').filter((token) => token.length > 0);
    const paths = [];
    for (let i = 0; i < tokens.length; i += 1) {
      const record = tokens[i];
      const statusCode = record.slice(0, 2);
      paths.push(record.slice(2).trimStart());
      if (statusCode[0] === 'R' || statusCode[0] === 'C') {
        // Renames/copies carry a second NUL-terminated field for the
        // origin path -- consume it so it isn't parsed as its own entry.
        i += 1;
      }
    }
    return { available: true, dirty: paths.length > 0, changed_count: paths.length, paths };
  } catch (error) {
    return { available: false, dirty: null, changed_count: null, paths: null, error_code: error?.code ?? 'git_command_failed' };
  }
}

export function gitStatusPorcelainStrict(cwd) {
  const raw = safeGitExecRaw(cwd, ['status', '--porcelain=v1', '-z']);
  const tokens = raw.split('\0').filter((token) => token.length > 0);
  const paths = [];
  for (let i = 0; i < tokens.length; i += 1) {
    const record = tokens[i];
    const statusCode = record.slice(0, 2);
    paths.push(record.slice(2).trimStart());
    if (statusCode[0] === 'R' || statusCode[0] === 'C') {
      i += 1;
    }
  }
  return { available: true, dirty: paths.length > 0, changed_count: paths.length, paths };
}

export function assertCleanWorktree(cwd) {
  try {
    const status = safeGitExec(cwd, ['status', '--porcelain']);
    if (status.length > 0) {
      const error = new Error('Worktree is not clean (uncommitted or untracked changes present)');
      error.code = 'dirty_worktree';
      throw error;
    }
    return true;
  } catch (error) {
    if (error.code === 'dirty_worktree') throw error;
    const failure = new Error('Could not verify worktree status');
    failure.code = 'worktree_status_failed';
    throw failure;
  }
}

/**
 * Executes a callback while asserting worktree cleanliness BOTH before and after execution
 * to mitigate TOCTOU race windows between pre-check and post-action verification.
 * Supports both synchronous and asynchronous callbacks.
 */
export function verifyCleanWorktreeState(cwd, fn) {
  assertCleanWorktree(cwd);
  const result = fn();
  if (result && typeof result.then === 'function') {
    return result.then((res) => {
      assertCleanWorktree(cwd);
      return res;
    });
  }
  assertCleanWorktree(cwd);
  return result;
}
