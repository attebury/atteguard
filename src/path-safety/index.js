import fs from "node:fs";
import path from "node:path";

/**
 * Lexical containment check: is childPath inside parentPath?
 * Does not resolve symlinks — callers that need to be resistant to a
 * symlinked childPath or parentPath must canonicalize both first (see
 * resolveContainedPath below, which does exactly that in two phases).
 */
export function normalizeDriveLetter(p, platform = process.platform) {
  if (platform === "win32" && typeof p === "string" && /^[a-zA-Z]:/.test(p)) {
    return p[0].toLowerCase() + p.slice(1);
  }
  return p;
}

export function isPathInside(childPath, parentPath) {
  const resolvedParent = normalizeDriveLetter(path.resolve(parentPath));
  const resolvedChild = normalizeDriveLetter(path.resolve(childPath));
  const relative = path.relative(resolvedParent, resolvedChild);
  return relative === "" || (!relative.startsWith("..") && !path.isAbsolute(relative));
}

function safetyError(reason, message) {
  const error = new Error(message);
  error.code = "unsafe_destination_path";
  error.reason = reason;
  return error;
}

function canonicalDirectory(directoryPath, reasonPrefix) {
  const resolved = path.resolve(directoryPath);
  let stat;
  try {
    stat = fs.lstatSync(resolved);
  } catch {
    throw safetyError(`${reasonPrefix}_missing`, `${reasonPrefix} must resolve to an existing directory`);
  }
  if (!stat.isDirectory() && !stat.isSymbolicLink()) {
    throw safetyError(`${reasonPrefix}_not_directory`, `${reasonPrefix} must resolve to a directory`);
  }
  let real;
  try {
    real = fs.realpathSync(resolved);
    if (!fs.statSync(real).isDirectory()) {
      throw safetyError(`${reasonPrefix}_not_directory`, `${reasonPrefix} must resolve to a directory`);
    }
  } catch (error) {
    if (error?.code === "unsafe_destination_path") {
      throw error;
    }
    throw safetyError(`${reasonPrefix}_unreadable`, `${reasonPrefix} could not be canonicalized`);
  }
  return real;
}

function canonicalFile(filePath, reasonPrefix) {
  const resolved = path.resolve(filePath);
  let stat;
  try {
    stat = fs.lstatSync(resolved);
  } catch {
    throw safetyError(`${reasonPrefix}_missing`, `${reasonPrefix} must resolve to an existing file`);
  }
  if (stat.isSymbolicLink()) {
    throw safetyError(`${reasonPrefix}_symlink_rejected`, `${reasonPrefix} must not be a symlink`);
  }
  if (!stat.isFile()) {
    throw safetyError(`${reasonPrefix}_not_file`, `${reasonPrefix} must resolve to a file`);
  }
  let real;
  try {
    real = fs.realpathSync(resolved);
    if (!fs.statSync(real).isFile()) {
      throw safetyError(`${reasonPrefix}_not_file`, `${reasonPrefix} must resolve to a file`);
    }
  } catch (error) {
    if (error?.code === "unsafe_destination_path") {
      throw error;
    }
    throw safetyError(`${reasonPrefix}_unreadable`, `${reasonPrefix} could not be canonicalized`);
  }
  return real;
}

export function resolveCanonicalRoot(root) {
  return canonicalDirectory(root, "root");
}

/**
 * Symlink-escape-resistant containment check for a candidate path against
 * a trusted root.
 *
 * The check runs in two phases and both matter: a lexical isPathInside
 * check against `root` BEFORE resolving symlinks (catches the plain "../"
 * case cheaply), then a second isPathInside check AFTER canonicalizing
 * both the candidate and the root, comparing the candidate's real path
 * against the ROOT's real path — not against the candidate's own real
 * path. Checking a canonicalized path for containment within itself is
 * always trivially true, which is what makes that shortcut unsafe: a
 * symlink inside root (e.g. `root/decoy -> /somewhere/else`) passes the
 * lexical check and then can slip through the canonical check too if the
 * canonical check reuses the candidate's own resolved location as the
 * boundary instead of the root's.
 */
export function resolveContainedPath({
  name,
  candidatePath,
  root,
  canonicalRoot
}) {
  const resolvedCandidate = path.resolve(candidatePath);
  if (!isPathInside(resolvedCandidate, root)) {
    throw safetyError("path_lexical_escape", `Path for '${name}' escapes the parent root`);
  }
  const trustedRealRoot = resolveCanonicalRoot(root);
  if (canonicalRoot && !isPathInside(canonicalRoot, trustedRealRoot)) {
    throw safetyError("path_lexical_escape", `Canonical root for '${name}' escapes the parent root`);
  }
  const realRoot = canonicalRoot ?? trustedRealRoot;
  const realCandidate = canonicalDirectory(resolvedCandidate, "candidate_path");
  if (!isPathInside(realCandidate, realRoot)) {
    throw safetyError("path_symlink_escape", `Path for '${name}' escapes the canonical parent root`);
  }
  return {
    lexical_path: resolvedCandidate,
    canonical_path: realCandidate
  };
}

export function resolveContainedFilePath({
  name,
  candidatePath,
  root,
  canonicalRoot
}) {
  const resolvedCandidate = path.resolve(candidatePath);
  if (!isPathInside(resolvedCandidate, root)) {
    throw safetyError("path_lexical_escape", `Path for '${name}' escapes the parent root`);
  }
  const trustedRealRoot = resolveCanonicalRoot(root);
  if (canonicalRoot && !isPathInside(canonicalRoot, trustedRealRoot)) {
    throw safetyError("path_lexical_escape", `Canonical root for '${name}' escapes the parent root`);
  }
  const realRoot = canonicalRoot ?? trustedRealRoot;
  const realCandidate = canonicalFile(resolvedCandidate, "candidate_path");
  if (!isPathInside(realCandidate, realRoot)) {
    throw safetyError("path_symlink_escape", `Path for '${name}' escapes the canonical parent root`);
  }
  return {
    lexical_path: resolvedCandidate,
    canonical_path: realCandidate
  };
}
