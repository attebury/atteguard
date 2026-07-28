import pathModule from "node:path";
import { resolveCanonicalRoot, resolveContainedPath } from "../path-safety/index.js";

const SAFE_ID_PATTERN = /^[a-z][a-z0-9_.:-]{1,119}$/;
const SHELL_META_PATTERN = /(?:[;&|<>`$]|\r|\n|\$\(|\|\||&&)/;
const DEFAULT_TIMEOUT_MS = 5000;
const MAX_TIMEOUT_MS = 30000;

export function issue(code, path, message) {
  return { code, path, message };
}

export function isPlainObject(value) {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}

export function safeIdentifier(value) {
  if (typeof value !== "string" && typeof value !== "number" && typeof value !== "boolean") return null;
  const text = String(value).trim();
  if (!text) return null;
  const normalized = text
    .replace(/([a-z0-9])([A-Z])/g, "$1_$2")
    .replace(/[^A-Za-z0-9_.:-]+/g, "_")
    .replace(/^_+|_+$/g, "")
    .toLowerCase();
  return SAFE_ID_PATTERN.test(normalized) ? normalized : null;
}

export function normalizeTimeout(value) {
  if (value === undefined || value === null) return DEFAULT_TIMEOUT_MS;
  if (!Number.isSafeInteger(value) || value <= 0) return null;
  return Math.min(value, MAX_TIMEOUT_MS);
}

export function containsShellSyntax(value) {
  return typeof value === "string" && SHELL_META_PATTERN.test(value);
}

/**
 * Allowlist of environment variable NAMES a subprocess is permitted to
 * inherit. Everything else is dropped rather than passed through, so a
 * spawned command can't pick up ambient credentials it wasn't explicitly
 * granted.
 */
export function safeEnv(env = process.env, allowedNames = ["HOME", "TMPDIR"]) {
  return Object.fromEntries(allowedNames.flatMap((key) => {
    if (typeof env[key] !== "string") return [];
    return [[key, env[key]]];
  }));
}

// --- Argv-template allowlisting -------------------------------------------

const INTEGER_PATTERN = /^[1-9][0-9]{0,8}$/;

export function integerArg() {
  return { kind: "integer" };
}

export function identifierArg() {
  return { kind: "identifier" };
}

export function defineAllowlistedCommand(source, commandId, argv) {
  return Object.freeze({ source, command_id: commandId, argv });
}

export function matchArgvTemplate(argv, template, path = "$.argv") {
  const errors = [];
  if (argv.length !== template.length) {
    return [issue("argv_not_allowlisted", path, "argv does not match the allowlisted command shape.")];
  }
  argv.forEach((arg, index) => {
    const expected = template[index];
    if (typeof expected === "string") {
      if (arg !== expected) {
        errors.push(issue("argv_not_allowlisted", `${path}[${index}]`, "argv does not match the allowlisted command shape."));
      }
      return;
    }
    if (expected.kind === "integer" && !INTEGER_PATTERN.test(arg)) {
      errors.push(issue("argv_arg_invalid", `${path}[${index}]`, "Numeric arguments must be positive decimal integers."));
    }
    if (expected.kind === "identifier" && !SAFE_ID_PATTERN.test(arg)) {
      errors.push(issue("argv_arg_invalid", `${path}[${index}]`, "Identifier arguments must be bounded safe identifiers."));
    }
  });
  return errors;
}

const DEFAULT_FORBIDDEN_COMMAND_KEYS = new Set([
  "api_endpoint",
  "api_path",
  "curl",
  "endpoint",
  "http_method",
  "provider_internal",
  "provider_module",
  "raw_api"
]);

const DEFAULT_ALLOWED_AUTHORITIES = new Set(["facts_only", "evidence_only", "read_only"]);

function validateCommandCwd(command, { root = process.cwd(), canonicalRoot = null, path = "$", errors }) {
  const rawCwd = command.cwd ?? ".";
  if (typeof rawCwd !== "string" || rawCwd.length === 0) {
    errors.push(issue("cwd_invalid", `${path}.cwd`, "Command cwd must be a non-empty string."));
    return null;
  }
  if (containsShellSyntax(rawCwd)) {
    errors.push(issue("cwd_invalid", `${path}.cwd`, "Command cwd must not contain shell metacharacters."));
    return null;
  }
  try {
    const trustedRoot = pathModule.resolve(root);
    const trustedCanonicalRoot = canonicalRoot ?? resolveCanonicalRoot(trustedRoot);
    return resolveContainedPath({
      name: "cwd",
      candidatePath: pathModule.resolve(trustedRoot, rawCwd),
      root: trustedRoot,
      canonicalRoot: trustedCanonicalRoot
    }).canonical_path;
  } catch {
    errors.push(issue("cwd_not_allowed", `${path}.cwd`, "Command cwd must resolve inside the trusted root."));
    return null;
  }
}

export function validateAllowlistedCommand(command, {
  definitions = {},
  forbiddenKeys = DEFAULT_FORBIDDEN_COMMAND_KEYS,
  allowedAuthorities = DEFAULT_ALLOWED_AUTHORITIES,
  extraValidator = null,
  root = process.cwd(),
  canonicalRoot = null,
  path = "$"
} = {}) {
  const errors = [];
  const warnings = [];

  if (typeof command === "string") {
    return {
      ok: false,
      errors: [issue("raw_command_not_allowed", path, "Commands must be structured objects with argv arrays, not raw command strings.")],
      warnings
    };
  }
  if (!isPlainObject(command)) {
    return {
      ok: false,
      errors: [issue("command_not_object", path, "Command entries must be JSON objects.")],
      warnings
    };
  }

  const id = safeIdentifier(command.id) || null;
  const source = safeIdentifier(command.source);
  const commandId = safeIdentifier(command.command_id);
  const key = `${source}.${commandId}`;
  const definition = definitions[key];

  for (const forbiddenKey of forbiddenKeys) {
    if (Object.hasOwn(command, forbiddenKey)) {
      errors.push(issue("provider_boundary_not_allowed", `${path}.${forbiddenKey}`, "Commands must not carry raw provider/API fields."));
    }
  }

  if (!source || !commandId || !definition) {
    errors.push(issue("command_not_allowlisted", path, "Command is not in the configured read-only allowlist."));
  }

  if (!Array.isArray(command.argv)) {
    errors.push(issue("argv_array_required", `${path}.argv`, "Command argv must be an array."));
  } else {
    for (const [argIndex, arg] of command.argv.entries()) {
      if (typeof arg !== "string") {
        errors.push(issue("argv_string_required", `${path}.argv[${argIndex}]`, "Argv entries must be strings."));
      } else if (containsShellSyntax(arg)) {
        errors.push(issue("shell_syntax_not_allowed", `${path}.argv[${argIndex}]`, "Argv entries must not contain shell metacharacters."));
      }
    }
    if (typeof command.argv[0] === "string" && !pathModule.isAbsolute(command.argv[0])) {
      errors.push(issue("executable_not_absolute", `${path}.argv[0]`, "Allowlisted command executables must be absolute paths."));
    }
  }

  if (command.env || command.environment) {
    errors.push(issue("env_not_allowed", `${path}.env`, "Commands must not carry environment variables."));
  }

  if (command.mutates !== false) {
    errors.push(issue("mutation_not_allowed", `${path}.mutates`, "Commands must explicitly declare mutates: false."));
  }

  const authority = safeIdentifier(command.authority);
  if (!authority) {
    errors.push(issue("authority_missing", `${path}.authority`, "Commands must explicitly declare a read-only authority."));
  } else if (!allowedAuthorities.has(authority)) {
    errors.push(issue("authority_not_allowed", `${path}.authority`, "Command authority is not in the allowed set."));
  }

  const timeoutMs = normalizeTimeout(command.timeout_ms);
  if (!timeoutMs) {
    errors.push(issue("timeout_invalid", `${path}.timeout_ms`, "Command timeout must be a positive integer."));
  }
  const cwd = validateCommandCwd(command, { root, canonicalRoot, path, errors });

  if (definition && Array.isArray(command.argv)) {
    errors.push(...matchArgvTemplate(command.argv, definition.argv, `${path}.argv`));
    if (typeof extraValidator === "function") {
      const extraErrors = extraValidator(source, commandId, command) || [];
      errors.push(...extraErrors);
    }
  }

  return {
    ok: errors.length === 0,
    command: errors.length === 0 ? {
      id: id || `${source}_${commandId}`,
      source,
      command_id: commandId,
      argv: command.argv,
      authority,
      mutates: false,
      timeout_ms: timeoutMs,
      cwd
    } : null,
    errors,
    warnings
  };
}

import { execFileSync } from "node:child_process";

export function execAllowlistedCommand(definition, command, options = {}) {
  const definitions = options.definitions ?? (definition ? { [`${command.source}.${command.command_id}`]: definition } : undefined);
  const validated = validateAllowlistedCommand(command, { definition, definitions, ...options });
  if (!validated.ok) {
    const error = new Error(`Command validation failed: ${validated.errors.map(e => e.message).join("; ")}`);
    error.code = "command_validation_failed";
    error.errors = validated.errors;
    throw error;
  }
  const [executable, ...args] = validated.command.argv;
  return execFileSync(executable, args, {
    cwd: validated.command.cwd,
    timeout: validated.command.timeout_ms,
    stdio: options.stdio ?? "pipe",
    encoding: options.encoding ?? "utf8",
    env: safeEnv(options.env ?? process.env, options.allowedEnvNames)
  });
}

// --- Git-ref/remote validation ---------------------------------------------

const GIT_REF_RE = /^[A-Za-z0-9._/+~^-]+$/;
const GIT_REFLOG_REF_RE = /^[A-Za-z0-9._/+~^{}@-]+$/;
const GIT_REMOTE_RE = /^[A-Za-z0-9._-]+$/;
const REMOTE_PREFIXES = new Set(["origin", "upstream", "gitea", "github", "gitlab"]);

function invalidArg(message) {
  const error = new Error(message);
  error.code = "invalid_git_arg";
  return error;
}

export function assertGitRef(ref, label = "ref", options = {}) {
  if (typeof ref !== "string" || !ref.trim()) {
    throw invalidArg(`${label} is required`);
  }
  if (ref.startsWith("-")) {
    throw invalidArg(`${label} must not start with '-'`);
  }
  if (ref.includes("..")) {
    throw invalidArg(`${label} must not contain '..'`);
  }
  if (options.allowReflog !== true && ref.includes("@")) {
    throw invalidArg(`${label} must not contain '@'`);
  }
  const pattern = options.allowReflog ? GIT_REFLOG_REF_RE : GIT_REF_RE;
  if (!pattern.test(ref)) {
    throw invalidArg(`${label} contains invalid characters`);
  }
}

export function assertGitRemote(name, label = "remote") {
  if (typeof name !== "string" || !name.trim()) {
    throw invalidArg(`${label} is required`);
  }
  if (name.startsWith("-")) {
    throw invalidArg(`${label} must not start with '-'`);
  }
  if (!GIT_REMOTE_RE.test(name)) {
    throw invalidArg(`${label} contains invalid characters`);
  }
}

export function assertCrOpenBranchRef(ref, label = "ref", options = {}) {
  assertGitRef(ref, label);
  const slash = ref.indexOf("/");
  if (slash <= 0) return;
  const remotePrefix = ref.slice(0, slash);
  const prefixes = options?.allowedRemotePrefixes
    ? (options.allowedRemotePrefixes instanceof Set
        ? options.allowedRemotePrefixes
        : new Set(options.allowedRemotePrefixes))
    : REMOTE_PREFIXES;
  if (!prefixes.has(remotePrefix)) return;
  const branchHint = ref.slice(slash + 1);
  throw invalidArg(
    `${label} looks like a remote/ref (${ref}); this expects a forge branch name `
    + `(e.g. ${branchHint}).`
  );
}
