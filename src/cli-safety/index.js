import { redactSensitiveTextForDisplay } from '../text-safety/index.js';

function normalizeFlagKey(key) {
  return String(key ?? '')
    .replace(/^--/, '')
    .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
    .replace(/[^A-Za-z0-9_]+/g, '_')
    .replace(/^_+|_+$/g, '')
    .toLowerCase();
}

export function validateCliFlags({ positional = [], flags = {}, contract = {} }) {
  const errors = [];
  const rawAllowed = contract.allowed_flags ?? ['json', 'help'];
  const allowedSet = new Set(rawAllowed.map(normalizeFlagKey));

  const normalizedFlags = new Map();
  for (const [flagKey, flagValue] of Object.entries(flags)) {
    const norm = normalizeFlagKey(flagKey);
    normalizedFlags.set(norm, { rawKey: flagKey, value: flagValue });
    if (!allowedSet.has(norm)) {
      errors.push({
        code: 'unrecognized_flag',
        flag: flagKey,
        message: `Unrecognized CLI flag: --${flagKey}`,
      });
    }
  }

  if (contract.required_flags) {
    for (const requiredFlag of contract.required_flags) {
      const normRequired = normalizeFlagKey(requiredFlag);
      const entry = normalizedFlags.get(normRequired);
      if (!entry || entry.value == null || entry.value === false) {
        errors.push({
          code: 'missing_required_flag',
          flag: requiredFlag,
          message: `Missing required CLI flag: ${requiredFlag}`,
        });
      }
    }
  }

  return {
    ok: errors.length === 0,
    errors,
  };
}

export function renderCliHelp({ group = null, subcommand = null, catalog = [] } = {}) {
  const matching = catalog.filter((entry) => {
    if (!group) return true;
    if (entry.group !== group) return false;
    if (subcommand && entry.subcommand !== subcommand) return false;
    return true;
  });

  if (matching.length === 0) {
    return `No help entry found for ${group ? `${group} ${subcommand ?? ''}`.trim() : 'command'}.`;
  }

  const lines = ['Usage:'];
  for (const cmd of matching) {
    const name = [cmd.group, cmd.subcommand].filter(Boolean).join(' ');
    const flags = (cmd.allowed_flags ?? []).map((f) => `[--${f}]`).join(' ');
    lines.push(`  ${name} ${flags}`.trim());
    if (cmd.description) {
      lines.push(`    ${cmd.description}`);
    }
  }
  return lines.join('\n');
}

function redactCliErrorValue(value, seen = new WeakSet()) {
  if (typeof value === 'string') {
    return redactSensitiveTextForDisplay(value);
  }
  if (Array.isArray(value)) {
    return value.map((entry) => redactCliErrorValue(entry, seen));
  }
  if (value && typeof value === 'object') {
    if (seen.has(value)) return '[redacted:cycle]';
    seen.add(value);
    return Object.fromEntries(
      Object.entries(value).map(([key, child]) => [key, redactCliErrorValue(child, seen)])
    );
  }
  return value;
}

export function formatCliError({ error, asJson = false }) {
  const code = error?.code ?? error?.forgeError?.code ?? 'cli_error';
  const message = redactSensitiveTextForDisplay(error?.message ?? 'CLI execution failed');
  const details = error?.details ? redactCliErrorValue(error.details) : null;

  if (asJson) {
    return JSON.stringify(
      {
        ok: false,
        type: 'cli_error',
        schema_version: 1,
        error_code: code,
        error_message: message,
        ...(details ? { details } : {}),
      },
      null,
      2,
    );
  }

  return `Error [${code}]: ${message}`;
}
