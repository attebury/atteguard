const MAX_TEXT_INPUT_LENGTH = 100_000;
const DEFAULT_CONTENT_MAX_DEPTH = 32;

const SAFE_ASSIGNMENT_VALUES = new Set([
  "absent",
  "false",
  "none",
  "not_applicable",
  "not_present",
  "redacted",
  "true",
  "unavailable",
  "unknown",
]);

const SENSITIVE_VALUE_KEYS = new Set([
  "access_key",
  "access_token",
  "api_key",
  "auth_token",
  "authorization",
  "bearer",
  "client_secret",
  "cookie",
  "credential",
  "credentials",
  "id_token",
  "password",
  "passwd",
  "private_key",
  "proxy_authorization",
  "pwd",
  "refresh_token",
  "secret",
  "secret_key",
  "session_token",
  "set_cookie",
  "token",
]);

const DEFAULT_STRIPPED_KEYS = new Set([
  ...SENSITIVE_VALUE_KEYS,
  "local_only_evidence_refs",
  "local_path",
  "provider_private_metadata",
  "producer_origin",
  "raw_evidence",
  "raw_log",
  "raw_logs",
  "raw_prompt",
]);

const STATIC_TEXT_RULES = Object.freeze([
  {
    code: "local_absolute_path",
    label: "local path",
    pattern: /(^|[\s"'(:=])\/(?!\/)[A-Za-z0-9._-]+(?:\/[A-Za-z0-9._~ -]+)+/,
  },
  {
    code: "local_absolute_path",
    label: "local path",
    pattern: /(^|[\s"'(:=])(?:[A-Za-z]:\\|\\\\[^\\\s]+\\[^\\\s]+\\)/,
  },
  {
    code: "local_absolute_path",
    label: "file URI",
    pattern: /\bfile:\/\/[^\s"'<>]*/i,
  },
  {
    code: "local_absolute_path",
    label: "home-relative path",
    pattern: /(^|[^A-Za-z0-9])~\//,
  },
  {
    code: "credential_url",
    label: "credential URL",
    pattern: /\b[a-z][a-z0-9+.-]*:\/\/[^/\s:@]+:[^/\s@]+@/i,
  },
  {
    code: "secret_like_value",
    label: "token-like value",
    pattern: /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/,
  },
  {
    code: "secret_like_value",
    label: "AWS access-key identifier",
    pattern: /\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/,
  },
  {
    code: "secret_like_value",
    label: "token-like value",
    pattern: /\b(?:ghp|github_pat|glpat|sk|xox[baprs])[-_][A-Za-z0-9_]{12,}\b/i,
  },
  {
    code: "secret_like_value",
    label: "token-like value",
    pattern: /\b(?:bearer|token)\s+[A-Za-z0-9._~+/-]{16,}\b/i,
  },
  {
    code: "private_key",
    label: "private key material",
    pattern: /-----BEGIN [A-Z ]*PRIVATE KEY-----/i,
  },
  {
    code: "env_dump",
    label: "environment assignment",
    pattern: /\b(?:[A-Z][A-Z0-9_]{2,}|[a-z][a-z0-9]*_[a-z0-9_]+)=.{8,}/,
  },
]);

const SECRET_ASSIGNMENT_PATTERN =
  /(?:^|[\s{[(,;])["']?(access[_-]?(?:key|token)|api[_-]?key|auth[_-]?token|authorization|bearer|client[_-]?secret|cookie|credentials?|id[_-]?token|password|passwd|private[_-]?key|proxy[_-]?authorization|pwd|refresh[_-]?token|secret|secret[_-]?key|session[_-]?token|set[_-]?cookie|token)["']?\s*[:=]\s*["']?([A-Za-z0-9_./+=-]{8,})/gi;

function withGlobalFlag(pattern) {
  return pattern.global ? pattern : new RegExp(pattern.source, `${pattern.flags}g`);
}

export function normalizeSensitiveKey(key) {
  if (typeof key !== "string") return "";
  return key
    .replace(/([a-z0-9])([A-Z])/g, "$1_$2")
    .replace(/[^A-Za-z0-9]+/g, "_")
    .replace(/^_+|_+$/g, "")
    .toLowerCase();
}

export function isSensitiveValueKey(key) {
  return SENSITIVE_VALUE_KEYS.has(normalizeSensitiveKey(key));
}

export function shouldStripKey(key) {
  return DEFAULT_STRIPPED_KEYS.has(normalizeSensitiveKey(key));
}

function containsSecretAssignment(text) {
  SECRET_ASSIGNMENT_PATTERN.lastIndex = 0;
  let match;
  while ((match = SECRET_ASSIGNMENT_PATTERN.exec(text)) !== null) {
    if (!SAFE_ASSIGNMENT_VALUES.has(match[2].toLowerCase())) return true;
  }
  return false;
}

export function findSensitiveText(text, options = {}) {
  if (typeof text !== "string" || text.length === 0) return [];
  const maxLimit = options?.maxInputLength ?? MAX_TEXT_INPUT_LENGTH;
  const targetText = text.length > maxLimit ? text.slice(0, maxLimit) : text;
  const findings = [];
  const seen = new Set();
  const add = (code, label) => {
    const key = `${code}:${label}`;
    if (seen.has(key)) return;
    seen.add(key);
    findings.push({ code, label });
  };

  if (text.length > maxLimit) {
    add("input_truncated", "input string bounded to prevent ReDoS");
  }

  for (const rule of STATIC_TEXT_RULES) {
    if (rule.pattern.test(targetText)) add(rule.code, rule.label);
  }

  if (Array.isArray(options?.customPatterns)) {
    for (const rule of options.customPatterns) {
      if (rule && rule.pattern && rule.pattern.test(targetText)) {
        add(rule.code || "secret_like_value", rule.label || "custom sensitive pattern");
      }
    }
  }

  if (containsSecretAssignment(targetText)) add("secret_like_value", "secret-like assignment");
  return findings;
}

function meaningfulSensitiveValue(value) {
  if (value === null || value === undefined || value === false) return false;
  if (typeof value === "string") {
    const normalized = value.trim().toLowerCase();
    return normalized.length > 0 && !SAFE_ASSIGNMENT_VALUES.has(normalized);
  }
  return true;
}

export function findSensitiveContent(value, options = {}) {
  const maxDepth = options?.maxDepth ?? DEFAULT_CONTENT_MAX_DEPTH;
  const findings = [];
  const seen = new Set();
  const visitedObjects = new WeakSet();
  const add = (code, label) => {
    const key = `${code}:${label}`;
    if (seen.has(key)) return;
    seen.add(key);
    findings.push({ code, label });
  };
  const visit = (current, depth = 0) => {
    if (depth > maxDepth) {
      add("input_depth_exceeded", "nested content depth bounded to prevent DoS");
      return;
    }
    if (typeof current === "string") {
      for (const finding of findSensitiveText(current, options)) add(finding.code, finding.label);
      return;
    }
    if (!current || typeof current !== "object") return;
    if (visitedObjects.has(current)) {
      add("input_cycle", "recursive content cycle bounded to prevent DoS");
      return;
    }
    visitedObjects.add(current);
    if (Array.isArray(current)) {
      current.forEach((child) => visit(child, depth + 1));
      return;
    }
    for (const [key, child] of Object.entries(current)) {
      if (isSensitiveValueKey(key) && meaningfulSensitiveValue(child)) {
        add("secret_like_value", "sensitive field");
      }
      visit(child, depth + 1);
    }
  };

  visit(value);
  return findings;
}

export function redactSensitiveTextForDisplay(text, options = {}) {
  if (typeof text !== "string" || text.length === 0) return text;
  const maxLimit = options?.maxInputLength ?? MAX_TEXT_INPUT_LENGTH;
  const targetText = text.length > maxLimit ? text.slice(0, maxLimit) : text;
  let redacted = targetText;
  for (const rule of STATIC_TEXT_RULES) {
    redacted = redacted.replace(withGlobalFlag(rule.pattern), `[redacted:${rule.code}]`);
  }
  if (Array.isArray(options?.customPatterns)) {
    for (const rule of options.customPatterns) {
      if (rule && rule.pattern) {
        redacted = redacted.replace(withGlobalFlag(rule.pattern), `[redacted:${rule.code || "custom_secret"}]`);
      }
    }
  }
  SECRET_ASSIGNMENT_PATTERN.lastIndex = 0;
  redacted = redacted.replace(SECRET_ASSIGNMENT_PATTERN, (match, _key, value) => {
    if (SAFE_ASSIGNMENT_VALUES.has(value.toLowerCase())) return match;
    return `${match.slice(0, match.length - value.length)}[redacted]`;
  });
  return text.length > maxLimit ? `${redacted} [truncated:oversized_input]` : redacted;
}

export function redactSensitiveText(text, options = {}) {
  return redactSensitiveTextForDisplay(text, options);
}

export function redactSensitiveTextForSecurity(text, options = {}) {
  if (typeof text !== "string" || text.length === 0) {
    return { ok: true, redacted_text: text, findings: [] };
  }
  const findings = findSensitiveText(text, options);
  if (findings.some((entry) => entry.code === "input_truncated")) {
    return {
      ok: false,
      code: "redaction_input_truncated",
      redacted_text: null,
      findings
    };
  }
  return {
    ok: true,
    redacted_text: redactSensitiveTextForDisplay(text, options),
    findings
  };
}
