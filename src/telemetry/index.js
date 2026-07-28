import crypto from "node:crypto";
import { findSensitiveText, redactSensitiveTextForDisplay } from "../text-safety/index.js";

// --- Shared Low-Level Primitives -------------------------------------------

function isObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function add(errors, code, message) {
  errors.push({ code, message });
}

function hasOwn(value, field) {
  return Object.hasOwn(value, field);
}

function assertRequired(value, fields, path, errors) {
  if (!isObject(value)) {
    add(errors, "expected_object", `${path}: expected object`);
    return false;
  }
  for (const field of fields) {
    if (!hasOwn(value, field)) {
      add(errors, "missing_required_field", `${path}: missing ${field}`);
    }
  }
  return true;
}

function assertAllowedKeys(value, allowed, path, errors) {
  if (!isObject(value)) return;
  for (const key of Object.keys(value)) {
    if (!allowed.has(key)) {
      add(errors, "unknown_field", `${path}: unknown field ${key}`);
    }
  }
}

function assertSafeText(value, path, errors) {
  if (typeof value !== "string") return;
  for (const { code } of findSensitiveText(value)) {
    add(errors, code, `${path}: unsafe diagnostic content`);
  }
}

// --- diagnostic.event.v1 (Vendor-Neutral Schema) ---------------------------

export const NEUTRAL_DIAGNOSTIC_EVENT_TYPE = "diagnostic.event.v1";
const CLOUD_EVENTS_SPEC_VERSION = "1.0";

const REQUIRED_EVENT_FIELDS = Object.freeze([
  "type",
  "specversion",
  "id",
  "source",
  "time",
  "producer",
  "authority",
  "classification",
  "severity",
  "scope",
  "summary",
  "reason_codes",
  "evidence_refs",
  "privacy",
  "dedupe",
  "not_authority_for",
]);
const ALLOWED_EVENT_FIELDS = new Set(REQUIRED_EVENT_FIELDS);
const ALLOWED_PRODUCER_FIELDS = new Set(["id", "component", "version"]);
const ALLOWED_SCOPE_FIELDS = new Set([
  "tool",
  "command",
  "workspace_kind",
  "repo",
  "branch",
  "base_ref",
  "head_sha",
  "change_ref",
  "forest",
  "grove",
  "lane",
  "lane_role",
]);
const ALLOWED_DEDUPE_FIELDS = new Set(["strategy", "fingerprint"]);
const ALLOWED_PRIVACY_FIELDS = new Set([
  "data_classification",
  "redaction",
  "contains_raw_logs",
  "contains_env_dump",
  "contains_prompts",
  "contains_secrets",
  "contains_provider_private_payloads",
]);

export const NEUTRAL_CLASSIFICATIONS = new Set([
  "cli_contract_gap",
  "unexpected_blocker",
  "misleading_output",
  "resource_failure",
  "provider_failure",
  "docs_gap",
  "operator_error",
  "validation_failure",
  "workflow_friction",
  "environment_failure",
]);

export const NEUTRAL_SEVERITIES = new Set(["info", "warning", "error", "critical"]);
const NEUTRAL_WORKSPACE_KINDS = new Set(["repo", "lane", "tool", "unknown"]);
const DEDUPE_STRATEGIES = new Set(["semantic_fingerprint", "producer_supplied", "none"]);
const DATA_CLASSIFICATIONS = new Set(["internal_only", "customer_safe", "training_restricted", "training_eligible", "public"]);
const REDACTION_PROFILES = new Set(["none_required", "summary_only", "redacted"]);
export const NEUTRAL_REQUIRED_NOT_AUTHORITY_FOR = Object.freeze([
  "evidence",
  "judgment",
  "merge",
  "release",
  "lane",
  "gate",
  "proof",
  "security",
  "replay",
]);

function safeToken(value, fallback = "unknown") {
  const normalized = String(value ?? "")
    .toLowerCase()
    .replace(/[^a-z0-9_:-]+/g, "_")
    .replace(/^_+|_+$/g, "")
    .slice(0, 64);
  return normalized || fallback;
}

function safeText(value, fallback, limit = 500) {
  const text = String(value ?? fallback ?? "")
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, limit);
  return text || fallback;
}

function safeDiagnosticText(value, fallback, limit = 500) {
  return redactSensitiveTextForDisplay(safeText(value, fallback, limit));
}

function canonicalJson(value, state = { seen: new WeakSet() }) {
  if (value && typeof value === "object") {
    if (state.seen.has(value)) {
      const error = new Error("cyclic value cannot be canonicalized");
      error.code = "canonical_json_cycle";
      throw error;
    }
    state.seen.add(value);
    try {
      if (Array.isArray(value)) {
        return `[${value.map((entry) => canonicalJson(entry, state)).join(",")}]`;
      }
      return `{${Object.keys(value)
        .sort()
        .map((key) => `${JSON.stringify(key)}:${canonicalJson(value[key], state)}`)
        .join(",")}}`;
    } finally {
      state.seen.delete(value);
    }
  }
  return JSON.stringify(value);
}

function digestFingerprint(value) {
  return `sha256:${crypto.createHash("sha256").update(canonicalJson(value)).digest("hex")}`;
}

function packetReasonCodes(packet) {
  const entries = [
    ...(Array.isArray(packet?.errors) ? packet.errors : []),
    ...(Array.isArray(packet?.blockers) ? packet.blockers : []),
    ...(Array.isArray(packet?.blocking_reasons) ? packet.blocking_reasons : []),
  ];
  const codes = entries.map((entry) => safeToken(entry?.code)).filter((code) => code !== "unknown");
  return [...new Set(codes)].slice(0, 8);
}

export function buildRoutingDiagnosticEvent({ command, packet, now = new Date() } = {}) {
  const reasonCodes = packetReasonCodes(packet);
  const primary = reasonCodes[0] || "routing_command_failed";
  const commandText = safeDiagnosticText(command, "unknown", 160);
  const commandSlug = safeToken(commandText, "command");
  const summary = `Routing command ${commandText} failed with ${primary}.`;
  const fingerprint = digestFingerprint({ producer: "atteguard_caller", command: commandText, reason_codes: reasonCodes });
  const idSuffix = digestFingerprint({ command: commandText, reasonCodes }).slice(7, 19);
  const event = {
    type: NEUTRAL_DIAGNOSTIC_EVENT_TYPE,
    specversion: "1.0",
    id: `diag_${commandSlug}_${idSuffix}`,
    source: "tool:atteguard_caller",
    time: now.toISOString(),
    producer: { id: "atteguard_caller", component: "cli" },
    authority: "telemetry_only",
    classification: "workflow_friction",
    severity: "warning",
    scope: { tool: "atteguard_caller", command: commandText, workspace_kind: "tool" },
    summary,
    reason_codes: reasonCodes.length > 0 ? reasonCodes : [primary],
    evidence_refs: [`caller:${commandSlug}`],
    privacy: {
      data_classification: "internal_only",
      redaction: "summary_only",
      contains_raw_logs: false,
      contains_env_dump: false,
      contains_prompts: false,
      contains_secrets: false,
      contains_provider_private_payloads: false,
    },
    dedupe: { strategy: "semantic_fingerprint", fingerprint },
    not_authority_for: [...NEUTRAL_REQUIRED_NOT_AUTHORITY_FOR, "producer_section"],
  };
  return { event, validation: validateNeutralDiagnosticEvent(event) };
}

function validateNeutralString(value, path, errors, { max = 500, min = 1, pattern } = {}) {
  if (typeof value !== "string" || value.length < min || value.length > max) {
    add(errors, "invalid_string", `${path}: invalid string`);
    return;
  }
  if (pattern && !pattern.test(value)) add(errors, "invalid_format", `${path}: invalid format`);
  assertSafeText(value, path, errors);
}

function validateNeutralStringArray(values, path, errors, { maxItems, minItems = 0, max = 220, pattern } = {}) {
  if (!Array.isArray(values)) {
    add(errors, "expected_array", `${path}: expected array`);
    return;
  }
  if (values.length < minItems) add(errors, "array_too_small", `${path}: expected at least ${minItems} item(s)`);
  if (values.length > maxItems) add(errors, "array_too_large", `${path}: too many items`);
  values.slice(0, maxItems).forEach((value, index) => validateNeutralString(value, `${path}[${index}]`, errors, { max, pattern }));
}

function validateProducer(producer, errors) {
  if (!assertRequired(producer, ["id"], "producer", errors)) return;
  assertAllowedKeys(producer, ALLOWED_PRODUCER_FIELDS, "producer", errors);
  validateNeutralString(producer.id, "producer.id", errors, { max: 64, pattern: /^[a-z][a-z0-9_-]*$/ });
  if (producer.component !== undefined) {
    validateNeutralString(producer.component, "producer.component", errors, { max: 96, pattern: /^[A-Za-z0-9._:-]+$/ });
  }
  if (producer.version !== undefined) {
    validateNeutralString(producer.version, "producer.version", errors, { max: 64, pattern: /^[A-Za-z0-9._:+-]+$/ });
  }
}

function validateScope(scope, errors) {
  if (!assertRequired(scope, ["tool", "command"], "scope", errors)) return;
  assertAllowedKeys(scope, ALLOWED_SCOPE_FIELDS, "scope", errors);
  for (const [key, value] of Object.entries(scope)) {
    const pattern = key === "head_sha" ? /^[a-fA-F0-9]{40}([a-fA-F0-9]{24})?$/ : undefined;
    validateNeutralString(value, `scope.${key}`, errors, { max: 160, pattern });
  }
  if (scope.workspace_kind !== undefined && !NEUTRAL_WORKSPACE_KINDS.has(scope.workspace_kind)) {
    add(errors, "invalid_workspace_kind", "scope.workspace_kind: unsupported value");
  }
}

function validatePrivacy(privacy, errors) {
  if (!assertRequired(privacy, [...ALLOWED_PRIVACY_FIELDS], "privacy", errors)) return;
  assertAllowedKeys(privacy, ALLOWED_PRIVACY_FIELDS, "privacy", errors);
  if (!DATA_CLASSIFICATIONS.has(privacy.data_classification)) {
    add(errors, "invalid_enum", "privacy.data_classification: unsupported value");
  }
  if (!REDACTION_PROFILES.has(privacy.redaction)) {
    add(errors, "invalid_enum", "privacy.redaction: unsupported value");
  }
  for (const field of ["contains_raw_logs", "contains_env_dump", "contains_prompts", "contains_secrets", "contains_provider_private_payloads"]) {
    if (typeof privacy[field] !== "boolean") {
      add(errors, "invalid_boolean", `privacy.${field}: expected boolean`);
    } else if (privacy[field]) {
      add(errors, "unsafe_privacy_flags", `privacy.${field}: unsafe material must be redacted before export`);
    }
  }
}

function validateDedupe(dedupe, errors) {
  if (!assertRequired(dedupe, ["strategy", "fingerprint"], "dedupe", errors)) return;
  assertAllowedKeys(dedupe, ALLOWED_DEDUPE_FIELDS, "dedupe", errors);
  if (!DEDUPE_STRATEGIES.has(dedupe.strategy)) {
    add(errors, "invalid_enum", "dedupe.strategy: unsupported value");
  }
  validateNeutralString(dedupe.fingerprint, "dedupe.fingerprint", errors, { max: 180 });
}

function validateNotAuthorityFor(values, errors) {
  if (!Array.isArray(values)) {
    add(errors, "expected_array", "not_authority_for: expected array");
    return;
  }
  if (values.length < NEUTRAL_REQUIRED_NOT_AUTHORITY_FOR.length) {
    add(errors, "array_too_small", `not_authority_for: expected at least ${NEUTRAL_REQUIRED_NOT_AUTHORITY_FOR.length} item(s)`);
  }
  if (values.length > 24) {
    add(errors, "array_too_large", "not_authority_for: too many items");
    return;
  }
  const seen = new Set();
  values.forEach((value, index) => {
    validateNeutralString(value, `not_authority_for[${index}]`, errors, { max: 64, pattern: /^[a-z][a-z0-9_:-]*$/ });
    if (seen.has(value)) {
      add(errors, "duplicate_not_authority", `not_authority_for[${index}]: duplicate value`);
    }
    seen.add(value);
  });
  for (const required of NEUTRAL_REQUIRED_NOT_AUTHORITY_FOR) {
    if (!values.includes(required)) add(errors, "missing_authority_boundary", `not_authority_for: missing ${required}`);
  }
}

function validateNeutralDiagnosticEvent(event, { customClassifications = null, allowCustomClassifications = false } = {}) {
  const errors = [];
  if (!assertRequired(event, REQUIRED_EVENT_FIELDS, "event", errors)) return { ok: false, errors };
  assertAllowedKeys(event, ALLOWED_EVENT_FIELDS, "event", errors);
  if (event.type !== NEUTRAL_DIAGNOSTIC_EVENT_TYPE) add(errors, "invalid_type", `type: expected ${NEUTRAL_DIAGNOSTIC_EVENT_TYPE}`);
  if (event.specversion !== CLOUD_EVENTS_SPEC_VERSION) add(errors, "invalid_specversion", "specversion: expected 1.0");
  validateNeutralString(event.id, "id", errors, { max: 160, pattern: /^[A-Za-z0-9][A-Za-z0-9._:-]*$/ });
  validateNeutralString(event.source, "source", errors, { max: 256, pattern: /^(tool|repo|urn|https)[:/][^\s]+$/ });
  validateNeutralString(event.time, "time", errors, { max: 40, pattern: /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{3})?Z$/ });
  validateProducer(event.producer, errors);
  if (event.authority !== "telemetry_only") add(errors, "invalid_authority", "authority: expected telemetry_only");

  if (typeof event.classification === "string") {
    assertSafeText(event.classification, "classification", errors);
  }

  const validClassification = (() => {
    if (NEUTRAL_CLASSIFICATIONS.has(event.classification)) return true;
    if (customClassifications) {
      if (typeof customClassifications.has === "function" && customClassifications.has(event.classification)) return true;
      if (Array.isArray(customClassifications) && customClassifications.includes(event.classification)) return true;
    }
    if (allowCustomClassifications && typeof event.classification === "string" && /^[a-z][a-z0-9_]*$/.test(event.classification)) return true;
    return false;
  })();

  if (!validClassification) {
    add(errors, "invalid_classification", "classification: unsupported value");
  }

  if (!NEUTRAL_SEVERITIES.has(event.severity)) add(errors, "invalid_severity", "severity: unsupported value");
  validateScope(event.scope, errors);
  validateNeutralString(event.summary, "summary", errors, { max: 500 });
  validateNeutralStringArray(event.reason_codes, "reason_codes", errors, { minItems: 1, maxItems: 16, max: 64, pattern: /^[a-z][a-z0-9_:-]*$/ });
  validateNeutralStringArray(event.evidence_refs, "evidence_refs", errors, { maxItems: 16, max: 220 });
  validatePrivacy(event.privacy, errors);
  validateDedupe(event.dedupe, errors);
  validateNotAuthorityFor(event.not_authority_for, errors);
  return { ok: errors.length === 0, errors };
}

export function validateDiagnosticEvent(event, { schema = NEUTRAL_DIAGNOSTIC_EVENT_TYPE, customClassifications = null, allowCustomClassifications = false } = {}) {
  if (schema === NEUTRAL_DIAGNOSTIC_EVENT_TYPE) {
    return validateNeutralDiagnosticEvent(event, { customClassifications, allowCustomClassifications });
  }
  return { ok: false, errors: [{ code: "unsupported_schema", message: `schema: unsupported value ${schema}` }] };
}
