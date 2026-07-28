import fs from "node:fs";
import path from "node:path";
import { parse } from "acorn";
import { ancestor } from "acorn-walk";

const REPORT_TYPE = "atteguard.authority_claims_check.v1";
const REGISTRY_TYPE = "atteguard.authority_claims.v1";
const ROOT_KEYS = new Set([
  "type",
  "schema_version",
  "governed_source_roots",
  "governed_write_calls",
  "claims",
  "write_sites",
  "non_publication_sites"
]);
const CLAIM_KEYS = new Set([
  "id",
  "computed_by",
  "applies_to_writers",
  "guarded_write_calls",
  "required_test"
]);
const COMPUTED_BY_KEYS = new Set(["module", "export"]);
const WRITE_SITE_KEYS = new Set([
  "id",
  "writer",
  "function",
  "call",
  "claims"
]);
const NON_PUBLICATION_SITE_KEYS = new Set([
  "id",
  "writer",
  "function",
  "call",
  "reason_code",
  "required_test"
]);
const ALLOWED_NON_PUBLICATION_REASONS = new Set([
  "telemetry_temporary_event_file"
]);
const ID_PATTERN = /^[a-z][a-z0-9_]{2,63}$/;
const FUNCTION_PATTERN = /^[A-Za-z_$][A-Za-z0-9_$]*$/;
const EXPORT_PATTERN = FUNCTION_PATTERN;
const SYNC_WRITE_METHODS = new Set(["copyFileSync", "writeFileSync", "appendFileSync", "renameSync", "rmSync", "unlinkSync"]);
const ASYNC_WRITE_METHODS = new Set(["copyFile", "writeFile", "appendFile", "rename", "rm", "unlink", "createWriteStream"]);
const REQUIRED_GOVERNED_CALLS = Object.freeze([
  "fs.copyFileSync",
  "fs.writeFileSync",
  "fs.copyFile",
  "fs.writeFile",
  "fs.promises.copyFile",
  "fs.promises.writeFile"
]);
const CALL_PATTERN = /^fs\.(?:(?:copyFile|writeFile|appendFile|rename|rm|unlink|createWriteStream)(?:Sync)?|promises\.(?:copyFile|writeFile|appendFile|rename|rm|unlink))$/;
const SAFE_RELATIVE_PATH = /^(?!\/)(?!.*(?:^|\/)\.\.(?:\/|$))[A-Za-z0-9._/-]+$/;
const SELF_ISSUED_SUFFIX = ".self-issued.test.js";
const MAX_CLAIMS = 32;
const MAX_SOURCE_ROOTS = 8;
const MAX_SOURCE_FILES = 256;
const MAX_SITES = 128;
const MAX_FINDINGS = 128;
const MAX_FILE_BYTES = 1024 * 1024;

function finding(code, details = {}) {
  return { code, ...details };
}

function hasOnlyKeys(value, allowed, field, findings) {
  if (!Boolean(value) || typeof value !== "object" || Array.isArray(value)) {
    findings.push(finding("authority_claims_invalid_object", { field }));
    return false;
  }
  let ok = true;
  for (const key of Object.keys(value)) {
    if (!allowed.has(key)) {
      findings.push(finding("authority_claims_unknown_field", { field: `${field}.${key}` }));
      ok = false;
    }
  }
  return ok;
}

function sortedUniqueStrings(values, field, findings, { max = 128, pattern = null } = {}) {
  if (!Array.isArray(values)) {
    findings.push(finding("authority_claims_invalid_array", { field }));
    return [];
  }
  const clean = [];
  for (const [index, item] of values.entries()) {
    if (typeof item !== "string" || item.length === 0) {
      findings.push(finding("authority_claims_invalid_string", { field: `${field}[${index}]` }));
      continue;
    }
    if (pattern && !pattern.test(item)) {
      findings.push(finding("authority_claims_unsafe_pattern", { field: `${field}[${index}]` }));
      continue;
    }
    clean.push(item);
  }
  const unique = [...new Set(clean)].sort();
  if (unique.length > max) {
    findings.push(finding("authority_claims_array_truncated", { field, limit: max }));
    return unique.slice(0, max);
  }
  return unique;
}

function safeRepoPath(root, relativePath, field, findings) {
  if (typeof relativePath !== "string" || !SAFE_RELATIVE_PATH.test(relativePath)) {
    findings.push(finding("authority_claims_unsafe_path", { field, path: String(relativePath) }));
    return null;
  }
  const resolved = path.resolve(root, relativePath);
  const relativeFromRoot = path.relative(root, resolved);
  if (relativeFromRoot.startsWith("..") || path.isAbsolute(relativeFromRoot)) {
    findings.push(finding("authority_claims_path_escape", { field, path: relativePath }));
    return null;
  }
  return resolved;
}

function readRegularFile(root, relativePath, field, findings, { suffix = null } = {}) {
  const resolved = safeRepoPath(root, relativePath, field, findings);
  if (resolved === null) {
    return null;
  }
  if (suffix && !relativePath.endsWith(suffix)) {
    findings.push(finding("authority_claims_file_suffix_mismatch", { field, path: relativePath, expected_suffix: suffix }));
    return null;
  }
  let stat;
  try {
    stat = fs.lstatSync(resolved);
  } catch {
    findings.push(finding("authority_claims_file_missing", { field, path: relativePath }));
    return null;
  }
  if (stat.isSymbolicLink() || !stat.isFile()) {
    findings.push(finding("authority_claims_path_not_regular", { field, path: relativePath }));
    return null;
  }
  if (stat.size > MAX_FILE_BYTES) {
    findings.push(finding("authority_claims_file_too_large", { field, path: relativePath }));
    return null;
  }
  const realRoot = fs.realpathSync(root);
  const realFile = fs.realpathSync(resolved);
  const relative = path.relative(realRoot, realFile);
  if (relative.startsWith("..") || path.isAbsolute(relative)) {
    findings.push(finding("authority_claims_path_escape", { field, path: relativePath }));
    return null;
  }
  return fs.readFileSync(resolved, "utf8");
}

function parseModule(source, writer, findings) {
  try {
    return parse(source, {
      ecmaVersion: "latest",
      sourceType: "module",
      allowHashBang: true
    });
  } catch {
    findings.push(finding("authority_claims_javascript_invalid", { writer }));
    return null;
  }
}

function parseRegistry(root, registryPath, findings) {
  const registryText = readRegularFile(root, registryPath, "registry", findings);
  if (registryText === null) {
    return null;
  }
  let registry;
  try {
    registry = JSON.parse(registryText);
  } catch {
    findings.push(finding("authority_claims_invalid_json", { field: "registry" }));
    return null;
  }
  if (!hasOnlyKeys(registry, ROOT_KEYS, "registry", findings)) {
    return null;
  }
  if (registry.type !== REGISTRY_TYPE || registry.schema_version !== 1) {
    findings.push(finding("authority_claims_contract_mismatch", { field: "registry" }));
  }
  return registry;
}

function discoverSourceFiles(root, sourceRoots, findings, options = {}) {
  const maxSourceFiles = options?.maxSourceFiles ?? MAX_SOURCE_FILES;
  const limit = Math.min(Math.max(1, maxSourceFiles), 2048);
  const files = [];

  function visit(relativeDirectory) {
    const resolved = safeRepoPath(root, relativeDirectory, "governed_source_roots", findings);
    if (resolved === null) {
      return;
    }
    let stat;
    try {
      stat = fs.lstatSync(resolved);
    } catch {
      findings.push(finding("authority_claims_source_root_missing", { path: relativeDirectory }));
      return;
    }
    if (stat.isSymbolicLink()) {
      findings.push(finding("authority_claims_source_root_symlink", { path: relativeDirectory }));
      return;
    }
    if (!stat.isDirectory()) {
      findings.push(finding("authority_claims_source_root_not_directory", { path: relativeDirectory }));
      return;
    }

    const entries = fs.readdirSync(resolved, { withFileTypes: true })
      .sort((left, right) => left.name.localeCompare(right.name));
    for (const entry of entries) {
      const relativeEntry = path.posix.join(relativeDirectory, entry.name);
      const entryPath = path.join(resolved, entry.name);
      const entryStat = fs.lstatSync(entryPath);
      if (entryStat.isSymbolicLink()) {
        findings.push(finding("authority_claims_source_path_symlink", { path: relativeEntry }));
        continue;
      }
      if (entryStat.isDirectory()) {
        visit(relativeEntry);
      } else if (entryStat.isFile() && relativeEntry.endsWith(".js")) {
        files.push(relativeEntry);
      }
    }
  }

  for (const sourceRoot of sourceRoots) {
    visit(sourceRoot);
  }
  const unique = [...new Set(files)].sort();
  if (unique.length > limit) {
    findings.push(finding("authority_claims_source_inventory_truncated", {
      observed: unique.length,
      limit
    }));
    return unique.slice(0, limit);
  }
  return unique;
}

function functionNameFromAncestors(ancestors) {
  for (let index = ancestors.length - 2; index >= 0; index -= 1) {
    const node = ancestors[index];
    if (node.type === "FunctionDeclaration") {
      return node.id?.name ?? null;
    }
    if (node.type === "FunctionExpression" || node.type === "ArrowFunctionExpression") {
      const parent = ancestors[index - 1];
      if (parent?.type === "VariableDeclarator" && parent.id?.type === "Identifier") {
        return parent.id.name;
      }
      if (
        (parent?.type === "Property" || parent?.type === "MethodDefinition")
        && parent.computed === false
        && parent.key?.type === "Identifier"
      ) {
        return parent.key.name;
      }
      return node.id?.name ?? null;
    }
  }
  return null;
}

function memberName(member) {
  if (member?.type !== "MemberExpression") {
    return null;
  }
  if (member.computed) {
    return typeof member.property?.value === "string" ? member.property.value : null;
  }
  return member.property?.type === "Identifier" ? member.property.name : null;
}

function importSourceKind(value) {
  if (value === "node:fs") return "node_fs";
  if (value === "fs") return "bare_fs";
  if (value === "node:fs/promises") return "node_fs_promises";
  if (value === "fs/promises") return "bare_fs_promises";
  return null;
}

function isFsPromiseMember(member, fsNamespaceNames) {
  return member?.type === "MemberExpression"
    && member.computed === false
    && member.object?.type === "Identifier"
    && fsNamespaceNames.has(member.object.name)
    && memberName(member) === "promises";
}

function canonicalWriteCallFromMember(member, { fsNamespaceNames, fsPromisesNamespaceNames }) {
  if (member?.type !== "MemberExpression") return null;
  const name = memberName(member);
  if (!name) return null;
  if (member.object?.type === "Identifier" && fsNamespaceNames.has(member.object.name)) {
    if (SYNC_WRITE_METHODS.has(name) || ASYNC_WRITE_METHODS.has(name)) {
      return { call: `fs.${name}`, importKind: "fs" };
    }
  }
  if (isFsPromiseMember(member.object, fsNamespaceNames) && ASYNC_WRITE_METHODS.has(name)) {
    return { call: `fs.promises.${name}`, importKind: "fs" };
  }
  if (member.object?.type === "Identifier" && fsPromisesNamespaceNames.has(member.object.name) && ASYNC_WRITE_METHODS.has(name)) {
    return { call: `fs.promises.${name}`, importKind: "fs_promises" };
  }
  return null;
}

function isFsLikeMember(member, { fsNamespaceNames, fsPromisesNamespaceNames }) {
  if (member?.type !== "MemberExpression") return false;
  if (member.object?.type === "Identifier" && (fsNamespaceNames.has(member.object.name) || fsPromisesNamespaceNames.has(member.object.name))) {
    return true;
  }
  return isFsPromiseMember(member.object, fsNamespaceNames);
}

function scanWriterAst({ writer, ast, governedCalls, findings }) {
  const sites = [];
  let exactFsImport = false;
  let exactFsPromisesImport = false;
  const fsNamespaceNames = new Set();
  const fsPromisesNamespaceNames = new Set();
  const namedFsBindings = new Set();

  for (const node of ast.body) {
    if (node.type !== "ImportDeclaration") {
      continue;
    }
    const sourceKind = importSourceKind(node.source?.value);
    if (!sourceKind) continue;
    if (sourceKind === "bare_fs" || sourceKind === "bare_fs_promises") {
      findings.push(finding("authority_claims_unsupported_bare_fs_import", { writer }));
    }
    if (sourceKind === "node_fs" || sourceKind === "bare_fs") {
      for (const specifier of node.specifiers) {
        if ((specifier.type === "ImportDefaultSpecifier" || specifier.type === "ImportNamespaceSpecifier") && specifier.local?.name) {
          fsNamespaceNames.add(specifier.local.name);
        }
        if (specifier.type === "ImportSpecifier" && (SYNC_WRITE_METHODS.has(specifier.imported.name) || ASYNC_WRITE_METHODS.has(specifier.imported.name))) {
          namedFsBindings.add(specifier.local.name);
        }
      }
      if (
        sourceKind === "node_fs"
        && node.specifiers.length === 1
        && node.specifiers[0].type === "ImportDefaultSpecifier"
        && node.specifiers[0].local.name === "fs"
      ) {
        exactFsImport = true;
        fsNamespaceNames.add("fs");
        continue;
      }
      findings.push(finding("authority_claims_unsupported_fs_import", { writer }));
      continue;
    }
    if (sourceKind === "node_fs_promises" || sourceKind === "bare_fs_promises") {
      for (const specifier of node.specifiers) {
        if ((specifier.type === "ImportDefaultSpecifier" || specifier.type === "ImportNamespaceSpecifier") && specifier.local?.name) {
          fsPromisesNamespaceNames.add(specifier.local.name);
        }
        if (specifier.type === "ImportSpecifier" && ASYNC_WRITE_METHODS.has(specifier.imported.name)) {
          namedFsBindings.add(specifier.local.name);
        }
      }
      if (
        sourceKind === "node_fs_promises"
        && node.specifiers.length === 1
        && (node.specifiers[0].type === "ImportDefaultSpecifier" || node.specifiers[0].type === "ImportNamespaceSpecifier")
        && node.specifiers[0].local.name === "fsPromises"
      ) {
        exactFsPromisesImport = true;
        fsPromisesNamespaceNames.add("fsPromises");
        continue;
      }
      findings.push(finding("authority_claims_unsupported_fs_promises_import", { writer }));
      continue;
    }
  }

  ancestor(ast, {
    VariableDeclarator(node) {
      if (node.init?.type === "Identifier" && fsNamespaceNames.has(node.init.name)) {
        findings.push(finding("authority_claims_unsupported_fs_alias", { writer }));
      }
      if (node.init?.type === "Identifier" && fsPromisesNamespaceNames.has(node.init.name)) {
        findings.push(finding("authority_claims_unsupported_fs_alias", { writer }));
      }
      if (node.init?.type === "MemberExpression" && isFsLikeMember(node.init, { fsNamespaceNames, fsPromisesNamespaceNames })) {
        const writeCall = canonicalWriteCallFromMember(node.init, { fsNamespaceNames, fsPromisesNamespaceNames });
        if (node.init.computed || writeCall) {
          findings.push(finding("authority_claims_unsupported_write_alias", { writer }));
        }
      }
      if (node.id?.type === "ObjectPattern" && node.init?.type === "Identifier" && (fsNamespaceNames.has(node.init.name) || fsPromisesNamespaceNames.has(node.init.name))) {
        findings.push(finding("authority_claims_unsupported_write_destructure", { writer }));
      }
    },
    AssignmentExpression(node) {
      if (node.right?.type === "MemberExpression" && isFsLikeMember(node.right, { fsNamespaceNames, fsPromisesNamespaceNames })) {
        const writeCall = canonicalWriteCallFromMember(node.right, { fsNamespaceNames, fsPromisesNamespaceNames });
        if (node.right.computed || writeCall) {
          findings.push(finding("authority_claims_unsupported_write_alias", { writer }));
        }
      }
    },
    CallExpression(node, ancestors) {
      if (node.callee?.type === "Identifier" && namedFsBindings.has(node.callee.name)) {
        findings.push(finding("authority_claims_unsupported_direct_write_call", { writer }));
        return;
      }
      if (node.callee?.type !== "MemberExpression") {
        return;
      }
      const writeCall = canonicalWriteCallFromMember(node.callee, { fsNamespaceNames, fsPromisesNamespaceNames });
      if (!writeCall && !isFsLikeMember(node.callee, { fsNamespaceNames, fsPromisesNamespaceNames })) {
        return;
      }
      if (node.callee.computed || node.callee.optional || node.optional) {
        findings.push(finding("authority_claims_unsupported_computed_write", { writer }));
        return;
      }
      if (!writeCall) {
        return;
      }
      const enclosingFunction = functionNameFromAncestors(ancestors);
      if (!governedCalls.has(writeCall.call)) {
        findings.push(finding("authority_claims_write_call_ungoverned", {
          writer,
          function: enclosingFunction,
          call: writeCall.call
        }));
        return;
      }
      if ((writeCall.importKind === "fs" && !exactFsImport) || (writeCall.importKind === "fs_promises" && !exactFsPromisesImport)) {
        findings.push(finding("authority_claims_write_without_exact_fs_import", { writer, call: writeCall.call }));
        return;
      }
      if (!enclosingFunction) {
        findings.push(finding("authority_claims_write_function_unnamed", { writer, call: writeCall.call }));
        return;
      }
      sites.push({
        writer,
        function: enclosingFunction,
        call: writeCall.call,
        start: node.start
      });
    }
  });
  return sites;
}

function moduleSpecifier(writerPath, modulePath) {
  let relative = path.posix.relative(path.posix.dirname(writerPath), modulePath);
  if (!relative.startsWith(".")) {
    relative = `./${relative}`;
  }
  return relative;
}

function hasNamedImport(ast, exportName, expectedModule) {
  return ast.body.some((node) =>
    node.type === "ImportDeclaration"
    && node.source?.value === expectedModule
    && node.specifiers.some((specifier) =>
      specifier.type === "ImportSpecifier"
      && specifier.imported?.name === exportName
      && specifier.local?.name === exportName
    )
  );
}

function hasExportedBinding(ast, exportName) {
  return ast.body.some((node) => {
    if (node.type !== "ExportNamedDeclaration" || !node.declaration) {
      return false;
    }
    const declaration = node.declaration;
    if (declaration.type === "FunctionDeclaration") {
      return declaration.id?.name === exportName;
    }
    if (declaration.type === "VariableDeclaration") {
      return declaration.declarations.some((entry) => entry.id?.type === "Identifier" && entry.id.name === exportName);
    }
    return false;
  });
}

function patternDeclaresName(pattern, name) {
  if (!pattern) return false;
  if (pattern.type === "Identifier") return pattern.name === name;
  if (pattern.type === "RestElement") return patternDeclaresName(pattern.argument, name);
  if (pattern.type === "AssignmentPattern") return patternDeclaresName(pattern.left, name);
  if (pattern.type === "ArrayPattern") {
    return pattern.elements.some((entry) => patternDeclaresName(entry, name));
  }
  if (pattern.type === "ObjectPattern") {
    return pattern.properties.some((property) => {
      if (property.type === "RestElement") return patternDeclaresName(property.argument, name);
      return patternDeclaresName(property.value, name);
    });
  }
  return false;
}

function declarationDeclaresName(node, name) {
  if (node?.type === "VariableDeclaration") {
    return node.declarations.some((entry) => patternDeclaresName(entry.id, name));
  }
  if ((node?.type === "FunctionDeclaration" || node?.type === "ClassDeclaration") && node.id?.name === name) {
    return true;
  }
  return false;
}

function blockDeclaresName(block, name) {
  if (block?.type !== "BlockStatement" && block?.type !== "Program") return false;
  return block.body.some((entry) => declarationDeclaresName(entry, name));
}

function callIdentifierIsShadowed(ancestors, exportName) {
  for (let index = ancestors.length - 2; index >= 0; index -= 1) {
    const node = ancestors[index];
    if (node.type === "Program") {
      return false;
    }
    if (node.type === "BlockStatement" && blockDeclaresName(node, exportName)) {
      return true;
    }
    if (node.type === "CatchClause" && patternDeclaresName(node.param, exportName)) {
      return true;
    }
    if (node.type === "FunctionDeclaration" || node.type === "FunctionExpression" || node.type === "ArrowFunctionExpression") {
      if (node.params.some((param) => patternDeclaresName(param, exportName))) {
        return true;
      }
      if (node.type === "FunctionExpression" && node.id?.name === exportName) {
        return true;
      }
      if (blockDeclaresName(node.body, exportName)) {
        return true;
      }
    }
  }
  return false;
}

function collectGuardCalls(ast, exportName) {
  const calls = [];
  ancestor(ast, {
    CallExpression(node, ancestors) {
      if (
        node.callee?.type === "Identifier"
        && node.callee.name === exportName
        && !callIdentifierIsShadowed(ancestors, exportName)
      ) {
        const funcName = functionNameFromAncestors(ancestors);
        calls.push({
          function: funcName,
          start: node.start
        });
      }
    }
  });
  return calls;
}

function hasDirectCall(ast, exportName) {
  return collectGuardCalls(ast, exportName).length > 0;
}

function siteSelector(site) {
  return `${site.writer}\0${site.function}\0${site.call}`;
}

function validateSiteBasics(raw, field, allowedKeys, findings) {
  if (!hasOnlyKeys(raw, allowedKeys, field, findings)) {
    return null;
  }
  if (typeof raw.id !== "string" || !ID_PATTERN.test(raw.id)) {
    findings.push(finding("authority_claims_invalid_id", { field: `${field}.id` }));
    return null;
  }
  if (typeof raw.writer !== "string" || !SAFE_RELATIVE_PATH.test(raw.writer) || !raw.writer.endsWith(".js")) {
    findings.push(finding("authority_claims_unsafe_path", { field: `${field}.writer` }));
    return null;
  }
  if (typeof raw.function !== "string" || !FUNCTION_PATTERN.test(raw.function)) {
    findings.push(finding("authority_claims_invalid_function", { site_id: raw.id }));
    return null;
  }
  if (typeof raw.call !== "string" || !CALL_PATTERN.test(raw.call)) {
    findings.push(finding("authority_claims_invalid_write_call", { site_id: raw.id }));
    return null;
  }
  return {
    id: raw.id,
    writer: raw.writer,
    function: raw.function,
    call: raw.call
  };
}

export function checkAuthorityClaims({
  root = process.cwd(),
  registryPath = "authority-claims.json",
  maxSourceFiles = MAX_SOURCE_FILES
} = {}) {
  const resolvedRoot = path.resolve(root);
  const findings = [];
  let rootStat;
  try {
    rootStat = fs.lstatSync(resolvedRoot);
  } catch {
    rootStat = null;
  }
  if (!rootStat?.isDirectory() || rootStat.isSymbolicLink()) {
    findings.push(finding("authority_claims_root_invalid"));
    return buildReport(findings, [], [], []);
  }

  const registry = parseRegistry(resolvedRoot, registryPath, findings);
  if (registry === null) {
    return buildReport(findings, [], [], []);
  }

  const sourceRoots = sortedUniqueStrings(
    registry.governed_source_roots,
    "registry.governed_source_roots",
    findings,
    { max: MAX_SOURCE_ROOTS, pattern: SAFE_RELATIVE_PATH }
  );
  const governedWriteCalls = sortedUniqueStrings(
    registry.governed_write_calls,
    "registry.governed_write_calls",
    findings,
    { max: 32, pattern: CALL_PATTERN }
  );
  const governedCallSet = new Set(governedWriteCalls);
  if (!REQUIRED_GOVERNED_CALLS.every((call) => governedCallSet.has(call))) {
    findings.push(finding("authority_claims_governed_calls_incomplete"));
  }

  const sourceFiles = discoverSourceFiles(resolvedRoot, sourceRoots, findings, { maxSourceFiles });
  const modules = new Map();
  const discoveredSites = [];
  for (const writer of sourceFiles) {
    const source = readRegularFile(resolvedRoot, writer, `source:${writer}`, findings, { suffix: ".js" });
    if (source === null) {
      continue;
    }
    const ast = parseModule(source, writer, findings);
    if (ast === null) {
      continue;
    }
    modules.set(writer, ast);
    discoveredSites.push(...scanWriterAst({
      writer,
      ast,
      governedCalls: governedCallSet,
      findings
    }));
  }

  const rawClaims = Array.isArray(registry.claims) ? registry.claims : [];
  if (rawClaims.length === 0 || rawClaims.length > MAX_CLAIMS) {
    findings.push(finding("authority_claims_invalid_array", { field: "registry.claims" }));
  }
  const claims = new Map();
  const claimIds = [];
  for (let index = 0; index < rawClaims.slice(0, MAX_CLAIMS).length; index += 1) {
    const raw = rawClaims[index];
    const field = `registry.claims[${index}]`;
    if (!hasOnlyKeys(raw, CLAIM_KEYS, field, findings)) {
      continue;
    }
    if (typeof raw.id !== "string" || !ID_PATTERN.test(raw.id)) {
      findings.push(finding("authority_claims_invalid_id", { field: `${field}.id` }));
      continue;
    }
    if (claims.has(raw.id)) {
      findings.push(finding("authority_claims_duplicate_claim", { claim_id: raw.id }));
      continue;
    }
    if (!hasOnlyKeys(raw.computed_by, COMPUTED_BY_KEYS, `${field}.computed_by`, findings)) {
      continue;
    }
    const modulePath = raw.computed_by.module;
    const exportName = raw.computed_by.export;
    if (typeof modulePath !== "string" || !SAFE_RELATIVE_PATH.test(modulePath) || !modulePath.endsWith(".js")) {
      findings.push(finding("authority_claims_unsafe_path", { field: `${field}.computed_by.module` }));
      continue;
    }
    if (typeof exportName !== "string" || !EXPORT_PATTERN.test(exportName)) {
      findings.push(finding("authority_claims_invalid_export", { claim_id: raw.id }));
      continue;
    }
    const writers = sortedUniqueStrings(
      raw.applies_to_writers,
      `claim:${raw.id}:applies_to_writers`,
      findings,
      { max: MAX_SOURCE_FILES, pattern: SAFE_RELATIVE_PATH }
    );
    const guardedCalls = sortedUniqueStrings(
      raw.guarded_write_calls,
      `claim:${raw.id}:guarded_write_calls`,
      findings,
      { max: 16, pattern: CALL_PATTERN }
    );
    const testSource = readRegularFile(
      resolvedRoot,
      raw.required_test,
      `claim:${raw.id}:required_test`,
      findings,
      { suffix: SELF_ISSUED_SUFFIX }
    );
    if (testSource !== null && !testSource.includes(raw.id)) {
      findings.push(finding("authority_claims_test_binding_missing", {
        claim_id: raw.id,
        test: raw.required_test
      }));
    }
    const guardAst = modules.get(modulePath);
    if (!guardAst || !hasExportedBinding(guardAst, exportName)) {
      findings.push(finding("authority_claims_export_missing", {
        claim_id: raw.id,
        module: modulePath,
        export: exportName
      }));
    }
    for (const writer of writers) {
      const writerAst = modules.get(writer);
      if (!writerAst) {
        findings.push(finding("authority_claims_writer_unavailable", {
          claim_id: raw.id,
          writer
        }));
        continue;
      }
      const expectedModule = moduleSpecifier(writer, modulePath);
      if (writer !== modulePath && !hasNamedImport(writerAst, exportName, expectedModule)) {
        findings.push(finding("authority_claims_import_missing", {
          claim_id: raw.id,
          writer,
          export: exportName
        }));
      }
      const guardCalls = collectGuardCalls(writerAst, exportName);
      if (guardCalls.length === 0) {
        findings.push(finding("authority_claims_guard_call_missing", {
          claim_id: raw.id,
          writer,
          export: exportName
        }));
      } else {
        const writerSites = discoveredSites.filter((s) => s.writer === writer);
        for (const site of writerSites) {
          const sameFuncGuards = guardCalls.filter((g) => g.function === site.function);
          if (sameFuncGuards.length > 0) {
            const hasPrior = sameFuncGuards.some((g) => g.start < site.start);
            if (!hasPrior) {
              findings.push(finding("authority_claims_guard_order_invalid", {
                claim_id: raw.id,
                writer,
                function: site.function,
                export: exportName
              }));
            }
          }
        }
      }
    }
    claims.set(raw.id, {
      id: raw.id,
      writers: new Set(writers),
      guardedCalls: new Set(guardedCalls)
    });
    claimIds.push(raw.id);
  }

  const rawWriteSites = Array.isArray(registry.write_sites) ? registry.write_sites : [];
  const rawNonPublicationSites = Array.isArray(registry.non_publication_sites)
    ? registry.non_publication_sites
    : [];
  if (rawWriteSites.length === 0 || rawWriteSites.length > MAX_SITES) {
    findings.push(finding("authority_claims_invalid_array", { field: "registry.write_sites" }));
  }
  if (rawNonPublicationSites.length > MAX_SITES) {
    findings.push(finding("authority_claims_invalid_array", { field: "registry.non_publication_sites" }));
  }

  const registeredSites = [];
  const siteIds = new Set();
  const selectors = new Set();
  for (let index = 0; index < rawWriteSites.slice(0, MAX_SITES).length; index += 1) {
    const raw = rawWriteSites[index];
    const field = `registry.write_sites[${index}]`;
    const site = validateSiteBasics(raw, field, WRITE_SITE_KEYS, findings);
    if (!site) {
      continue;
    }
    if (siteIds.has(site.id)) {
      findings.push(finding("authority_claims_duplicate_site", { site_id: site.id }));
      continue;
    }
    siteIds.add(site.id);
    const selector = siteSelector(site);
    if (selectors.has(selector)) {
      findings.push(finding("authority_claims_conflicting_site", { site_id: site.id }));
      continue;
    }
    selectors.add(selector);
    const requiredClaims = sortedUniqueStrings(
      raw.claims,
      `site:${site.id}:claims`,
      findings,
      { max: MAX_CLAIMS, pattern: ID_PATTERN }
    );
    for (const claimId of requiredClaims) {
      const claim = claims.get(claimId);
      if (!claim) {
        findings.push(finding("authority_claims_site_claim_unknown", {
          site_id: site.id,
          claim_id: claimId
        }));
        continue;
      }
      if (!claim.writers.has(site.writer)) {
        findings.push(finding("authority_claims_site_writer_mismatch", {
          site_id: site.id,
          claim_id: claimId,
          writer: site.writer
        }));
      }
      if (!claim.guardedCalls.has(site.call)) {
        findings.push(finding("authority_claims_site_call_mismatch", {
          site_id: site.id,
          claim_id: claimId,
          call: site.call
        }));
      }
    }
    registeredSites.push({ ...site, claims: requiredClaims, kind: "governed" });
  }

  for (let index = 0; index < rawNonPublicationSites.slice(0, MAX_SITES).length; index += 1) {
    const raw = rawNonPublicationSites[index];
    const field = `registry.non_publication_sites[${index}]`;
    const site = validateSiteBasics(raw, field, NON_PUBLICATION_SITE_KEYS, findings);
    if (!site) {
      continue;
    }
    if (siteIds.has(site.id)) {
      findings.push(finding("authority_claims_duplicate_site", { site_id: site.id }));
      continue;
    }
    siteIds.add(site.id);
    const selector = siteSelector(site);
    if (selectors.has(selector)) {
      findings.push(finding("authority_claims_conflicting_site", { site_id: site.id }));
      continue;
    }
    selectors.add(selector);
    if (!ALLOWED_NON_PUBLICATION_REASONS.has(raw.reason_code)) {
      findings.push(finding("authority_claims_non_publication_reason_invalid", {
        site_id: site.id
      }));
    }
    const testSource = readRegularFile(
      resolvedRoot,
      raw.required_test,
      `site:${site.id}:required_test`,
      findings,
      { suffix: SELF_ISSUED_SUFFIX }
    );
    if (testSource !== null && !testSource.includes(site.id)) {
      findings.push(finding("authority_claims_site_test_binding_missing", {
        site_id: site.id,
        test: raw.required_test
      }));
    }
    registeredSites.push({
      ...site,
      kind: "non_publication",
      reason_code: raw.reason_code
    });
  }

  const discoveredBySelector = new Map();
  for (const site of discoveredSites) {
    const selector = siteSelector(site);
    const matches = discoveredBySelector.get(selector) ?? [];
    matches.push(site);
    discoveredBySelector.set(selector, matches);
  }
  const registeredBySelector = new Map(
    registeredSites.map((site) => [siteSelector(site), site])
  );

  for (const site of registeredSites) {
    const matches = discoveredBySelector.get(siteSelector(site)) ?? [];
    if (matches.length === 0) {
      findings.push(finding("authority_claims_write_site_missing", {
        site_id: site.id,
        writer: site.writer,
        function: site.function,
        call: site.call
      }));
    } else if (matches.length > 1) {
      findings.push(finding("authority_claims_write_site_ambiguous", {
        site_id: site.id,
        writer: site.writer,
        function: site.function,
        call: site.call,
        occurrence_count: matches.length
      }));
    }
  }
  for (const site of discoveredSites) {
    if (!registeredBySelector.has(siteSelector(site))) {
      findings.push(finding("authority_claims_write_site_unregistered", site));
    }
  }

  return buildReport(
    findings,
    claimIds,
    registeredSites.map((site) => site.id),
    sourceFiles
  );
}

function buildReport(inputFindings, claims, sites, sourceFiles) {
  const truncated = inputFindings.length > MAX_FINDINGS;
  const allFindings = truncated
    ? [
      ...inputFindings.slice(0, MAX_FINDINGS - 1),
      finding("authority_claims_findings_truncated", { observed: inputFindings.length, limit: MAX_FINDINGS })
    ].sort((left, right) => JSON.stringify(left).localeCompare(JSON.stringify(right)))
    : inputFindings
      .slice()
      .sort((left, right) => JSON.stringify(left).localeCompare(JSON.stringify(right)));
  return {
    ok: allFindings.length === 0 && !truncated,
    type: REPORT_TYPE,
    schema_version: 1,
    status: allFindings.length === 0 ? "pass" : "fail",
    summary: {
      claim_count: claims.length,
      site_count: sites.length,
      source_file_count: sourceFiles.length,
      finding_count: allFindings.length,
      finding_count_total: inputFindings.length,
      truncated
    },
    claims: [...claims].sort(),
    sites: [...sites].sort(),
    findings: allFindings,
    authority: "bounded_conformance_only",
    not_authority_for: [
      "arbitrary_call_graph_proof",
      "runtime_write_success",
      "security_judgment",
      "merge",
      "release",
      "workflow"
    ]
  };
}
