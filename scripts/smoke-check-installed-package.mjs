#!/usr/bin/env node
//
// Proves an atteguard release is installable and importable the same way a
// real external consumer would experience it: pack a real tarball from the
// current tree, npm-install it into a prefix that has no relation to this
// repo's own node_modules or working tree, then import every documented
// subpath export from *inside that installed location* and call one
// representative, side-effect-free function from each. A source-tree unit
// test proves the code works; this proves the *published package shape*
// (package.json "exports", "files") actually resolves once installed.
//
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const SUBPATH_CHECKS = [
  { subpath: "path-safety", expr: "mod.isPathInside('/a/b', '/a') === true" },
  { subpath: "text-safety", expr: "Array.isArray(mod.findSensitiveText('hello world'))" },
  { subpath: "command-safety", expr: "mod.isPlainObject({}) === true" },
  { subpath: "signing", expr: "typeof mod.canonicalJson({ a: 1 }) === 'string'" },
  { subpath: "authority", expr: "typeof mod.checkAuthorityClaims({ root: authorityRoot }) === 'object'" },
  { subpath: "telemetry", expr: "typeof mod.validateDiagnosticEvent({}).ok === 'boolean'" },
  { subpath: "git-safety", expr: "mod.gitStatusPorcelainSafe(authorityRoot).available === false" },
  { subpath: "cli-safety", expr: "typeof mod.validateCliFlags({}).ok === 'boolean'" }
];

const sourceRoot = process.cwd();
const workDir = fs.mkdtempSync(path.join(os.tmpdir(), "atteguard-smoke-"));
const packDir = path.join(workDir, "pack");
const installPrefix = path.join(workDir, "install");
fs.mkdirSync(packDir, { recursive: true });
fs.mkdirSync(installPrefix, { recursive: true });

const env = { ...process.env, NPM_CONFIG_CACHE: path.join(workDir, "npm-cache") };

const pack = spawnSync(
  "npm",
  ["pack", "--json", "--pack-destination", packDir],
  { cwd: sourceRoot, encoding: "utf8", shell: false, env }
);
if (pack.status !== 0) {
  fail("pack_failed", redact(pack.stderr));
}

let packInfo;
try {
  packInfo = JSON.parse(pack.stdout)[0];
} catch (error) {
  fail("pack_output_invalid", error.message);
}
if (!packInfo || typeof packInfo.filename !== "string") {
  fail("pack_output_invalid", "npm pack --json did not report a filename");
}
const tarballPath = path.join(packDir, packInfo.filename);

const install = spawnSync(
  "npm",
  ["install", tarballPath, "--prefix", installPrefix, "--ignore-scripts", "--no-save"],
  { cwd: workDir, encoding: "utf8", shell: false, env }
);
if (install.status !== 0) {
  fail("install_failed", redact(install.stderr));
}

const installedPackageRoot = path.join(installPrefix, "node_modules", "atteguard");
if (!fs.existsSync(installedPackageRoot)) {
  fail("installed_package_missing", `expected ${installedPackageRoot} after install`);
}

const entryPath = path.join(installPrefix, "smoke-entry.mjs");
fs.writeFileSync(entryPath, buildEntryScript());

const check = spawnSync(process.execPath, [entryPath], {
  cwd: installPrefix,
  encoding: "utf8",
  shell: false
});
if (check.status !== 0) {
  fail("subpath_check_failed", redact(check.stderr || check.stdout));
}

let checkResult;
try {
  checkResult = JSON.parse(check.stdout);
} catch (error) {
  fail("subpath_check_output_invalid", error.message);
}
if (!checkResult.ok) {
  fail("subpath_check_failed", JSON.stringify(checkResult.failures));
}

process.stdout.write(
  `${JSON.stringify(
    {
      type: "atteguard.installed_package_smoke.v1",
      schema_version: 1,
      ok: true,
      tarball: packInfo.filename,
      installed_prefix: installPrefix,
      checked_exports: checkResult.checked
    },
    null,
    2
  )}\n`
);

function buildEntryScript() {
  const cases = SUBPATH_CHECKS.map(
    ({ subpath, expr }) => `
  try {
    const mod = await import("atteguard/${subpath}");
    if (!(${expr})) {
      failures.push({ subpath: "${subpath}", reason: "unexpected_result" });
    } else {
      checked.push("${subpath}");
    }
  } catch (error) {
    failures.push({ subpath: "${subpath}", reason: error.message });
  }`
  ).join("\n");

  return [
    "const authorityRoot = process.cwd();",
    "const failures = [];",
    "const checked = [];",
    "(async () => {",
    cases,
    "  process.stdout.write(JSON.stringify({ ok: failures.length === 0, checked, failures }));",
    "  process.exitCode = failures.length === 0 ? 0 : 1;",
    "})();",
    ""
  ].join("\n");
}

function fail(code, detail, extra = {}) {
  process.stdout.write(
    `${JSON.stringify({
      type: "atteguard.installed_package_smoke.v1",
      schema_version: 1,
      ok: false,
      code,
      detail,
      ...extra
    })}\n`
  );
  process.exit(1);
}

function redact(text) {
  const value = String(text || "").trim();
  return process.env.HOME ? value.split(process.env.HOME).join("~") : value;
}
