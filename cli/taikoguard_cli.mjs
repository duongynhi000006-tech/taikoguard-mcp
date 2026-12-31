#!/usr/bin/env node
// SPDX-License-Identifier: MIT
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { ANALYZER_VERSION, TAIKOGUARD_RULES, analyzeTaikoSource, toSarif210 } from "../lib/taiko_static_analyzer.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const STAGE_ROOT = path.resolve(HERE, "..");
const FORBIDDEN_ENV = ["VAST_API_KEY", "RUNPOD_API_KEY", "LAMBDA_API_KEY", "PAPER_SPACE_KEY"];

function main() {
  for (const k of FORBIDDEN_ENV) {
    if (process.env[k]) {
      console.error(`FORBIDDEN_ENV:${k}`);
      process.exit(2);
    }
  }
  const args = process.argv.slice(2);
  if (args.length === 0 || args.includes("--help")) {
    console.log("Usage: node cli/taikoguard_cli.mjs [--self-test | --audit <file> | --sarif <file> | --list-rules | --version | --help]");
    process.exit(0);
  }
  if (args[0] === "--version") {
    console.log(ANALYZER_VERSION);
    process.exit(0);
  }
  if (args[0] === "--list-rules") {
    console.log(JSON.stringify({ version: ANALYZER_VERSION, rules_count: TAIKOGUARD_RULES.length, rules: TAIKOGUARD_RULES }, null, 2));
    process.exit(0);
  }
  if (args[0] === "--self-test") {
    const vulnSrc = fs.readFileSync(path.join(STAGE_ROOT, "fixtures", "vulnerable_taiko_bridge_vault.sol"), "utf8");
    const hardSrc = fs.readFileSync(path.join(STAGE_ROOT, "fixtures", "hardened_taiko_bridge_vault.sol"), "utf8");
    const vuln = analyzeTaikoSource(vulnSrc, { filename: "fixtures/vulnerable_taiko_bridge_vault.sol" });
    const hard = analyzeTaikoSource(hardSrc, { filename: "fixtures/hardened_taiko_bridge_vault.sol" });
    const sarif = toSarif210(vuln);
    const ok =
      vuln.unique_rules_triggered === 16 &&
      vuln.security_score === 0 &&
      hard.findings_count === 0 &&
      hard.security_score === 100 &&
      sarif.version === "2.1.0" &&
      sarif.runs[0].results.length === vuln.findings_count;
    console.log(JSON.stringify({
      ok,
      version: ANALYZER_VERSION,
      rules_total: TAIKOGUARD_RULES.length,
      vulnerable_unique_rules_caught: vuln.unique_rules_triggered,
      vulnerable_findings_count: vuln.findings_count,
      vulnerable_security_score: vuln.security_score,
      hardened_findings_count: hard.findings_count,
      hardened_security_score: hard.security_score,
      sarif_results: sarif.runs[0].results.length
    }, null, 2));
    process.exit(ok ? 0 : 1);
  }
  if ((args[0] === "--audit" || args[0] === "--sarif") && args[1]) {
    const filePath = path.resolve(args[1]);
    const src = fs.readFileSync(filePath, "utf8");
    const report = analyzeTaikoSource(src, { filename: path.basename(filePath) });
    const out = args[0] === "--sarif" ? toSarif210(report) : report;
    console.log(JSON.stringify(out, null, 2));
    process.exit(0);
  }
  console.error(`UNKNOWN_OR_INVALID_ARGS:${args.join(" ")}`);
  process.exit(2);
}

main();
