#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const VERSION = "1.0.0";
const HERE = path.dirname(fileURLToPath(import.meta.url));
const STAGE_ROOT = path.resolve(HERE, "..");
const FORBIDDEN_ENV = ["VAST_API_KEY", "RUNPOD_API_KEY", "LAMBDA_API_KEY", "PAPER_SPACE_KEY"];

function sha256File(p) {
  return crypto.createHash("sha256").update(fs.readFileSync(p)).digest("hex");
}

function walkFiles(dir, relPrefix = "", out = []) {
  for (const ent of fs
    .readdirSync(dir, { withFileTypes: true })
    .sort((a, b) => a.name.localeCompare(b.name))) {
    const full = path.join(dir, ent.name);
    const rel = relPrefix ? `${relPrefix}/${ent.name}` : ent.name;
    if (ent.isSymbolicLink()) throw new Error(`SYMLINK_FORBIDDEN:${rel}`);
    if (ent.isDirectory()) {
      if (ent.name === ".git") continue;
      walkFiles(full, rel, out);
    } else if (ent.isFile()) {
      out.push(rel);
    }
  }
  return out;
}

function buildHygieneRules() {
  const winDrive = new RegExp("\\b[C-E]:\\\\", "i");
  const unixHost = new RegExp("(?:^|[\\s\"'`(])(?:/" + "opt/|/" + "root/)", "i");
  const legacyTaint = new RegExp(
    [
      ["web3-", "9grants"].join(""),
      ["antibot-", "scraper"].join(""),
      ["workers", ".dev"].join(""),
      ["list_", "ecosystems"].join(""),
      ["scan_", "source"].join(""),
      ["api", "fy"].join(""),
      ["rapid", "api"].join("")
    ].join("|"),
    "i"
  );
  const crossChain = new RegExp(
    "\\b(?:" +
      [
        ["arbi", "trum"].join(""),
        ["stark", "net"].join(""),
        ["cai", "ro"].join(""),
        ["ap", "tos"].join(""),
        ["sol", "ana"].join(""),
        ["z", "cash"].join(""),
        ["al", "eo"].join(""),
        ["mi", "na"].join(""),
        ["te", "zos"].join("")
      ].join("|") +
      ")\\b",
    "i"
  );
  const bannedTz = new RegExp(
    "\\b(?:" + ["I", "CT"].join("") + "|" + ["U", "TC"].join("") + "|" + ["P", "ST"].join("") + ")\\b"
  );
  const domSink = new RegExp(
    ["inner", "HTML"].join("") + "|" + ["outer", "HTML"].join("") + "|" + ["insertAdjacent", "HTML"].join("")
  );
  const secretToken = new RegExp(
    "(?:" +
      ["github_", "pat_"].join("") +
      "[A-Za-z0-9_]{16,}|" +
      ["gh", "p_"].join("") +
      "[A-Za-z0-9]{20,}|" +
      ["AI", "za"].join("") +
      "[A-Za-z0-9_-]{25,}|" +
      ["sk", "-"].join("") +
      "[A-Za-z0-9]{24,})"
  );
  const ipv4Pub = /\b(?!127\.0\.0\.1\b|0\.0\.0\.0\b)(?:(?:1\d\d|2[0-4]\d|25[0-5]|[1-9]?\d)\.){3}(?:1\d\d|2[0-4]\d|25[0-5]|[1-9]?\d)\b/;
  return [
    { name: "windows_host_path", rx: winDrive },
    { name: "unix_internal_path", rx: unixHost },
    { name: "legacy_multi_chain_taint", rx: legacyTaint },
    { name: "cross_chain_contamination", rx: crossChain },
    { name: "banned_timezone_label", rx: bannedTz },
    { name: "dom_html_sink", rx: domSink },
    { name: "secret_token_pattern", rx: secretToken },
    { name: "non_loopback_ipv4", rx: ipv4Pub }
  ];
}

function verifyStage() {
  const failures = [];
  const opsecHits = [];
  const gitPresent = fs.existsSync(path.join(STAGE_ROOT, ".git"));
  if (gitPresent) failures.push("GIT_DIR_PRESENT");

  let files = [];
  try {
    files = walkFiles(STAGE_ROOT);
  } catch (err) {
    failures.push(String(err.message || err));
  }

  const sumsPath = path.join(STAGE_ROOT, "SHA256SUMS.txt");
  const tracked = new Map();
  let shaMismatches = 0;
  if (!fs.existsSync(sumsPath)) {
    failures.push("MISSING_SHA256SUMS_TXT");
  } else {
    const raw = fs.readFileSync(sumsPath, "utf8");
    if (raw.includes("\r\n")) failures.push("CRLF_IN_SHA256SUMS");
    for (const line of raw.split("\n")) {
      if (!line.trim()) continue;
      const m = /^([0-9a-f]{64})  (.+)$/.exec(line);
      if (!m) {
        failures.push(`MALFORMED_SHA256SUMS:${line}`);
        continue;
      }
      tracked.set(m[2], m[1]);
    }
    const diskNonSums = files.filter((f) => f !== "SHA256SUMS.txt").sort();
    const manifestKeys = [...tracked.keys()].sort();
    if (JSON.stringify(diskNonSums) !== JSON.stringify(manifestKeys)) {
      failures.push(`MANIFEST_DRIFT:disk=${diskNonSums.length},manifest=${manifestKeys.length}`);
    }
    for (const [rel, expected] of tracked.entries()) {
      const full = path.join(STAGE_ROOT, rel);
      if (!fs.existsSync(full) || sha256File(full) !== expected) {
        shaMismatches += 1;
        failures.push(`SHA256_MISMATCH:${rel}`);
      }
    }
  }

  const rules = buildHygieneRules();
  for (const rel of files) {
    const full = path.join(STAGE_ROOT, rel);
    const content = fs.readFileSync(full, "utf8");
    if (content.includes("\r\n")) failures.push(`CRLF_DETECTED:${rel}`);
    if (rel === "SHA256SUMS.txt") continue;
    for (const r of rules) {
      if (r.rx.test(content)) opsecHits.push(`${r.name}:${rel}`);
    }
  }

  const hdr = fs.readFileSync(path.join(STAGE_ROOT, "public", "_headers"), "utf8");
  const html = fs.readFileSync(path.join(STAGE_ROOT, "public", "index.html"), "utf8");
  const cspStrictOk =
    hdr.includes("default-src 'none'") &&
    !/<script(?![^>]*\bsrc=)/i.test(html) &&
    !/\son[a-z]+\s*=/i.test(html);
  if (!cspStrictOk) failures.push("CSP_STRICT_CHECK_FAILED");

  const st = spawnSync(
    process.execPath,
    [path.join(STAGE_ROOT, "cli", "taikoguard_cli.mjs"), "--self-test"],
    { cwd: STAGE_ROOT, encoding: "utf8" }
  );
  if (st.status !== 0) failures.push(`SELF_TEST_FAILED:${st.stderr.trim()}`);

  return {
    ok: failures.length === 0 && opsecHits.length === 0,
    version: VERSION,
    ecosystem: "taiko",
    tracked_files: tracked.size,
    total_files: files.length,
    sha256_mismatches: shaMismatches,
    git_dir_present: gitPresent,
    csp_strict_ok: cspStrictOk,
    opsec_warning_count: opsecHits.length,
    opsec_hits: opsecHits,
    failures
  };
}

function main() {
  for (const k of FORBIDDEN_ENV) {
    if (process.env[k]) {
      console.error(`FORBIDDEN_ENV:${k}`);
      process.exit(2);
    }
  }
  const args = process.argv.slice(2);
  if (args.length === 0 || args.includes("--help")) {
    console.log("Usage: node cli/verify_taikoguard_public_stage.mjs [--verify-stage | --version | --help]");
    process.exit(0);
  }
  const allowed = new Set(["--verify-stage", "--version", "--help"]);
  for (const a of args) {
    if (!allowed.has(a)) {
      console.error(`UNKNOWN_FLAG:${a}`);
      process.exit(2);
    }
  }
  if (args.includes("--version")) {
    console.log(VERSION);
    process.exit(0);
  }
  const res = verifyStage();
  console.log(JSON.stringify(res, null, 2));
  process.exit(res.ok ? 0 : 1);
}

main();
