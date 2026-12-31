// SPDX-License-Identifier: MIT
/**
 * TaikoGuard-MCP v1.0.0 — Zero-Dependency Taiko Based-Rollup & Preconfirmation Static Security Analyzer
 * 16 Taiko-native Solidity / SignalService / IBridge / Anchor / Preconfirmation detectors (TK-01..TK-16).
 * Pure ESM (Node >= 20), 0 external dependencies, 0 outbound network calls, OASIS SARIF 2.1.0 export.
 */

export const ANALYZER_VERSION = "1.0.0";

export const TAIKOGUARD_RULES = Object.freeze([
  {
    id: "TK-01",
    severity: "CRITICAL",
    cwe: "CWE-345",
    title: "Unverified SignalService Cross-Chain Claim",
    description: "Cross-chain claim or message processor reads signal proof without calling verifySignalReceived / isMessageReceived.",
    remediation: "Verify every cross-chain proof via ISignalService.verifySignalReceived(...) or IBridge.isMessageReceived(...) before mutating state."
  },
  {
    id: "TK-02",
    severity: "CRITICAL",
    cwe: "CWE-284",
    title: "Missing onlyFromNamed / Bridge Caller Authorization",
    description: "onMessageInvocation or privileged bridge callback lacks onlyFromNamed(\"bridge\") or msg.sender == address(bridge) guard.",
    remediation: "Restrict bridge callbacks strictly with onlyFromNamed(\"bridge\") or explicit require(msg.sender == bridge)."
  },
  {
    id: "TK-03",
    severity: "CRITICAL",
    cwe: "CWE-290",
    title: "Unchecked IBridge.Message srcChainId / srcOwner Spoofing",
    description: "onMessageInvocation trusts cross-chain payload without validating ctx.srcChainId and ctx.srcOwner (or ctx.sender).",
    remediation: "Fetch IBridge.Context via bridge.context() and validate both ctx.srcChainId and trusted remote ctx.sender / srcOwner."
  },
  {
    id: "TK-04",
    severity: "CRITICAL",
    cwe: "CWE-755",
    title: "Missing Failure/Recall Refund Handler in Cross-Chain Vault",
    description: "Contract invokes bridge.sendMessage with value/tokens without implementing onMessageRecalled or explicit refundTo recovery.",
    remediation: "Implement IRecallableSender.onMessageRecalled(...) and validate non-zero message.refundTo so failed L2 deliveries never lock user funds."
  },
  {
    id: "TK-05",
    severity: "HIGH",
    cwe: "CWE-330",
    title: "Preconfirmation-Unsafe block.prevrandao / block.timestamp Dependency",
    description: "Uses block.prevrandao or modulo block.timestamp under Taiko based sequencing and sub-slot preconfirmations where multiple L2 blocks share L1 state.",
    remediation: "Avoid block.prevrandao or timestamp modulo for randomness/ordering; use commit-reveal or verifiable VRF for fair outcomes."
  },
  {
    id: "TK-06",
    severity: "HIGH",
    cwe: "CWE-285",
    title: "Unrestricted TaikoAnchor / GoldenTouch Privileged Entrypoint",
    description: "Anchor-synchronizing function lacks GOLDEN_TOUCH_ADDRESS / ITaikoAnchor caller check.",
    remediation: "Verify msg.sender == GOLDEN_TOUCH_ADDRESS or delegate strictly through ITaikoAnchor."
  },
  {
    id: "TK-07",
    severity: "HIGH",
    cwe: "CWE-682",
    title: "Hardcoded L1 Chain ID or 12-Second Block Cadence Assumption",
    description: "Hardcodes Ethereum L1 chain ID 1 or 12s block-time math incompatible with Taiko mainnet (167000) / preconfirmation block times.",
    remediation: "Use block.chainid dynamically (167000 Taiko Alethia / 167009 Hekla) and timestamp deltas instead of hardcoded 12-second block counts."
  },
  {
    id: "TK-08",
    severity: "HIGH",
    cwe: "CWE-665",
    title: "Unprotected UUPS Upgrade or EssentialContract Re-Initialization",
    description: "_authorizeUpgrade or init/__Essential_init lacks onlyOwner / initializer modifier.",
    remediation: "Guard _authorizeUpgrade with onlyOwner and initialize functions with OpenZeppelin initializer / reinitializer modifiers."
  },
  {
    id: "TK-09",
    severity: "HIGH",
    cwe: "CWE-841",
    title: "Cross-Chain Callback Checks-Effects-Interactions Reentrancy",
    description: "External low-level .call{value:...} executes before updating processed/balance state in bridge handler.",
    remediation: "Mark processed[msgHash] = true and debit balances BEFORE making external .call transfers, and apply nonReentrant."
  },
  {
    id: "TK-10",
    severity: "HIGH",
    cwe: "CWE-400",
    title: "Unbounded or Zero gasLimit in IBridge.sendMessage",
    description: "IBridge.Message constructs gasLimit: 0 or skips upper/lower gasLimit bounds, risking automatic retry failure or relayer DoS.",
    remediation: "Enforce explicit min/max gasLimit bounds on every IBridge.Message dispatch."
  },
  {
    id: "TK-11",
    severity: "MEDIUM",
    cwe: "CWE-252",
    title: "Unchecked ERC-20 transfer / transferFrom Return Value",
    description: "Raw IERC20 transfer/transferFrom call without SafeERC20 or explicit bool return check in Taiko token vault.",
    remediation: "Use SafeERC20.safeTransfer / safeTransferFrom or assert the returned boolean."
  },
  {
    id: "TK-12",
    severity: "MEDIUM",
    cwe: "CWE-20",
    title: "Missing Zero-Address Validation on destOwner / refundTo",
    description: "Bridge message dispatch assigns destOwner or refundTo without verifying non-zero address.",
    remediation: "Require destOwner != address(0) and refundTo != address(0) prior to bridge.sendMessage."
  },
  {
    id: "TK-13",
    severity: "MEDIUM",
    cwe: "CWE-477",
    title: "tx.origin Authentication Incompatible with Smart Accounts",
    description: "Uses tx.origin for authorization, breaking EIP-4337 / EIP-7702 smart accounts and enabling phishing relays.",
    remediation: "Authenticate strictly via msg.sender or validated bridge context."
  },
  {
    id: "TK-14",
    severity: "MEDIUM",
    cwe: "CWE-191",
    title: "Unvalidated Relayer Fee Accounting on Bridge Dispatch",
    description: "Bridge message sets fee without verifying msg.value >= message.value + message.fee.",
    remediation: "Assert msg.value == message.value + message.fee before forwarding value to IBridge."
  },
  {
    id: "TK-15",
    severity: "LOW",
    cwe: "CWE-1104",
    title: "Floating Solidity Pragma or Legacy selfdestruct Usage",
    description: "Uses floating ^0.8.x compiler pragma or deprecated selfdestruct (EIP-6780 behavior).",
    remediation: "Pin an exact compiler pragma (e.g., pragma solidity 0.8.24;) and avoid selfdestruct."
  },
  {
    id: "TK-16",
    severity: "LOW",
    cwe: "CWE-778",
    title: "Missing Audit Event on Privileged Bridge Configuration Update",
    description: "Privileged setter mutating bridge, signalService, or remoteVault address without emitting an event.",
    remediation: "Emit a dedicated indexed event whenever bridge, signalService, or trusted remote addresses change."
  }
]);

const RULE_BY_ID = new Map(TAIKOGUARD_RULES.map((r) => [r.id, r]));
const WEIGHTS = { CRITICAL: 25, HIGH: 15, MEDIUM: 8, LOW: 4 };

export function stripSolidityCommentsPreserveLines(source) {
  let out = "";
  let i = 0;
  const n = source.length;
  let inSingle = false;
  let inDouble = false;
  while (i < n) {
    const ch = source[i];
    const next = i + 1 < n ? source[i + 1] : "";
    if (inSingle) {
      out += ch;
      if (ch === "\\" && i + 1 < n) {
        out += source[i + 1];
        i += 2;
        continue;
      }
      if (ch === "'") inSingle = false;
      i += 1;
      continue;
    }
    if (inDouble) {
      out += ch;
      if (ch === "\\" && i + 1 < n) {
        out += source[i + 1];
        i += 2;
        continue;
      }
      if (ch === '"') inDouble = false;
      i += 1;
      continue;
    }
    if (ch === "/" && next === "/") {
      while (i < n && source[i] !== "\n") i += 1;
      continue;
    }
    if (ch === "/" && next === "*") {
      i += 2;
      while (i < n) {
        if (source[i] === "*" && i + 1 < n && source[i + 1] === "/") {
          i += 2;
          break;
        }
        if (source[i] === "\n") out += "\n";
        i += 1;
      }
      continue;
    }
    if (ch === "'") inSingle = true;
    else if (ch === '"') inDouble = true;
    out += ch;
    i += 1;
  }
  return out;
}

function extractSolidityFunctions(clean) {
  const lines = clean.split("\n");
  const funcs = [];
  for (let i = 0; i < lines.length; i += 1) {
    const m = /^\s*function\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(/.exec(lines[i]);
    if (!m) continue;
    const name = m[1];
    let braceLine = i;
    let foundOpen = false;
    let isDecl = false;
    let sigBuf = "";
    for (let j = i; j < Math.min(lines.length, i + 12); j += 1) {
      sigBuf += " " + lines[j];
      if (lines[j].includes("{")) {
        braceLine = j;
        foundOpen = true;
        break;
      }
      if (lines[j].includes(";")) {
        isDecl = true;
        break;
      }
    }
    if (isDecl || !foundOpen) continue;
    let depth = 0;
    let endLine = braceLine;
    let started = false;
    for (let j = braceLine; j < lines.length; j += 1) {
      for (const ch of lines[j]) {
        if (ch === "{") {
          depth += 1;
          started = true;
        } else if (ch === "}") {
          depth -= 1;
        }
      }
      endLine = j;
      if (started && depth <= 0) break;
    }
    const bodyLines = lines.slice(i, endLine + 1);
    funcs.push({
      name,
      startLine: i + 1,
      endLine: endLine + 1,
      signature: sigBuf.split("{")[0].trim(),
      body: bodyLines.join("\n"),
      bodyLines
    });
  }
  return funcs;
}

function lineOf(fn, rx) {
  for (let idx = 0; idx < fn.bodyLines.length; idx += 1) {
    if (rx.test(fn.bodyLines[idx])) {
      return { line: fn.startLine + idx, snippet: fn.bodyLines[idx].trim().slice(0, 140) };
    }
  }
  return { line: fn.startLine, snippet: fn.bodyLines[0].trim().slice(0, 140) };
}

export function analyzeTaikoSource(source, { filename = "TaikoContract.sol" } = {}) {
  if (typeof source !== "string" || source.trim().length === 0) {
    throw new Error("FAIL_CLOSED_EMPTY_TAIKO_SOURCE");
  }
  const clean = stripSolidityCommentsPreserveLines(source);
  const lines = clean.split("\n");
  const funcs = extractSolidityFunctions(clean);
  const findings = [];
  const seen = new Set();

  function add(ruleId, line, snippet, detail) {
    const key = `${ruleId}:${line}`;
    if (seen.has(key)) return;
    seen.add(key);
    const meta = RULE_BY_ID.get(ruleId);
    findings.push({
      rule_id: meta.id,
      severity: meta.severity,
      cwe: meta.cwe,
      title: meta.title,
      file: filename,
      line,
      snippet: String(snippet || "").trim().slice(0, 160),
      detail,
      remediation: meta.remediation
    });
  }

  // Whole-file checks: TK-15 (floating pragma / selfdestruct), TK-07 (hardcoded chainid == 1 or * 12 seconds)
  for (let idx = 0; idx < lines.length; idx += 1) {
    const ln = lines[idx];
    const lineNo = idx + 1;
    if (/pragma\s+solidity\s+\^/.test(ln) || /\bselfdestruct\s*\(/.test(ln)) {
      add("TK-15", lineNo, ln, "Floating Solidity pragma or deprecated selfdestruct detected.");
    }
    if (/\bblock\.chainid\s*==\s*1\b|\bSLOT_SECONDS\s*=\s*12\b|\*\s*12\s+seconds\b/.test(ln)) {
      add("TK-07", lineNo, ln, "Hardcoded L1 chainId 1 or 12-second slot cadence incompatible with Taiko L2 preconfirmations.");
    }
  }

  const hasRecallHandler = funcs.some((f) => f.name === "onMessageRecalled");

  for (const fn of funcs) {
    const b = fn.body;
    const sig = fn.signature;

    // TK-01: cross-chain proof/claim without verifySignalReceived / isMessageReceived
    if (/\b(claimSignal|processSignal|verifyProof|claimFromL1|claimCrossChain)\b/i.test(fn.name) || /\bsignalProof\b/.test(b)) {
      if (!/\b(verifySignalReceived|isMessageReceived|isSignalSent)\s*\(/.test(b)) {
        const hit = lineOf(fn, /function\s+|signalProof/);
        add("TK-01", hit.line, hit.snippet, `Function ${fn.name} processes cross-chain signal without ISignalService.verifySignalReceived.`);
      }
    }

    // TK-02 & TK-03: onMessageInvocation bridge caller & srcChainId/srcOwner validation
    if (fn.name === "onMessageInvocation") {
      if (!/\bonlyFromNamed\b|\bmsg\.sender\s*==\s*(?:address\s*\()?\s*bridge\b|\bonlyBridge\b/.test(b)) {
        add("TK-02", fn.startLine, fn.bodyLines[0], "onMessageInvocation missing onlyFromNamed(\"bridge\") or bridge caller check.");
      }
      if (!/\bsrcChainId\b/.test(b) || !/\b(srcOwner|ctx\.sender|from)\b/.test(b)) {
        add("TK-03", fn.startLine, fn.bodyLines[0], "onMessageInvocation does not validate both srcChainId and trusted srcOwner/sender.");
      }
    }

    // TK-04, TK-10, TK-12, TK-14: bridge.sendMessage checks (supports Solidity .sendMessage{value:...}(...))
    if (/\bsendMessage\s*(?:\{[^}]*\}\s*)?\(/.test(b)) {
      if (!hasRecallHandler && !/\brefundTo\b/.test(b)) {
        const hit = lineOf(fn, /sendMessage/);
        add("TK-04", hit.line, hit.snippet, "Dispatches bridge.sendMessage without onMessageRecalled handler or explicit refundTo recovery.");
      }
      if (/\bgasLimit\s*:\s*0\b/.test(b) || (!/\bgasLimit\s*(?:>=|>|<=|<)/.test(b) && /\bgasLimit\s*:/.test(b))) {
        const hit = lineOf(fn, /gasLimit/);
        add("TK-10", hit.line, hit.snippet, "IBridge.Message uses zero or unbounded gasLimit.");
      }
      if (/\bdestOwner\s*:/.test(b) && !/destOwner\s*!=\s*address\(0\)|if\s*\(\s*destOwner\s*==\s*address\(0\)/.test(b)) {
        const hit = lineOf(fn, /destOwner/);
        add("TK-12", hit.line, hit.snippet, "IBridge.Message sets destOwner without non-zero address validation.");
      }
      if (/\bfee\s*:/.test(b) && !/msg\.value\s*(?:==|>=)\s*[^;\n]*\+[^;\n]*fee|msg\.value\s*(?:==|>=)\s*fee/.test(b)) {
        const hit = lineOf(fn, /\bfee\s*:/);
        add("TK-14", hit.line, hit.snippet, "Bridge dispatch sets relayer fee without verifying msg.value covers value + fee.");
      }
    }

    // TK-05: block.prevrandao / timestamp modulo under Taiko based preconfirmations
    if (/\bblock\.prevrandao\b|\bblock\.timestamp\s*%/.test(b)) {
      const hit = lineOf(fn, /block\.prevrandao|block\.timestamp\s*%/);
      add("TK-05", hit.line, hit.snippet, "Preconfirmation-unsafe block.prevrandao or block.timestamp modulo usage.");
    }

    // TK-06: Anchor / golden touch privileged sync
    if (/\b(anchor|syncAnchor|updateAnchorState)\b/i.test(fn.name)) {
      if (!/\b(GOLDEN_TOUCH_ADDRESS|onlyGoldenTouch|onlyFromNamed|ITaikoAnchor)\b/.test(b)) {
        add("TK-06", fn.startLine, fn.bodyLines[0], `Anchor function ${fn.name} lacks GOLDEN_TOUCH_ADDRESS / ITaikoAnchor caller restriction.`);
      }
    }

    // TK-08: _authorizeUpgrade / init without onlyOwner / initializer
    if (fn.name === "_authorizeUpgrade" && !/\bonlyOwner\b|\bonlyRole\b|\bmsg\.sender\s*==\s*owner\b/.test(b)) {
      add("TK-08", fn.startLine, fn.bodyLines[0], "_authorizeUpgrade lacks onlyOwner/role authorization.");
    }
    if (/^(?:init|initialize)$/.test(fn.name) && /\b__Essential_init\b|\bowner\s*=/.test(b) && !/\b(?:initializer|reinitializer)\b/.test(sig)) {
      add("TK-08", fn.startLine, fn.bodyLines[0], `Initializer ${fn.name} missing initializer modifier.`);
    }

    // TK-09: CEI reentrancy (.call{value:...} before state update)
    const callIdx = fn.bodyLines.findIndex((l) => /\.call\s*\{/.test(l));
    if (callIdx >= 0 && !/\bnonReentrant\b/.test(sig)) {
      const afterCall = fn.bodyLines.slice(callIdx + 1).join("\n");
      if (/\b(?:processed|balances|claimed|deposited)\s*\[[^\]]+\]\s*(?:=|-=|\+=)/.test(afterCall)) {
        add("TK-09", fn.startLine + callIdx, fn.bodyLines[callIdx], "External .call executes before state mutation without nonReentrant guard.");
      }
    }

    // TK-11: Unchecked ERC20 transfer/transferFrom
    for (let idx = 0; idx < fn.bodyLines.length; idx += 1) {
      const ln = fn.bodyLines[idx];
      if (/\.(?:transfer|transferFrom)\s*\(/.test(ln) && !/safeTransfer/.test(ln)) {
        if (!/\b(?:require|assert|bool|if)\b/.test(ln)) {
          add("TK-11", fn.startLine + idx, ln, "Unchecked ERC-20 transfer/transferFrom return value.");
        }
      }
    }

    // TK-13: tx.origin authentication
    if (/\btx\.origin\b/.test(b)) {
      const hit = lineOf(fn, /tx\.origin/);
      add("TK-13", hit.line, hit.snippet, "tx.origin check breaks smart accounts and enables relay phishing.");
    }

    // TK-16: Privileged bridge/signal config setter without emit
    if (/^set(?:Bridge|SignalService|RemoteVault|AddressResolver)/i.test(fn.name) && !/\bemit\s+[A-Z]/.test(b)) {
      add("TK-16", fn.startLine, fn.bodyLines[0], `Privileged config setter ${fn.name} mutates bridge/signal config without emitting an audit event.`);
    }
  }

  findings.sort((a, b) => a.line - b.line || a.rule_id.localeCompare(b.rule_id));
  const severityCounts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
  let penalty = 0;
  for (const f of findings) {
    severityCounts[f.severity] += 1;
    penalty += WEIGHTS[f.severity] || 5;
  }
  const score = Math.max(0, 100 - penalty);
  const status =
    severityCounts.CRITICAL > 0
      ? "FAIL_CRITICAL"
      : severityCounts.HIGH > 0
        ? "FAIL_HIGH"
        : findings.length > 0
          ? "WARN_ISSUES"
          : "PASS_CLEAN";

  return {
    tool: "taikoguard-mcp",
    ecosystem: "taiko",
    version: ANALYZER_VERSION,
    file: filename,
    lines_scanned: lines.length,
    functions_scanned: funcs.length,
    findings_count: findings.length,
    unique_rules_triggered: new Set(findings.map((f) => f.rule_id)).size,
    severity_counts: severityCounts,
    security_score: score,
    status,
    findings
  };
}

export function toSarif210(auditReport) {
  const levelMap = { CRITICAL: "error", HIGH: "error", MEDIUM: "warning", LOW: "note" };
  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "TaikoGuard-MCP",
            version: ANALYZER_VERSION,
            informationUri: "https://github.com/duongynhi000006-tech/taikoguard-mcp",
            rules: TAIKOGUARD_RULES.map((r) => ({
              id: r.id,
              name: r.title,
              shortDescription: { text: r.title },
              fullDescription: { text: r.description },
              help: { text: r.remediation },
              properties: { tags: ["security", "taiko", r.cwe], severity: r.severity }
            }))
          }
        },
        results: auditReport.findings.map((f) => ({
          ruleId: f.rule_id,
          level: levelMap[f.severity] || "warning",
          message: { text: `${f.title}: ${f.detail}` },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: f.file },
                region: { startLine: f.line, snippet: { text: f.snippet } }
              }
            }
          ]
        }))
      }
    ]
  };
}
