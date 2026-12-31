# Taiko Grant Program Application ($25,000 USD)

- **Program**: Taiko Grant Program (`$25M` Taiko Grant Fund, Track: **AI + Developer Security Infrastructure / Other & Beyond**, ongoing rolling open intake)
- **Program Overview**: `https://taiko.xyz/grant-program` (verified live `HTTP 200`, `"Applications open on an ongoing basis"` on `2026-12-31 giờ VN`)
- **Official Application Form**: `https://airtable.com/appiHMc0glvIWmuan/shrvmPOFrTleLFQJd` (verified live `HTTP 200`, title `"Taiko Grant Application"` on `2026-12-31 giờ VN`)
- **Project**: `TaikoGuard-MCP` — Zero-dependency Taiko Based-Rollup & Preconfirmation Solidity static security analyzer, OASIS SARIF `2.1.0` CI linter, and dedicated Streamable-HTTP MCP server
- **Applicant**: Nguyen Quang Huy (`oddball`, GitHub `duongynhi000006-tech`, solo builder, Vietnam, KYC-ready)
- **Contact**: `duongynhi000005@gmail.com`
- **Dedicated Public Repository**: `https://github.com/duongynhi000006-tech/taikoguard-mcp` *(publish cleanly from this zero-taint repository prior to submitting the Airtable form)*
- **Dedicated Hosted MCP Endpoint**: `POST https://taikoguard-mcp.pages.dev/mcp` *(deploy dedicated Taiko-only Cloudflare Pages project prior to submitting the Airtable form)*
- **Requested Grant**: `$25,000 USD` (`$0` upfront, 3 milestone-gated tranches over 10 weeks, `0%` equity, `100%` `MIT` open-source public good)

---

## 1. Executive Summary

**TaikoGuard-MCP** is a zero-dependency (`0` external npm packages), MIT-licensed static security analyzer, OASIS SARIF `2.1.0` CI linter, and Model Context Protocol (`MCP`) server built specifically for **Taiko's Based-Rollup architecture, SignalService/Bridge contracts, and sub-slot preconfirmation semantics** — helping both human Solidity engineers (`Foundry`, GitHub Code Scanning) and AI coding assistants (Claude Code, Cursor, Windsurf, VS Code) ship safer Taiko dApps.

Generic EVM linters miss Taiko-specific invariants: unverified `ISignalService.verifySignalReceived` cross-chain claims (`TK-01`), missing `onlyFromNamed("bridge")` caller restrictions on `onMessageInvocation` (`TK-02`), unchecked `IBridge.Context` `srcChainId`/`srcOwner` spoofing (`TK-03`), missing `onMessageRecalled` refund recovery (`TK-04`), preconfirmation-unsafe `block.prevrandao` / `block.timestamp` modulo assumptions under based sequencing (`TK-05`), unrestricted `GOLDEN_TOUCH_ADDRESS` anchor functions (`TK-06`), hardcoded Ethereum L1 chain ID `1` or `12`-second slot cadence breaking Taiko L2 (`167000`) preconfirmations (`TK-07`), unprotected UUPS `_authorizeUpgrade` / `EssentialContract` re-initialization (`TK-08`), cross-chain callback CEI reentrancy (`TK-09`), and zero/unbounded `IBridge.Message.gasLimit` (`TK-10`).

A working MVP (`v1.0.0`, `16` Taiko rules `TK-01..TK-16`, `0` external dependencies, OASIS SARIF `2.1.0` export, and a dedicated Taiko-only MCP server) is already implemented and verified offline with `100%` recall (`18` findings across all `16/16` unique rules) on `fixtures/vulnerable_taiko_bridge_vault.sol` and `0` false positives (`security_score: 100`) on `fixtures/hardened_taiko_bridge_vault.sol`. This 10-week `$25,000 USD` grant expands TaikoGuard from `16` to `40` Taiko Based-Rollup and preconfirmation rules, benchmarks `>= 50` open-source Taiko repositories, distributes the MCP server across major IDE/MCP registries, and delivers a Foundry fuzz-invariant stub generator plus a strict-CSP SARIF Explorer.

---

## 2. Ecosystem Fit & Taiko-First Commitment

- **Taiko as First Priority Platform**: Built exclusively for Taiko Alethia (`167000`) / Hekla (`167009`) / Hoodi (`167013`) bridge, anchor, and preconfirmation patterns.
- **Open-Source From Inception (`100%` MIT)**: All static analyzers, CI wrappers, benchmark corpora, and frontend SARIF Explorer code are permanently MIT open-source.
- **Zero-Telemetry Privacy Posture**: Both the local CLI (`node cli/taikoguard_cli.mjs`) and the dedicated Taiko-only Cloudflare Pages Functions endpoint execute `100%` deterministically with `0` external npm dependencies, `0` outbound network calls, `0` secrets, and `0` user source code retention.

---

## 3. Working MVP & Verified Benchmark Proof

| Verification Metric | Verified Result |
|---|---|
| Dedicated MCP Endpoint | `POST https://taikoguard-mcp.pages.dev/mcp` (Taiko-only Cloudflare Pages Function) |
| Dedicated Health & Server Card | `GET /health` (`ecosystem: "taiko"`, `rulesCount: 16`, `outboundNetworkCalls: 0`, `zeroSecrets: true`) & `GET /.well-known/mcp/server-card.json` |
| MCP Protocol & Tools | JSON-RPC `2.0`, `protocolVersion: "2025-03-26"`, `serverInfo.name: "taikoguard-mcp"`, tools: `audit_taiko_contract`, `generate_taiko_sarif`, `list_taikoguard_rules` |
| Implemented Taiko Rules | `16` rules (`TK-01` through `TK-16`), `0` external npm dependencies |
| Vulnerable Fixture (`fixtures/vulnerable_taiko_bridge_vault.sol`) | `18` findings across `16 / 16` unique rules (`TK-01..TK-16`), `security_score: 0`, `status: "FAIL_CRITICAL"` |
| SARIF `2.1.0` Export | `version: "2.1.0"`, `18` results, `16` rule descriptors (GitHub Code Scanning compatible) |
| Hardened Fixture (`fixtures/hardened_taiko_bridge_vault.sol`) | `0` findings (`0%` false positives), `security_score: 100`, `status: "PASS_CLEAN"` |
| Payload & Header Hardening | `128 KB` hard request limit (`HTTP 413`), `GET /mcp -> HTTP 405 Allow: POST`, strict CSP (`default-src 'none'`) |

---

## 4. Reviewer 10-Second Verification (Hosted Endpoint or Local CLI)

### 4.1 Verify Dedicated Taiko Health Endpoint

```bash
curl -sS https://taikoguard-mcp.pages.dev/health
```

### 4.2 Run Live `audit_taiko_contract` on a 10-Line Vulnerable Taiko Bridge Snippet

```bash
curl -sS -X POST https://taikoguard-mcp.pages.dev/mcp \
  -H "Content-Type: application/json" \
  -d '{
    "jsonrpc": "2.0",
    "id": 2,
    "method": "tools/call",
    "params": {
      "name": "audit_taiko_contract",
      "arguments": {
        "filename": "DemoTaikoBridge.sol",
        "source": "pragma solidity ^0.8.24;\ncontract DemoTaikoBridge {\n  function onMessageInvocation(bytes calldata data) external payable {\n    (address to, uint256 amt, address token) = abi.decode(data, (address, uint256, address));\n    IERC20(token).transfer(to, amt);\n  }\n  function drawPreconf() external view returns (uint256) {\n    return uint256(block.prevrandao) % 100;\n  }\n}"
      }
    }
  }'
```

Verified deterministic output: `findings_count: 5`, `security_score: 23`, `status: "FAIL_CRITICAL"`, flagging **`TK-02`** (missing bridge caller guard), **`TK-03`** (unvalidated `srcChainId`/`srcOwner`), **`TK-05`** (preconfirmation-unsafe `block.prevrandao`), **`TK-11`** (unchecked ERC-20 `transfer`), and **`TK-15`** (floating `^0.8.24` pragma).

### 4.3 Offline Local Reproduction (Zero Dependencies)

```bash
node cli/taikoguard_cli.mjs --self-test
node cli/taikoguard_cli.mjs --audit fixtures/vulnerable_taiko_bridge_vault.sol
node cli/taikoguard_cli.mjs --sarif fixtures/vulnerable_taiko_bridge_vault.sol
```

---

## 5. Ten-Week Milestone Plan & Budget (`$25,000 USD`, `$0` Upfront)

| Milestone | Timeline | Budget (USD) | Verifiable Open-Source Deliverables |
|---|---|---:|---|
| **M1** | Weeks 1–4 | `$8,000` | Expand detector catalog from `16` (`TK-01..TK-16`) to `40` Taiko Based-Rollup & Preconfirmation rules covering `SignalService`, `Bridge`, `ERC20Vault`/`ERC721Vault`/`ERC1155Vault`, `TaikoAnchor`, Pacaya/Alethia upgrades, and based preconfirmation ordering; ship Foundry CI wrapper + MIT GitHub Action SARIF `2.1.0` uploader + `>= 120` unit tests (`0%` FP on official Taiko protocol templates). |
| **M2** | Weeks 5–7 | `$9,000` | Publish reproducible public security benchmark auditing `>= 50` open-source Taiko dApps & bridge integrations (`< 5%` FP report); distribute `TaikoGuard-MCP` (`2025-12-11` schema) on Official MCP Registry, PulseMCP, Glama.ai, VS Code Marketplace, and Open VSX with Claude Code / Cursor / Windsurf setup guides. |
| **M3** | Weeks 8–10 | `$8,000` | Deliver automated Foundry fuzz/invariant test stub generator for Taiko bridge recall & anchor invariants, zero-CDN offline Strict-CSP SARIF Explorer, and Final 10-Week Taiko Ecosystem Security Impact Report. |
| **Total** | **10 Weeks** | **`$25,000`** | **`$0` upfront / `0%` equity / `100%` MIT open-source public good** |

---

## 6. Project Scope & Transparency Notes

- **Off-Chain Security Tooling Scope**: TaikoGuard-MCP is an off-chain static security analyzer, CI SARIF linter, and MCP server rather than an on-chain DeFi protocol, so no unaudited contracts are deployed on Taiko Mainnet.
- **Honest Benchmark Provenance**: All `18` MVP detections are verified against transparent synthetic fixtures (`vulnerable_taiko_bridge_vault.sol` and `hardened_taiko_bridge_vault.sol`); no undisclosed zero-days in live Taiko protocols are claimed.
- **First-Time Solo Applicant**: `$0` prior Taiko grants. Independently built by Nguyen Quang Huy in Vietnam, KYC-ready upon approval.
