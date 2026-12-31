# TaikoGuard-MCP v1.0.0 — Taiko Based-Rollup & Preconfirmation Security Analyzer & MCP Server

Zero-dependency (`0` external npm packages), MIT-licensed static security analyzer, OASIS SARIF `2.1.0` CI code-scanning linter, and dedicated Streamable-HTTP Model Context Protocol (`MCP`) server built strictly for **Taiko** Based-Rollup contracts (`ISignalService`, `IBridge`, `ITaikoAnchor`, and preconfirmation-safe dApps).

## Live Dedicated Taiko-Only Endpoints

- **Hosted MCP JSON-RPC `2.0`**: `POST https://taikoguard-mcp.pages.dev/mcp`
- **Health**: `GET https://taikoguard-mcp.pages.dev/health`
- **MCP Server Card**: `GET https://taikoguard-mcp.pages.dev/.well-known/mcp/server-card.json`
- **MCP Tools (`3` Taiko-only tools)**: `audit_taiko_contract`, `generate_taiko_sarif`, `list_taikoguard_rules`

## Implemented Taiko Detectors (`16` Rules: `TK-01..TK-16`)

Detects unverified `ISignalService.verifySignalReceived` cross-chain claims (`TK-01`), missing `onlyFromNamed` / bridge caller checks (`TK-02`), unchecked `IBridge.Context` `srcChainId`/`srcOwner` spoofing (`TK-03`), missing `onMessageRecalled` refund recovery (`TK-04`), preconfirmation-unsafe `block.prevrandao` / `block.timestamp` modulo (`TK-05`), unrestricted `GOLDEN_TOUCH_ADDRESS` anchor functions (`TK-06`), hardcoded L1 chain ID `1` or `12s` slot assumptions (`TK-07`), unprotected UUPS `_authorizeUpgrade` / `initialize` (`TK-08`), cross-chain CEI reentrancy (`TK-09`), zero/unbounded `gasLimit` (`TK-10`), unchecked ERC-20 returns (`TK-11`), zero-address `destOwner` (`TK-12`), `tx.origin` auth (`TK-13`), relayer fee mismatch (`TK-14`), floating pragma / `selfdestruct` (`TK-15`), and silent bridge config updates (`TK-16`).

## Offline Quickstart (Zero Dependencies, Node `>= 20`)

```bash
node cli/taikoguard_cli.mjs --self-test
node cli/taikoguard_cli.mjs --audit fixtures/vulnerable_taiko_bridge_vault.sol
node cli/taikoguard_cli.mjs --sarif fixtures/vulnerable_taiko_bridge_vault.sol
node cli/verify_taikoguard_public_stage.mjs --verify-stage
npm test
```

## License

MIT — see [LICENSE](./LICENSE).
