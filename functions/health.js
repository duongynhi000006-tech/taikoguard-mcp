// SPDX-License-Identifier: MIT
/**
 * Cloudflare Pages Function — GET https://taikoguard-mcp.pages.dev/health
 * Strictly Taiko-only single-chain health endpoint ($0 Free Tier, 0 outbound calls, 0 secrets).
 */

import { ANALYZER_VERSION, TAIKOGUARD_RULES } from "../lib/taiko_static_analyzer.mjs";

export function onRequestGet() {
  const payload = {
    ok: true,
    service: "taikoguard-mcp",
    ecosystem: "taiko",
    version: ANALYZER_VERSION,
    protocolVersion: "2025-03-26",
    rulesCount: TAIKOGUARD_RULES.length,
    outboundNetworkCalls: 0,
    zeroSecrets: true
  };
  return new Response(JSON.stringify(payload, null, 2) + "\n", {
    status: 200,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
      "x-content-type-options": "nosniff",
      "x-frame-options": "DENY",
      "referrer-policy": "no-referrer"
    }
  });
}
