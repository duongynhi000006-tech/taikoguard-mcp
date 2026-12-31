// SPDX-License-Identifier: MIT
/**
 * TaikoGuard-MCP v1.0.0 — Dedicated Taiko Streamable-HTTP JSON-RPC 2.0 MCP Server
 * Exposes strictly: audit_taiko_contract, generate_taiko_sarif, list_taikoguard_rules.
 */

import http from "node:http";
import {
  ANALYZER_VERSION,
  TAIKOGUARD_RULES,
  analyzeTaikoSource,
  toSarif210
} from "./taiko_static_analyzer.mjs";

export const MCP_PROTOCOL_VERSION = "2025-03-26";
const MAX_BODY_BYTES = 128 * 1024;

export const MCP_TOOLS = Object.freeze([
  {
    name: "audit_taiko_contract",
    description: "Run all 16 Taiko Based-Rollup & Preconfirmation Solidity security detectors (TK-01..TK-16) on contract source.",
    inputSchema: {
      type: "object",
      required: ["source"],
      additionalProperties: false,
      properties: {
        source: { type: "string", minLength: 1, maxLength: 120000 },
        filename: { type: "string", minLength: 1, maxLength: 200 }
      }
    }
  },
  {
    name: "generate_taiko_sarif",
    description: "Audit a Taiko smart contract and emit an OASIS SARIF 2.1.0 report for GitHub Code Scanning.",
    inputSchema: {
      type: "object",
      required: ["source"],
      additionalProperties: false,
      properties: {
        source: { type: "string", minLength: 1, maxLength: 120000 },
        filename: { type: "string", minLength: 1, maxLength: 200 }
      }
    }
  },
  {
    name: "list_taikoguard_rules",
    description: "List all 16 Taiko Based-Rollup & Preconfirmation static security detectors (TK-01..TK-16).",
    inputSchema: { type: "object", additionalProperties: false, properties: {} }
  }
]);

export function handleMcpJsonRpc(payload) {
  if (!payload || typeof payload !== "object" || payload.jsonrpc !== "2.0" || typeof payload.method !== "string") {
    return { jsonrpc: "2.0", id: payload?.id ?? null, error: { code: -32600, message: "Invalid JSON-RPC 2.0 request" } };
  }
  const { id = null, method, params = {} } = payload;

  if (method === "initialize") {
    return {
      jsonrpc: "2.0",
      id,
      result: {
        protocolVersion: MCP_PROTOCOL_VERSION,
        serverInfo: { name: "taikoguard-mcp", version: ANALYZER_VERSION },
        capabilities: { tools: { listChanged: false } }
      }
    };
  }
  if (method === "notifications/initialized" || method === "ping") return { jsonrpc: "2.0", id, result: {} };
  if (method === "tools/list") return { jsonrpc: "2.0", id, result: { tools: MCP_TOOLS } };

  if (method === "tools/call") {
    const toolName = params?.name;
    const args = params?.arguments || {};
    if (toolName === "list_taikoguard_rules") {
      const data = { version: ANALYZER_VERSION, rules_count: TAIKOGUARD_RULES.length, rules: TAIKOGUARD_RULES };
      return {
        jsonrpc: "2.0",
        id,
        result: { content: [{ type: "text", text: JSON.stringify(data, null, 2) }], structuredContent: data }
      };
    }
    if (toolName === "audit_taiko_contract" || toolName === "generate_taiko_sarif") {
      if (typeof args.source !== "string" || args.source.trim().length === 0) {
        return { jsonrpc: "2.0", id, error: { code: -32602, message: "Missing non-empty 'source' string" } };
      }
      const audit = analyzeTaikoSource(args.source, { filename: args.filename || "TaikoContract.sol" });
      const data = toolName === "generate_taiko_sarif" ? toSarif210(audit) : audit;
      return {
        jsonrpc: "2.0",
        id,
        result: { content: [{ type: "text", text: JSON.stringify(data, null, 2) }], structuredContent: data }
      };
    }
    return { jsonrpc: "2.0", id, error: { code: -32601, message: `Unknown tool: ${String(toolName)}` } };
  }

  return { jsonrpc: "2.0", id, error: { code: -32601, message: `Unknown method: ${method}` } };
}

function sendJson(res, status, obj, extra = {}) {
  const body = Buffer.from(JSON.stringify(obj), "utf8");
  res.writeHead(status, {
    "content-type": "application/json; charset=utf-8",
    "content-length": String(body.length),
    "x-content-type-options": "nosniff",
    "x-frame-options": "DENY",
    "cache-control": "no-store",
    ...extra
  });
  res.end(body);
}

export function createTaikoGuardHttpServer() {
  return http.createServer((req, res) => {
    const urlPath = (req.url || "/").split("?")[0];
    if (urlPath === "/health" && req.method === "GET") {
      return sendJson(res, 200, { ok: true, service: "taikoguard-mcp", ecosystem: "taiko", version: ANALYZER_VERSION, rulesCount: TAIKOGUARD_RULES.length });
    }
    if (urlPath === "/mcp") {
      if (req.method !== "POST") return sendJson(res, 405, { error: "Method Not Allowed" }, { allow: "POST" });
      const chunks = [];
      let total = 0;
      let aborted = false;
      req.on("data", (c) => {
        if (aborted) return;
        total += c.length;
        if (total > MAX_BODY_BYTES) {
          aborted = true;
          sendJson(res, 413, { jsonrpc: "2.0", id: null, error: { code: -32600, message: "Payload exceeds 128 KB limit" } }, { connection: "close" });
          return;
        }
        chunks.push(c);
      });
      req.on("end", () => {
        if (aborted) return;
        try {
          const parsed = JSON.parse(Buffer.concat(chunks).toString("utf8"));
          sendJson(res, 200, handleMcpJsonRpc(parsed));
        } catch {
          sendJson(res, 400, { jsonrpc: "2.0", id: null, error: { code: -32700, message: "Invalid JSON" } });
        }
      });
      return;
    }
    sendJson(res, 404, { error: "Not Found" });
  });
}
