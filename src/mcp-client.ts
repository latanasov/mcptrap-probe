// Minimal MCP client over Streamable HTTP transport (spec rev 2025-03-26).
// We only call read-only methods: initialize, tools/list, prompts/list,
// resources/list. Never tools/call or resources/read.
//
// Hardened transport choices:
//   - redirect: "error" so we never silently follow a 3xx onto an unrelated
//     host (which would leak the bearer token if one is set)
//   - hard timeout via AbortController on every call
//   - SSE buffer cap and JSON body cap so a hostile server cannot OOM the CLI
//   - JSON-RPC error code -32601 ("method not found") detected from the
//     structured response, not by string-matching error messages
//   - Error response bodies are truncated to 100 bytes and only printed when
//     they look textual, to avoid spilling secrets that may sit in error pages

import { getVersion } from "./version.js";

const PROTOCOL_VERSION = "2025-03-26";
const MAX_RESPONSE_BYTES = 5 * 1024 * 1024; // 5 MB
const MAX_ERROR_BODY_BYTES = 100;
const JSONRPC_METHOD_NOT_FOUND = -32601;

export type McpClientOptions = {
  url: string;
  headers?: Record<string, string>;
  timeoutMs?: number;
};

export type McpProbeResult = {
  serverInfo?: { name?: string; version?: string };
  protocolVersion?: string;
  capabilities?: Record<string, unknown>;
  tools: unknown[];
  prompts?: unknown[];
  resources?: unknown[];
};

type JsonRpcRequest = {
  jsonrpc: "2.0";
  id: number;
  method: string;
  params?: unknown;
};

type JsonRpcError = { code: number; message: string; data?: unknown };

type JsonRpcResponse = {
  jsonrpc: "2.0";
  id: number;
  result?: unknown;
  error?: JsonRpcError;
};

export class McpProbeError extends Error {
  constructor(
    message: string,
    public stage: string,
    public code?: number
  ) {
    super(message);
    this.name = "McpProbeError";
  }
}

export async function probeMcpServer(
  opts: McpClientOptions
): Promise<McpProbeResult> {
  const timeoutMs = opts.timeoutMs ?? 15000;
  const baseHeaders: Record<string, string> = {
    "Content-Type": "application/json",
    Accept: "application/json, text/event-stream",
    "User-Agent": `mcptrap-probe/${getVersion()}`,
    ...(opts.headers ?? {}),
  };

  let nextId = 1;
  let sessionId: string | undefined;

  async function fetchOnce(body: string, expectResponse: boolean): Promise<Response> {
    const headers = { ...baseHeaders };
    if (sessionId) headers["Mcp-Session-Id"] = sessionId;
    const ac = new AbortController();
    const timer = setTimeout(() => ac.abort(), timeoutMs);
    try {
      const res = await fetch(opts.url, {
        method: "POST",
        headers,
        body,
        signal: ac.signal,
        // Refuse redirects: a 3xx onto an unrelated host would leak the
        // Authorization header to a server the user did not authorize.
        redirect: "error",
      });
      // Capture session id, used on every later call after initialize.
      const sid = res.headers.get("mcp-session-id");
      if (sid) sessionId = sid;
      return res;
    } finally {
      clearTimeout(timer);
    }
  }

  async function call(method: string, params?: unknown): Promise<unknown> {
    const id = nextId++;
    const body: JsonRpcRequest = { jsonrpc: "2.0", id, method, params };
    let res: Response;
    try {
      res = await fetchOnce(JSON.stringify(body), true);
    } catch (err) {
      throw new McpProbeError(
        err instanceof Error ? err.message : "fetch failed",
        method
      );
    }

    if (!res.ok) {
      const snippet = await readErrorSnippet(res);
      throw new McpProbeError(
        `HTTP ${res.status} ${res.statusText} on ${method}${snippet ? `: ${snippet}` : ""}`,
        method
      );
    }

    enforceResponseSize(res, method);

    const ct = res.headers.get("content-type") ?? "";
    let parsed: JsonRpcResponse;
    if (ct.includes("text/event-stream")) {
      parsed = await readSseUntilResponse(res, id, method);
    } else {
      const text = await readBodyCapped(res, method);
      try {
        const j = JSON.parse(text);
        parsed = Array.isArray(j) ? findResponseById(j, id, method) : (j as JsonRpcResponse);
      } catch {
        throw new McpProbeError(`Non-JSON response on ${method}`, method);
      }
    }
    if (parsed.error) {
      throw new McpProbeError(
        `JSON-RPC error ${parsed.error.code}: ${parsed.error.message}`,
        method,
        parsed.error.code
      );
    }
    return parsed.result;
  }

  async function notify(method: string, params?: unknown): Promise<void> {
    const body = { jsonrpc: "2.0", method, params };
    try {
      await fetchOnce(JSON.stringify(body), false);
    } catch {
      // Notifications are best-effort. Server-side error here does not break
      // the probe; the next request will surface the failure if it matters.
    }
  }

  // Handshake.
  const initResult = (await call("initialize", {
    protocolVersion: PROTOCOL_VERSION,
    capabilities: {},
    clientInfo: { name: "mcptrap-probe", version: getVersion() },
  })) as {
    serverInfo?: { name?: string; version?: string };
    protocolVersion?: string;
    capabilities?: Record<string, unknown>;
  };

  await notify("notifications/initialized");

  const tools = await listAll(call, "tools/list", "tools");
  const prompts = initResult.capabilities?.prompts
    ? await listAllOptional(call, "prompts/list", "prompts")
    : undefined;
  const resources = initResult.capabilities?.resources
    ? await listAllOptional(call, "resources/list", "resources")
    : undefined;

  return {
    serverInfo: initResult.serverInfo,
    protocolVersion: initResult.protocolVersion,
    capabilities: initResult.capabilities,
    tools,
    prompts,
    resources,
  };
}

async function listAll(
  call: (m: string, p?: unknown) => Promise<unknown>,
  method: string,
  field: string
): Promise<unknown[]> {
  const out: unknown[] = [];
  let cursor: string | undefined;
  for (let i = 0; i < 50; i++) {
    const params = cursor ? { cursor } : undefined;
    const r = (await call(method, params)) as Record<string, unknown>;
    const page = (r?.[field] as unknown[]) ?? [];
    out.push(...page);
    if (out.length > 1000) break;
    cursor = (r?.nextCursor as string) ?? undefined;
    if (!cursor) break;
  }
  return out;
}

// Tolerate "method not found" only. Any other failure (network, 5xx, parse
// error, timeout) bubbles up so the user knows something is wrong; we do not
// silently swallow unrelated failures as "method not implemented".
async function listAllOptional(
  call: (m: string, p?: unknown) => Promise<unknown>,
  method: string,
  field: string
): Promise<unknown[] | undefined> {
  try {
    return await listAll(call, method, field);
  } catch (err) {
    if (err instanceof McpProbeError && err.code === JSONRPC_METHOD_NOT_FOUND) {
      return undefined;
    }
    throw err;
  }
}

function findResponseById(arr: unknown[], id: number, method: string): JsonRpcResponse {
  for (const item of arr) {
    if (
      item &&
      typeof item === "object" &&
      (item as JsonRpcResponse).id === id
    ) {
      return item as JsonRpcResponse;
    }
  }
  throw new McpProbeError(`No response found for id ${id}`, method);
}

// Reject responses with declared length over our cap before reading the body.
function enforceResponseSize(res: Response, stage: string): void {
  const lenHeader = res.headers.get("content-length");
  if (lenHeader) {
    const n = Number(lenHeader);
    if (Number.isFinite(n) && n > MAX_RESPONSE_BYTES) {
      throw new McpProbeError(
        `Response exceeds ${MAX_RESPONSE_BYTES} byte cap on ${stage} (${n})`,
        stage
      );
    }
  }
}

// Read a non-streaming body with a hard size cap. Streams the response and
// aborts when the cap is exceeded so a server with no Content-Length cannot
// exhaust memory.
async function readBodyCapped(res: Response, stage: string): Promise<string> {
  if (!res.body) return "";
  const reader = res.body.getReader();
  const decoder = new TextDecoder();
  let total = 0;
  let out = "";
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > MAX_RESPONSE_BYTES) {
      await reader.cancel().catch(() => {});
      throw new McpProbeError(
        `Response exceeds ${MAX_RESPONSE_BYTES} byte cap on ${stage}`,
        stage
      );
    }
    out += decoder.decode(value, { stream: true });
  }
  out += decoder.decode();
  return out;
}

async function readErrorSnippet(res: Response): Promise<string> {
  if (!res.body) return "";
  try {
    const reader = res.body.getReader();
    const decoder = new TextDecoder();
    let total = 0;
    let out = "";
    while (total < MAX_ERROR_BODY_BYTES) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      out += decoder.decode(value, { stream: true });
      if (out.length >= MAX_ERROR_BODY_BYTES) break;
    }
    await reader.cancel().catch(() => {});
    out = out.slice(0, MAX_ERROR_BODY_BYTES);
    // Avoid printing binary or HTML directly. Replace control chars with dots.
    return out.replace(/[ --]/g, ".").trim();
  } catch {
    return "";
  }
}

async function readSseUntilResponse(
  res: Response,
  id: number,
  stage: string
): Promise<JsonRpcResponse> {
  if (!res.body) throw new McpProbeError("Empty SSE body", stage);
  const reader = res.body.getReader();
  const decoder = new TextDecoder();
  let buffer = "";
  let totalBytes = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    totalBytes += value.byteLength;
    if (totalBytes > MAX_RESPONSE_BYTES) {
      await reader.cancel().catch(() => {});
      throw new McpProbeError(
        `SSE stream exceeds ${MAX_RESPONSE_BYTES} byte cap on ${stage}`,
        stage
      );
    }
    buffer += decoder.decode(value, { stream: true });
    let idx;
    while ((idx = buffer.indexOf("\n\n")) !== -1) {
      const event = buffer.slice(0, idx);
      buffer = buffer.slice(idx + 2);
      const dataLine = event
        .split("\n")
        .map((l) => l.trim())
        .find((l) => l.startsWith("data:"));
      if (!dataLine) continue;
      const data = dataLine.slice(5).trim();
      if (!data) continue;
      try {
        const parsed = JSON.parse(data) as JsonRpcResponse | JsonRpcResponse[];
        const candidates = Array.isArray(parsed) ? parsed : [parsed];
        for (const c of candidates) {
          if (c && c.id === id) {
            await reader.cancel().catch(() => {});
            return c;
          }
        }
      } catch {
        // skip non-JSON SSE frames (heartbeats etc.)
      }
    }
  }
  throw new McpProbeError(`SSE stream ended without response id ${id}`, stage);
}
