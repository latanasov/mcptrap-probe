// Submit a probe payload to the mcptrap server's from-probe endpoint.

import type { McpProbeResult } from "./mcp-client.js";
import { getVersion } from "./version.js";

export type SubmitOptions = {
  endpoint: string;             // e.g. https://mcptrap.lyuata.com/api/audit/from-probe
  result: McpProbeResult;
  source: {
    url: string;
    transport: "http";
  };
  agentDescription?: string;
};

export type SubmitResponse = {
  slug: string;
  toolCount: number;
  findingCount: number;
  url: string;                  // absolute URL to the audit page
};

const MAX_ERROR_BODY = 200;

export async function submitProbe(opts: SubmitOptions): Promise<SubmitResponse> {
  const body = {
    source: opts.source,
    serverInfo: opts.result.serverInfo,
    protocolVersion: opts.result.protocolVersion,
    tools: opts.result.tools,
    prompts: opts.result.prompts,
    resources: opts.result.resources,
    agentDescription: opts.agentDescription,
  };
  const version = getVersion();
  const res = await fetch(opts.endpoint, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "User-Agent": `mcptrap-probe/${version}`,
      "X-MCPTrap-Probe": version,
    },
    body: JSON.stringify(body),
    // Same redirect-refusal as the MCP probe path: we never want to silently
    // resubmit the schema to a different host.
    redirect: "error",
  });

  const text = await res.text();
  let json: unknown;
  try {
    json = text ? JSON.parse(text) : {};
  } catch {
    const snippet = text.slice(0, MAX_ERROR_BODY).replace(/[ --]/g, ".").trim();
    throw new Error(
      `Non-JSON response from ${opts.endpoint} (HTTP ${res.status})${snippet ? `: ${snippet}` : ""}`
    );
  }

  if (!res.ok) {
    const j = json as { error?: string; message?: string };
    const detail = [j.error, j.message].filter(Boolean).join(" ").trim();
    throw new Error(
      `Submit failed (HTTP ${res.status})${detail ? `: ${detail}` : ""}`
    );
  }
  return json as SubmitResponse;
}
