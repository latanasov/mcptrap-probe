#!/usr/bin/env node
// mcptrap-probe: probe a local MCP server, submit the result to mcptrap.lyuata.com.
//
// Read-only by design. We call only initialize, tools/list, prompts/list,
// resources/list. Never tools/call.
//
// Hardening choices baked in (see README and PLAN.md):
//   - Bearer tokens prefer the MCPTRAP_BEARER env var; --bearer in argv warns
//   - Submission endpoint must be https or http://localhost*
//   - Bearer over plaintext http (non-localhost) is refused
//   - HTTP redirects are not followed (would leak Authorization to other hosts)
//   - Argv parser refuses to consume a flag-shaped value as another flag's arg
//
// Usage:
//   npx mcptrap-probe --url http://localhost:3001/mcp
//   MCPTRAP_BEARER=$TOKEN npx mcptrap-probe --url https://my-mcp.example.com/mcp
//   npx mcptrap-probe --url ... --describe "support agent"

import { probeMcpServer, McpProbeError } from "./mcp-client.js";
import { submitProbe } from "./submit.js";
import { getVersion } from "./version.js";

const DEFAULT_ENDPOINT = "https://mcptrap.lyuata.com/api/audit/from-probe";

type Args = {
  url?: string;
  bearer?: string;
  bearerFromArgv: boolean;
  describe?: string;
  endpoint: string;
  endpointFromEnv: boolean;
  yes: boolean;
  json: boolean;
  help: boolean;
  version: boolean;
};

class ArgsError extends Error {}

function parseArgs(argv: string[]): Args {
  const envEndpoint = process.env.MCPTRAP_ENDPOINT;
  const a: Args = {
    endpoint: envEndpoint ?? DEFAULT_ENDPOINT,
    endpointFromEnv: Boolean(envEndpoint),
    bearerFromArgv: false,
    yes: false,
    json: false,
    help: false,
    version: false,
  };

  // Pull bearer from env first; --bearer overrides but warns.
  const envBearer = process.env.MCPTRAP_BEARER;
  if (envBearer && envBearer.length > 0) a.bearer = envBearer;

  const takeValue = (flag: string, i: number): { value: string; next: number } => {
    const v = argv[i + 1];
    if (v === undefined || v.startsWith("--") || v === "-h" || v === "-v") {
      throw new ArgsError(`Flag ${flag} requires a value.`);
    }
    return { value: v, next: i + 1 };
  };

  for (let i = 0; i < argv.length; i++) {
    const t = argv[i];
    if (t === "--url" || t === "-u") {
      const r = takeValue(t, i);
      a.url = r.value;
      i = r.next;
    } else if (t === "--bearer" || t === "-b") {
      const r = takeValue(t, i);
      a.bearer = r.value;
      a.bearerFromArgv = true;
      i = r.next;
    } else if (t === "--describe" || t === "-d") {
      const r = takeValue(t, i);
      a.describe = r.value;
      i = r.next;
    } else if (t === "--endpoint") {
      const r = takeValue(t, i);
      a.endpoint = r.value;
      a.endpointFromEnv = false;
      i = r.next;
    } else if (t === "--yes" || t === "-y") {
      a.yes = true;
    } else if (t === "--json") {
      a.json = true;
    } else if (t === "--help" || t === "-h") {
      a.help = true;
    } else if (t === "--version" || t === "-v") {
      a.version = true;
    } else if (!a.url && /^https?:\/\//.test(t)) {
      a.url = t;
    } else {
      throw new ArgsError(`Unknown argument: ${t}`);
    }
  }
  return a;
}

function isLocalhostUrl(u: URL): boolean {
  const h = u.hostname;
  return (
    h === "localhost" ||
    h === "127.0.0.1" ||
    h === "[::1]" ||
    h === "::1" ||
    h.endsWith(".localhost")
  );
}

function validateUrl(raw: string, label: string): URL {
  let u: URL;
  try {
    u = new URL(raw);
  } catch {
    throw new ArgsError(`${label} is not a valid URL: ${raw}`);
  }
  if (u.protocol !== "http:" && u.protocol !== "https:") {
    throw new ArgsError(
      `${label} must use http:// or https:// (got ${u.protocol}).`
    );
  }
  return u;
}

// Endpoint must be https, OR http to localhost. Any other shape is refused
// because a wrong env var here silently exfiltrates the entire probe payload.
function validateEndpoint(raw: string): URL {
  const u = validateUrl(raw, "--endpoint");
  if (u.protocol === "http:" && !isLocalhostUrl(u)) {
    throw new ArgsError(
      `--endpoint must be https:// (got plaintext http to ${u.hostname}). ` +
        `If this is intentional for local dev, point it at http://localhost.`
    );
  }
  return u;
}

function buildConsentNotice(
  endpointUrl: URL,
  endpointIsDefault: boolean
): string {
  return [
    `mcptrap-probe v${getVersion()}`,
    "",
    "This tool calls only read-only MCP methods:",
    "  initialize, tools/list, prompts/list, resources/list.",
    "It does NOT invoke tools or read resources.",
    "",
    "By running it you confirm you own or have written authorization to scan",
    "the target MCP server. The tool surface plus server info will be posted",
    `to ${endpointUrl.origin}${endpointUrl.pathname} for static analysis.`,
    endpointIsDefault
      ? ""
      : `WARNING: --endpoint is overridden (default is ${DEFAULT_ENDPOINT}).`,
    "The original schema is hashed and discarded after the audit, not",
    "persisted in raw form.",
  ]
    .filter((l) => l !== "")
    .join("\n");
}

function printHelp(): void {
  console.log(`mcptrap-probe v${getVersion()}

Probe a local MCP server and submit its tool surface to mcptrap.lyuata.com.

Usage:
  mcptrap-probe --url <url> [options]

Options:
  -u, --url <url>           MCP server URL (Streamable HTTP transport)
  -b, --bearer <token>      Bearer token for the MCP server.
                            PREFER MCPTRAP_BEARER env var; the flag is
                            visible to other users via 'ps aux'.
  -d, --describe <text>     One-line description of the agent (biases LLM analysis)
      --endpoint <url>      Override mcptrap submission endpoint
                            (default: ${DEFAULT_ENDPOINT})
                            Must be https:// or http://localhost*.
                            Can also be set via MCPTRAP_ENDPOINT env var.
  -y, --yes                 Skip the consent prompt
      --json                Print the response as JSON instead of human text
  -h, --help                Show this help
  -v, --version             Show version

Environment:
  MCPTRAP_BEARER            Authorization Bearer token (preferred over --bearer)
  MCPTRAP_ENDPOINT          Override default submission endpoint

Examples:
  mcptrap-probe --url http://localhost:3001/mcp
  MCPTRAP_BEARER=\$TOKEN mcptrap-probe --url https://my-mcp.example.com/mcp
  mcptrap-probe --url ... --describe "customer support agent"

Refuses:
  - Plaintext http:// to a non-localhost host with --bearer (would leak token)
  - HTTP redirects (could leak token to a different host)
  - Submission endpoints that are http:// and not localhost
`);
}

async function readYesNo(prompt: string): Promise<boolean> {
  process.stderr.write(prompt);
  return new Promise((resolve) => {
    process.stdin.setEncoding("utf8");
    const onData = (chunk: string) => {
      process.stdin.removeListener("data", onData);
      process.stdin.pause();
      const t = chunk.trim().toLowerCase();
      resolve(t === "y" || t === "yes");
    };
    process.stdin.on("data", onData);
    process.stdin.resume();
  });
}

async function main(): Promise<void> {
  let args: Args;
  try {
    args = parseArgs(process.argv.slice(2));
  } catch (err) {
    if (err instanceof ArgsError) {
      console.error(`Error: ${err.message}\n`);
      printHelp();
      process.exit(2);
    }
    throw err;
  }

  if (args.help) {
    printHelp();
    return;
  }
  if (args.version) {
    console.log(getVersion());
    return;
  }
  if (!args.url) {
    console.error("Error: --url is required.\n");
    printHelp();
    process.exit(2);
  }

  // URL validation + bearer-over-http guard.
  let mcpUrl: URL;
  try {
    mcpUrl = validateUrl(args.url, "--url");
  } catch (err) {
    if (err instanceof ArgsError) {
      console.error(`Error: ${err.message}`);
      process.exit(2);
    }
    throw err;
  }
  if (args.bearer && mcpUrl.protocol === "http:" && !isLocalhostUrl(mcpUrl)) {
    console.error(
      `Error: refusing to send a bearer token over plaintext http to ${mcpUrl.hostname}. ` +
        `Use https, or remove the bearer if this server does not require auth.`
    );
    process.exit(2);
  }

  let endpointUrl: URL;
  try {
    endpointUrl = validateEndpoint(args.endpoint);
  } catch (err) {
    if (err instanceof ArgsError) {
      console.error(`Error: ${err.message}`);
      process.exit(2);
    }
    throw err;
  }

  // Loud warnings for credential / endpoint hazards. These run BEFORE the
  // consent prompt so the user sees them before saying yes.
  if (args.bearerFromArgv) {
    console.error(
      "warning: --bearer puts the token in argv where it is visible to other " +
        "users via 'ps aux'. Prefer the MCPTRAP_BEARER env var.\n"
    );
  }
  const endpointIsDefault =
    endpointUrl.toString() === DEFAULT_ENDPOINT && !args.endpointFromEnv;

  if (!args.yes) {
    console.error(buildConsentNotice(endpointUrl, endpointIsDefault));
    const ok = await readYesNo("\nProceed? [y/N] ");
    if (!ok) {
      console.error("Aborted.");
      process.exit(1);
    }
  }

  console.error(`\nProbing ${mcpUrl.toString()} ...`);
  const headers: Record<string, string> = {};
  if (args.bearer) headers.Authorization = `Bearer ${args.bearer}`;

  let probe;
  try {
    probe = await probeMcpServer({ url: mcpUrl.toString(), headers });
  } catch (err) {
    if (err instanceof McpProbeError) {
      console.error(`\nProbe failed at stage "${err.stage}": ${err.message}`);
    } else {
      console.error(`\nProbe failed: ${err instanceof Error ? err.message : err}`);
    }
    process.exit(1);
  }

  const toolCount = probe.tools.length;
  console.error(
    `Found ${toolCount} tool${toolCount === 1 ? "" : "s"}` +
      (probe.serverInfo?.name ? ` on ${probe.serverInfo.name}` : "")
  );
  console.error(`Submitting to ${endpointUrl.toString()} ...`);

  let submitted;
  try {
    submitted = await submitProbe({
      endpoint: endpointUrl.toString(),
      result: probe,
      source: { url: mcpUrl.toString(), transport: "http" },
      agentDescription: args.describe,
    });
  } catch (err) {
    console.error(`Submit failed: ${err instanceof Error ? err.message : err}`);
    process.exit(1);
  }

  if (args.json) {
    console.log(JSON.stringify(submitted, null, 2));
    return;
  }
  console.error(
    `\nDone. ${submitted.toolCount} tool${submitted.toolCount === 1 ? "" : "s"}, ${submitted.findingCount} finding${submitted.findingCount === 1 ? "" : "s"}.`
  );
  console.log(submitted.url);
}

main().catch((err) => {
  console.error(err instanceof Error ? err.stack ?? err.message : String(err));
  process.exit(1);
});
