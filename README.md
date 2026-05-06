# mcptrap-probe

Probe a local MCP server and submit its tool surface to
[mcptrap.lyuata.com](https://mcptrap.lyuata.com) for static analysis.

## Why

Pasting a `tools/list` JSON works, but you have to remember to run it,
copy it, and paste the right shape. `mcptrap-probe` does the connect
step for you, then submits the result. The audit pipeline on the server
side is identical.

## Install and run

```bash
npx mcptrap-probe --url http://localhost:3001/mcp
```

That is the whole flow. The CLI prints the audit URL to stdout when it
finishes.

## Options

```
mcptrap-probe --url <url> [options]

  -u, --url <url>       MCP server URL (Streamable HTTP transport)
  -b, --bearer <tok>    Authorization: Bearer <tok>
  -d, --describe <txt>  Short description of what the agent does (helps the
                        LLM analyses bias correctly)
      --endpoint <url>  Override mcptrap submission endpoint (defaults to
                        https://mcptrap.lyuata.com/api/audit/from-probe)
  -y, --yes             Skip the consent prompt (CI use)
      --json            Print the response as JSON
  -h, --help            Show help
  -v, --version         Show version
```

## What gets sent

The CLI calls these MCP methods, in order:

- `initialize` (handshake)
- `tools/list`
- `prompts/list` (if the server advertises the capability)
- `resources/list` (if the server advertises the capability)

It **never** calls `tools/call`, `resources/read`, or any mutating
method. The probe is read-only by construction.

The submission to mcptrap contains the server info, the tools array,
and optional prompts and resources. The original schema is hashed for
cache lookup and analyzed in-request; raw tool descriptions are not
persisted server-side.

## Authorization

By running `mcptrap-probe` you confirm you own or have written
authorization to scan the target MCP server. The first run prompts for
explicit consent. Use `--yes` to skip the prompt in CI.

## License

MIT.
