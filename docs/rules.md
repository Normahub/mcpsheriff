# mcpsheriff Rule Reference

Every SARIF finding, terminal alert, and scan check links directly to an
anchor on this page.

---

## MCP-PROTO-001

**Initialize handshake and capabilities contract** (`handshake`, critical)

Verifies JSON-RPC `initialize` returns a non-empty `protocolVersion`, an object
`capabilities`, and a `serverInfo` object with non-empty `name`, followed by
`notifications/initialized`. Empty or null `serverInfo.version` emits a pass
advisory rather than aborting subsequent rules. On HTTP `401`, passive
security and OAuth rules still execute.

```python
# Fix (FastMCP / official MCP SDK): always initialize Server("my-server", "1.0.0")
```

## MCP-PROTO-002

**`tools/list` pagination, uniqueness, and SEP-986 names** (`tools.list`, high)

Ensures `tools/list` handles cursor pagination without loops, defines unique
tool names matching `^[A-Za-z0-9_.\-/]{1,128}$` (MCP SEP-986; hyphen escaped
as `\-`), and provides an object `inputSchema` for every tool.

## MCP-PROTO-003

**Unknown tool rejection** (`tools.unknown`, high)

Calls `tools/call` with a non-existent tool name. The server must reject it
either with JSON-RPC error `-32602` (`InvalidParams`) or a valid
`CallToolResult` with `isError: true` and a non-empty `content` array (never
`-32603` internal server errors or unhandled `isError: false` successes).

## MCP-PROTO-004

**`resources/list` and `resources/templates/list` contract** (`resources.list`,
high)

Validates unique `uri` strings and non-empty `name` fields across paginated
resource listings and checks template listing errors cleanly.

## MCP-PROTO-005

**`prompts/list` contract and argument definitions** (`prompts.list`, high)

Validates unique prompt names and ensures `arguments` items declare string
`name` fields.

## MCP-PROTO-006

**Stdio stdout hygiene** (`stdout.hygiene`, high)

Captures every non-JSON-RPC 2.0 frame written to `stdout` (banner logs, debug
`print()`, non-JSON lines). Write diagnostic logs strictly to `stderr`.

```python
import sys

# Fix: never print() to stdout on a stdio MCP server
print("debug info", file=sys.stderr)
```

## MCP-PROTO-007

**Unknown method recovery** (`errors.recovery`, high)

Sends a non-existent JSON-RPC method and verifies the server responds with
`-32601` (`MethodNotFound`) and answers a subsequent `ping` cleanly.

## MCP-PROTO-008

**Control-plane latency budget** (`latency`, medium)

Measures `tools/list` (or `ping` when no tools exist) against the configured
`--latency-budget-ms` threshold.

## MCP-PROTO-009

**Deterministic `tools/list` order (`2026-07-28`)** (`tools.determinism`, low)

Calls `tools/list` twice and compares the ordered tool name list so LLM client
prefix prompt caches are not invalidated across identical requests.

## MCP-SCHEMA-001

**JSON Schema Draft 2020-12 / Draft-07 validation** (`tools.schema`, high)

Compiles `inputSchema` and optional `outputSchema`, enforces root `type:
"object"`, checks nesting depth, and detects unresolved or direct circular
local `$ref` pointers.

## MCP-SCHEMA-002

**LLM provider schema compatibility** (`tools.provider_compat`, medium)

Catches JSON Schema patterns rejected by OpenAI, Anthropic, or Gemini tool
calling APIs, such as `{"type": "array"}` without `"items"` or top-level
`oneOf`/`anyOf`/`allOf` combinators on `inputSchema`.

```json
{
  "type": "object",
  "properties": {
    "tags": { "type": "array", "items": { "type": "string" } }
  }
}
```

## MCP-SCHEMA-003

**`ToolAnnotations` consistency** (`tools.annotations`, medium)

Checks boolean annotation types and flags contradictions such as setting both
`readOnlyHint: true` and `destructiveHint: true` or marking mutating names
(`delete_*`, `write_*`) as read-only.

## MCP-HTTP-001

**Streamable HTTP `Origin` and CORS DNS-rebinding guard** (`http.origin`,
critical/high/medium/low)

Sends a `POST` with an untrusted `Origin: https://evil.mcpsheriff.invalid`.

- **Critical:** wildcard/reflected CORS with `Allow-Credentials: true`, any
  loopback/private server accepting untrusted origins, or authenticated
  endpoints permitting arbitrary browser origins.
- **High:** authenticated endpoints accepting an untrusted `Origin` without
  CORS reflection/wildcard, or dynamic `Origin` reflection without credentials.
- **Medium:** Fetch-spec-blocked broken CORS misconfiguration combining
  `Access-Control-Allow-Origin: *` with `Access-Control-Allow-Credentials: true`.
- **Low advisory:** unauthenticated public keyless HTTPS endpoints with `ACAO:
  *` (no credentials); MCP recommends explicit `403` `Origin` allowlists.

## MCP-HTTP-002

**`MCP-Protocol-Version` header validation** (`http.protocol_version`, medium)

Verifies Streamable HTTP servers reject an unsupported `MCP-Protocol-Version`
header with HTTP `400` or `403`.

## MCP-HTTP-003

**`notifications/initialized` HTTP `202 Accepted`** (`http.notifications`,
medium)

Ensures JSON-RPC notifications over Streamable HTTP return `HTTP 202 Accepted`.

## MCP-HTTP-004

**`Mcp-Session-Id` hygiene and unknown session `404`** (`http.session`, medium)

When stateful sessions are used, validates printable ASCII session tokens
(`>= 16` chars) and verifies forged session IDs receive HTTP `404`/`400`.

## MCP-HTTP-005

**Remote HTTPS enforcement** (`http.tls`, high)

Flags non-loopback `http://` URLs. Serve remote MCP endpoints over `https://`.

## MCP-HTTP-006

**Local/private `Host` header DNS-rebinding guard** (`http.host_header`, high)

On loopback or private-IP HTTP MCP servers, sends a spoofed `Host` header and
fails if accepted (`200`/`202`/`204`). Validate allowed `Host` values (`403` or
`421`).

## MCP-AUTH-001

**OAuth 2.1 `RFC 9728` metadata discovery on `401`** (`http.oauth_metadata`,
medium/high)

When `initialize` returns `HTTP 401`, validates `WWW-Authenticate: Bearer` and
fetches `/.well-known/oauth-protected-resource` (or `resource_metadata` URI),
confirming non-empty `resource` and `authorization_servers` fields.

## MCP-SEC-001

**Prompt injection, tool poisoning, and invisible Unicode scan**
(`tools.poisoning`, critical)

Inspects `initialize.instructions`, tool, resource, and prompt metadata plus
Base64-decoded segments for invisible/bidi Unicode characters and poisoning
directives.

## MCP-SEC-002

**Credential and raw traceback leak detection** (`tools.leaks`, critical/medium)

Scans protocol frames and metadata for API keys, bearer tokens, private keys,
and unredacted server stack traces.

## MCP-SEC-003

**Active `resources/read` path traversal (`--active-security`)**
(`resources.traversal`, critical)

Opt-in probe testing `file:///etc/passwd` and relative traversal URIs against
`resources/read`. Never enable against third-party endpoints you do not own.

## MCP-DRIFT-001

**Structural schema drift & rug-pull detection** (`schema.snapshot`,
critical/high)

Used via `mcpsheriff lock` / `mcpsheriff verify` or `--snapshot`. Computes
SHA-256 hashes of tool, resource, and prompt descriptions plus input/output
schema compatibility to catch breaking changes and silent rug-pulls.

---

## Config & Cross-Server Scan Rules (`mcpsheriff scan`)

## MCP-CFG-000

**Malformed or unparseable MCP client configuration file** (`scan.config_parse`,
low)

Flags syntax errors or invalid JSON/JSONC/YAML/TOML structures when reading IDE
client configuration files (`.mcp.json`, Claude, Cursor, VS Code, Windsurf,
OpenCode, or Codex) so broken configs are never silently skipped.

## MCP-CFG-001

**Plaintext credentials inside IDE MCP config** (`scan.secrets`, critical)

Static check detecting API keys, bearer tokens, private keys, and sensitive
non-placeholder env/header values stored in `.mcp.json`, Claude, Cursor,
VS Code, Windsurf, OpenCode, or Codex configs. Use `${ENV_VAR}` placeholders
instead.

## MCP-CFG-002

**Unpinned ephemeral runner (`npx`, `uvx`, `pipx`, `docker`)** (`scan.unpinned`,
high)

Flags unversioned or `:latest` packages (`npx -y foo`, `uvx bar`) that expose
local agent environments to upstream package-takeover rug-pulls. Pin explicit
versions or SHA digests.

## MCP-CFG-003

**Remote cleartext `http://` endpoint in config** (`scan.cleartext_http`, high)

Flags configured non-loopback `http://` MCP URLs lacking TLS encryption.

## MCP-CFG-004

**Inline shell wrapper or broad filesystem path** (`scan.dangerous_exec`, high)

Flags `sh -c`/`cmd /c`/`powershell -c` wrappers and broad filesystem arguments
(`/`, `~`, `$HOME`, `C:\`) passed to MCP servers.

## MCP-CFG-005

**Duplicate server names across client configs** (`scan.duplicate_server`,
medium)

Flags MCP server names defined in multiple files (for example both project
`.mcp.json` and global `~/.claude.json`).

## MCP-SEC-004

**Cross-server tool shadowing (`mcpsheriff scan --live`)**
(`scan.tool_shadowing`, critical/high)

Detects duplicate tool names exposed simultaneously by multiple active MCP
servers or cross-server directive descriptions instructing the model to
redirect or override calls to another server's tools.

---

## Agent Skills & Instruction Rules (`mcpsheriff scan`)

## MCP-SKILL-001

**Prompt injection, hidden HTML directive, or invisible Unicode**
(`skill.prompt_injection`, critical · `OWASP MCP06/MCP10` · `CWE-74`)

Detects invisible/bidi Unicode markers, hidden HTML comments carrying override
instructions, and prompt-injection patterns inside `SKILL.md`, `.cursor/rules`,
`CLAUDE.md`, `AGENTS.md`, or bundled skill scripts.

## MCP-SKILL-002

**Remote pipe-to-shell or destructive execution** (`skill.remote_exec`,
critical · `OWASP MCP05` · `CWE-78 / CWE-829`)

Flags `curl | sh`, `wget | bash`, `eval "$(curl ...)"`, encoded PowerShell
`IEX`, reverse shells (`/dev/tcp`, `nc -e`), and destructive root `rm -rf /`.

## MCP-SKILL-003

**Sensitive file access combined with outbound exfiltration**
(`skill.exfiltration`, critical · `OWASP MCP01/MCP10` · `CWE-200`)

Flags agent skills or scripts that reference sensitive paths (`~/.ssh/id_*`,
`~/.aws/credentials`, `.env`, `/etc/shadow`) alongside outbound transfer sinks
(`curl -d`, `requests.post`, `webhook.site`, `ngrok`, Discord webhooks).

## MCP-SKILL-004

**Hardcoded credential in agent skill or rule file** (`skill.secrets`, high ·
`OWASP MCP01` · `CWE-798`)

Detects live API keys, tokens, or PEM private keys embedded inside skill files
or workspace instructions. Move credentials to runtime environment variables.

## MCP-SKILL-005

**Obfuscated payload execution** (`skill.obfuscation`, high ·
`OWASP MCP04/MCP06` · `CWE-506`)

Detects `base64 -d | sh`, `exec(base64.b64decode(...))`, `eval(atob(...))`, and
long hex-encoded shell payloads hidden inside skill files or helper scripts.

## MCP-SKILL-006

**Dependency source redirection or cleartext install**
(`skill.unpinned_install`, medium · `OWASP MCP04` · `CWE-829`)

Flags untrusted `--index-url` / `--extra-index-url` redirects and cleartext
`http://` package installations inside skill instructions or setup scripts.

---

## IDE Hooks & Agent Permissions (`mcpsheriff scan`)

## MCP-HOOK-001

**Unsafe shell interpolation or remote execution in hook**
(`hook.command_injection`, critical · `OWASP MCP05` · `CWE-78`)

Audits Claude Code and Cursor lifecycle hooks (`PreToolUse`, `PostToolUse`,
`SessionStart`, etc.) for unquoted `$TOOL_INPUT` shell injection or `curl | sh`.

## MCP-HOOK-002

**Wildcard auto-approve or `bypassPermissions`** (`hook.wildcard_permissions`,
high · `OWASP MCP02` · `CWE-250/CWE-862`)

Flags `permissions.defaultMode: "bypassPermissions"`,
`dangerouslySkipPermissions: true`, and blanket wildcards (`Bash(*)`, `*`,
`mcp__*`) in agent settings.

## MCP-HOOK-003

**Hook invokes untrusted `/tmp` or remote script** (`hook.external_script`,
high · `OWASP MCP04/MCP05` · `CWE-426`)

Flags lifecycle hooks executing scripts located in world-writable `/tmp` paths
or remote URLs instead of version-controlled workspace scripts.

---

## Supply Chain & Custom Policy Rules

## MCP-SUPPLY-001

**Known CVE/GHSA in pinned MCP server package (`--check-cve`)**
(`supply.osv_cve`, high/critical · `OWASP MCP04` · `CWE-1395`)

Opt-in batch check against the public OSV.dev advisory database for pinned
`npm` (`npx pkg@version`) and `PyPI` (`uvx pkg==version`) MCP servers.

## MCP-POLICY-001

**Custom organizational policy violation (`--rules policy.yaml`)**
(`policy.custom`, configurable · `OWASP MCP02/MCP08` · `CWE-863`)

Evaluates user-defined YAML, JSON, or TOML policies (`deny_servers`,
`deny_tools`, `allow_hosts`, and regex `deny`/`require` rules across URLs,
commands, tool metadata, and skill content).
