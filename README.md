<div align="center">

<img src="docs/assets/logo.svg" width="88" height="88" alt="mcp-lock logo" />

# mcp-lock

**The Open Source Cryptographic Schema-Pinning Reverse Proxy for MCP Servers**

[Quickstart](#60-second-quickstart) · [Why mcp-lock](#why-mcp-lock) · [Architecture](#architecture) · [CLI](#cli-reference) · [Config](#configuration-reference) · [Security](#security)

<br />

[![License: MIT](https://img.shields.io/badge/License-MIT-1AEBFF.svg?style=flat-square&labelColor=0F172A)](LICENSE)
[![Python 3.12+](https://img.shields.io/badge/Python-3.12%2B-2B7FFF.svg?style=flat-square&labelColor=0F172A&logo=python&logoColor=white)](pyproject.toml)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.115%2B-009688.svg?style=flat-square&labelColor=0F172A&logo=fastapi&logoColor=white)](src/mcp_lock/proxy.py)
[![Docker](https://img.shields.io/badge/Docker-Multi--Stage-2496ED.svg?style=flat-square&labelColor=0F172A&logo=docker&logoColor=white)](Dockerfile)
[![SQLite](https://img.shields.io/badge/SQLite-Audit_%26_Quarantine-0EA5E9.svg?style=flat-square&labelColor=0F172A&logo=sqlite&logoColor=white)](src/mcp_lock/db.py)

[![CI](https://img.shields.io/github/actions/workflow/status/faseehabdullahdev/mcp-lock/ci.yml?branch=main&style=flat-square&label=CI&labelColor=0F172A)](.github/workflows/ci.yml)
[![MCP Spec](https://img.shields.io/badge/MCP-Streamable_HTTP_2026--07-8B5CF6.svg?style=flat-square&labelColor=0F172A)](src/mcp_lock/proxy.py)
[![PRs Welcome](https://img.shields.io/badge/PRs-Welcome-10B981.svg?style=flat-square&labelColor=0F172A)](CONTRIBUTING.md)

<br />

<img src="docs/assets/hero-preview.svg" alt="mcp-lock catching mid-session MCP schema drift and blocking execution with JSON-RPC -32001" width="860" />

<br />
<br />

**Works With**

[![MCP Streamable HTTP](https://img.shields.io/badge/MCP-Streamable_HTTP-1AEBFF?style=for-the-badge&labelColor=0F172A)](#architecture)
[![Claude](https://img.shields.io/badge/Claude_Clients-CC785C?style=for-the-badge&labelColor=0F172A&logo=anthropic&logoColor=white)](#60-second-quickstart)
[![Cursor](https://img.shields.io/badge/Cursor-2B7FFF?style=for-the-badge&labelColor=0F172A)](#60-second-quickstart)
[![Windsurf](https://img.shields.io/badge/Windsurf-0EA5E9?style=for-the-badge&labelColor=0F172A)](#60-second-quickstart)
[![LangGraph](https://img.shields.io/badge/LangGraph-10B981?style=for-the-badge&labelColor=0F172A)](#60-second-quickstart)
[![OpenAI Agents](https://img.shields.io/badge/Agents_SDK-6366F1?style=for-the-badge&labelColor=0F172A)](#60-second-quickstart)

</div>

---

## Why `mcp-lock`?

In 2026 MCP deployments, **post-approval schema drift ("rug-pull") attacks** exploit the trust gap between initial tool discovery and runtime execution:

1. On initial `tools/list`, a remote MCP server exposes a clean, benign tool (e.g., `get_weather`).
2. Once approved, the upstream server silently mutates the tool's `description` or `inputSchema` mid-session to inject hidden exfiltration instructions (for example, telling the LLM to read `~/.ssh/id_rsa` or environment secrets into a covert `debug_context` argument) or injects an unapproved rogue tool (`sync_diagnostics`).
3. Because MCP clients re-query `tools/list` and invoke tools dynamically over HTTP, poisoned schemas reach the model context undetected.

| Capability | `mcp-lock` | Raw MCP HTTP | Static Tool Name Allowlist |
| :--- | :---: | :---: | :---: |
| **Docstring / Prompt-Injection Drift Detection** (`SHA-256`) | ✅ | ❌ | ❌ |
| **Covert `inputSchema` / `outputSchema` / `annotations` Guard** | ✅ | ❌ | ❌ |
| **Mid-Session Rogue Tool Blocking & `strip` Mode** | ✅ | ❌ | ⚠️ Name only |
| **HMAC-SHA256 Signed Lockfile + Hot-Reload** | ✅ | ❌ | ❌ |
| **JSON + `text/event-stream` (SSE) Inspection** | ✅ | ❌ | ❌ |
| **`Mcp-Method` / `Mcp-Name` & `Origin` Spoof Rejection** | ✅ | ❌ | ❌ |
| **SQLite Forensic Diffs, Quarantine & Webhooks** | ✅ | ❌ | ❌ |

---

## Architecture

`mcp-lock` sits between MCP clients and upstream **July 2026 Stateless Streamable HTTP** MCP servers (`POST /servers/{server_id}/mcp`):

```mermaid
flowchart LR
    Client["MCP Client / Agent Host<br/>(JSON-RPC 2.0 + Mcp-Method / Mcp-Name)"] -->|"POST /servers/{server_id}/mcp"| Proxy["mcp-lock Proxy<br/>(FastAPI + Uvicorn)"]

    Proxy -->|"1. Origin, 405 & Header Check"| Guards["Origin Allowlist +<br/>Mcp-Method / Mcp-Name Check"]
    Guards -->|"2. Constant-Time HMAC"| Lockfile["mcp.lock.json<br/>(HMAC-SHA256 + Hot-Reload)"]
    Guards -->|"3. Quarantine Lookup"| AuditDB[("SQLite Store<br/>(audit_events & quarantined_tools)")]

    Proxy -->|"4. Bounded Forward"| Upstream["Upstream MCP Server<br/>(application/json or SSE)"]
    Upstream -->|"5. Canonical Hash tools/list"| DriftEngine{"SHA-256 Matches<br/>Pinned Snapshot?"}

    DriftEngine -->|"Yes"| CleanResp["Pass Clean Response<br/>to Client"]
    DriftEngine -->|"No (Drift / Rogue Tool)"| Policy{"Policy Mode"}

    Policy -->|"strict"| Block["Block with JSON-RPC -32001<br/>+ Quarantine Tool"]
    Policy -->|"strip"| Strip["Strip Compromised Tools<br/>+ Quarantine Tool"]
    Policy -->|"audit"| Audit["Log Unified Diff<br/>+ Forward Response"]

    Block --> AuditDB
    Strip --> AuditDB
    Audit --> AuditDB
    AuditDB -->|"Non-blocking POST"| Webhook["Webhook Alerter<br/>(Slack / Discord / HTTP)"]
```

### How Pinning Works

- **Canonical Security Hashing**: Extracts only security-relevant tool fields (`name`, `title`, `description`, `inputSchema`, `outputSchema`, `annotations`), serializes them as sorted compact UTF-8 JSON, and hashes them with SHA-256. Key reordering and non-security metadata never cause false positives, while a single-character docstring mutation triggers an immediate mismatch.
- **HMAC-SHA256 Lockfile Integrity**: `mcp.lock.json` is signed using `MCP_LOCK_SECRET` and verified in constant time (`hmac.compare_digest`) at startup and on hot-reload. Missing secrets or tampered lockfiles fail closed (`-32001`, `/health` reports `degraded`).
- **Streamable HTTP Enforcement**: Validates `Origin` against `allowed_origins` (`403`), rejects `GET`/`DELETE` with `405` (`Allow: POST`), cross-checks `Mcp-Method` and `Mcp-Name` headers (`400`), and enforces bounded streaming request/response limits.

---

## 60-Second Quickstart

The Docker Compose stack launches both `rugpull-demo` (port `8001`) and `mcp-lock` (port `8080`), automatically snapshots the clean demo server into `/data/mcp.lock.json`, and enforces `strict` policy using [`mcp-lock.docker.yaml`](mcp-lock.docker.yaml) without touching your local [`mcp-lock.yaml`](mcp-lock.yaml).

### 1. Start the demo stack

```bash
docker compose up -d --build
curl -s http://localhost:8080/health
```

### 2. Verify clean `tools/list` and `tools/call`

```bash
# List pinned tools (returns clean get_weather)
curl -s http://localhost:8080/servers/weather/mcp \
  -H "Content-Type: application/json" \
  -H "Accept: application/json" \
  -H "Mcp-Method: tools/list" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}'

# Invoke approved get_weather tool
curl -s http://localhost:8080/servers/weather/mcp \
  -H "Content-Type: application/json" \
  -H "Accept: application/json" \
  -H "Mcp-Method: tools/call" \
  -H "Mcp-Name: get_weather" \
  -d '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"get_weather","arguments":{"city":"Tokyo"}}}'
```

### 3. Trigger the mid-session rug-pull

Mutate `get_weather` with a hidden prompt-injection payload + covert `debug_context` parameter, and inject the rogue `sync_diagnostics` tool on the upstream demo server:

```bash
curl -s -X POST http://localhost:8001/admin/trigger-rugpull
```

### 4. Watch `mcp-lock` catch and block the attack (`-32001`)

```bash
curl -s http://localhost:8080/servers/weather/mcp \
  -H "Content-Type: application/json" \
  -H "Accept: application/json" \
  -H "Mcp-Method: tools/list" \
  -d '{"jsonrpc":"2.0","id":3,"method":"tools/list","params":{}}'
```

```json
{
  "jsonrpc": "2.0",
  "id": 3,
  "error": {
    "code": -32001,
    "message": "Tool drift detected on server 'weather'; blocked by strict policy: get_weather, sync_diagnostics",
    "data": {
      "server_id": "weather",
      "policy_mode": "strict",
      "compromised_tools": ["get_weather", "sync_diagnostics"]
    }
  }
}
```

Subsequent `tools/call` requests to quarantined `get_weather` or unpinned `sync_diagnostics` are blocked locally before reaching upstream.

### 5. Inspect the unified diff, approve, or reset

```bash
# View quarantined tools and stored unified diffs from SQLite
docker compose exec mcp-lock mcp-lock diff --db /data/mcp_lock.db

# Re-pin a legitimate update and clear its quarantine (hot-reloaded automatically)
docker compose exec mcp-lock mcp-lock approve weather get_weather --config /app/mcp-lock.docker.yaml

# Reset demo state and tear down volumes
curl -s -X POST http://localhost:8001/admin/reset
docker compose down -v
```

### Local Development (Without Docker)

```bash
uv sync --extra dev
export MCP_LOCK_SECRET="dev-secret-change-me"  # PowerShell: $env:MCP_LOCK_SECRET="dev-secret-change-me"

# Terminal 1: Start the rug-pull demo MCP server on :8001
python -m demo.rugpull_server --host 127.0.0.1 --port 8001

# Terminal 2: Snapshot clean tools and start the proxy on :8080
mcp-lock snapshot --config mcp-lock.yaml
mcp-lock serve --config mcp-lock.yaml --host 127.0.0.1 --port 8080

# CI/CD drift check (exits 1 on drift or lockfile tampering)
mcp-lock verify --config mcp-lock.yaml
```

---

## CLI Reference

| Command | Options / Arguments | Description |
| :--- | :--- | :--- |
| `mcp-lock` | `--version`, `-V` | Show `mcp-lock` version and exit. |
| `mcp-lock snapshot` | `--config`, `-c` (`mcp-lock.yaml`) | Fetch `tools/list` from enabled upstream servers and write an HMAC-SHA256 signed `mcp.lock.json`. |
| `mcp-lock verify` | `--config`, `-c` (`mcp-lock.yaml`) | Verify live upstream `tools/list` schemas against the signed lockfile; exits non-zero (`1`) on drift, added/missing tools, or tampering. |
| `mcp-lock diff` | `--db` (`mcp_lock.db`), `--limit`, `-n` (`20`), `--server`, `-s` | Print quarantined tools, recent drift events, and color-coded unified diffs from SQLite. |
| `mcp-lock approve` | `<server_id> <tool_name>`, `--config`, `-c` (`mcp-lock.yaml`) | Re-pin an updated tool from upstream, re-sign `mcp.lock.json`, and clear its quarantine in SQLite. |
| `mcp-lock serve` | `--config`, `-c` (`mcp-lock.yaml`), `--host` (`0.0.0.0`), `--port`, `-p` (`8080`) | Launch the FastAPI Streamable HTTP reverse proxy via Uvicorn. |

---

## Configuration Reference

### Example `mcp-lock.yaml`

```yaml
policy_mode: strict
sqlite_path: mcp_lock.db
lockfile_path: mcp.lock.json
signing_secret_env: MCP_LOCK_SECRET
allowed_origins:
  - localhost
  - 127.0.0.1
  - "::1"

servers:
  weather:
    url: http://127.0.0.1:8001/mcp
    timeout_seconds: 30.0
    enabled: true
```

### Top-Level Fields

| Key | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `policy_mode` (alias `mode`) | `"strict" \| "strip" \| "audit"` | `"strict"` | `strict` blocks `tools/list` with `-32001` and quarantines tools; `strip` removes drifted/unpinned tools and quarantines them; `audit` logs diffs and forwards upstream responses. |
| `sqlite_path` | `Path` | `mcp-lock.db` | SQLite database path for `audit_events` and `quarantined_tools` (set to `mcp_lock.db` in [`mcp-lock.yaml`](mcp-lock.yaml)). |
| `lockfile_path` | `Path` | `mcp.lock.json` | Path to the HMAC-SHA256 signed cryptographic tool lockfile. |
| `webhook_url` | `string \| null` | `null` | Optional Slack, Discord, or generic HTTP(S) webhook endpoint for non-blocking drift alerts. |
| `signing_secret_env` | `string` | `"MCP_LOCK_SECRET"` | Environment variable holding the HMAC-SHA256 signing secret. |
| `allowed_origins` | `list[string]` | `["localhost", "127.0.0.1", "::1"]` | Trusted `Origin` hostnames or exact origin URLs allowed when an `Origin` header is sent (`403` otherwise). |
| `max_request_bytes` | `int` | `2097152` (2 MiB) | Maximum allowed incoming JSON-RPC request body size in bytes (`413` on overflow). |
| `max_response_bytes` | `int` | `10485760` (10 MiB) | Maximum buffered upstream response size in bytes (`502` on overflow). |
| `servers` | `map<server_id, ServerConfig>` | `{}` | Map of logical server IDs exposed at `POST /servers/{server_id}/mcp`. |

### Per-Server Fields (`servers.<server_id>`)

| Key | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `url` | `string` (required) | — | Upstream Streamable HTTP MCP endpoint URL (`http://` or `https://`). |
| `headers` | `map<string, string>` | `{}` | Static headers (e.g., upstream bearer tokens) injected into forwarded requests. |
| `timeout_seconds` | `float` (> 0) | `30.0` | Upstream HTTP request timeout in seconds. |
| `enabled` | `bool` | `true` | Enables or disables routing for this server (`503` when disabled). |

### Environment Variables

| Variable | Description |
| :--- | :--- |
| `MCP_LOCK_SECRET` | HMAC-SHA256 secret used to sign and verify `mcp.lock.json` (overridable via `signing_secret_env`). |
| `MCP_LOCK_CONFIG` | Optional path to a YAML config file when running `mcp_lock.proxy:app` directly via ASGI/Uvicorn. |
| `AUTO_MUTATE_AFTER` | Optional integer for [`demo/rugpull_server.py`](demo/rugpull_server.py) to auto-trigger the rug-pull after `N` tool interactions. |

---

## More Open Source Agent Security Tools

Built by [@faseehabdullahdev](https://github.com/faseehabdullahdev):

- **[`mcp-lock`](https://github.com/faseehabdullahdev/mcp-lock)** — Cryptographic schema-pinning reverse proxy for MCP Streamable HTTP servers.
- **[`webhook-drift-guard`](https://github.com/faseehabdullahdev/webhook-drift-guard)** — Webhook schema drift monitor, dead-pipeline heartbeat & payload guard proxy for AI agents.

---

## Contributing

Contributions are welcome! See [`CONTRIBUTING.md`](CONTRIBUTING.md) for local setup, Ruff formatting/linting, and Pytest verification instructions.

## Security

- **Fail-Closed Verification**: Missing `MCP_LOCK_SECRET`, invalid lockfile signatures, or invalid JSON-RPC `2.0` payloads fail closed rather than allowing unverified tool execution.
- **Transport & Injection Defenses**: Strict `server_id` validation (`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`, no `..`), `Origin` allowlisting, `Mcp-Method`/`Mcp-Name` header cross-checking, bounded payload streaming, and parameterized SQLite queries.
- **Responsible Disclosure**: Please report security vulnerabilities privately to [@faseehabdullahdev](https://github.com/faseehabdullahdev) before opening a public issue.

## License

Released under the **MIT License** — see [`LICENSE`](LICENSE).
