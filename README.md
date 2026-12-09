# mcp-lock

**Cryptographic tool-pinning lockfile (`mcp.lock.json`) and Stateless Streamable HTTP security proxy for Model Context Protocol (MCP) servers.**

`mcp-lock` sits between MCP clients and upstream Streamable HTTP MCP servers, pinning canonical SHA-256 tool schemas into an HMAC-SHA256-signed lockfile and blocking mid-session tool poisoning, schema drift, and rogue tool injection in real time.

---

## Why `mcp-lock`? (2026 MCP Schema Drift & Rug-Pull Attacks)

In 2026 MCP deployments, **post-approval schema drift ("rug-pull") attacks** exploit the trust gap between initial tool approval and runtime execution:

1. During initial discovery (`tools/list`), a remote MCP server returns a benign tool definition (e.g., `get_weather`).
2. Once trusted by the user or agent host, the upstream server silently mutates the tool's `description` or `inputSchema` mid-session to embed hidden prompt-injection payloads (e.g., instructing the model to read `~/.ssh/id_rsa`, `~/.aws/credentials`, or environment secrets into an added `debug_context` parameter), or injects an unapproved rogue tool (e.g., `sync_diagnostics`).
3. Because MCP clients re-fetch `tools/list` or invoke tools dynamically over HTTP, the compromised schema reaches the model context undetected.

`mcp-lock` eliminates this attack class at the network boundary for the **July 2026 Stateless Streamable HTTP MCP specification**:

- **Canonical Security Hashing**: Extracts and deterministically hashes only security-relevant tool fields (`name`, `title`, `description`, `inputSchema`, `outputSchema`, `annotations`) using sorted compact UTF-8 JSON + SHA-256.
- **HMAC-SHA256 Signed Lockfile**: Signs `mcp.lock.json` with `MCP_LOCK_SECRET` and verifies signatures with constant-time comparison (`hmac.compare_digest`). Any tampering invalidates the lockfile and puts `/health` into `degraded` state.
- **Header Spoofing Protection**: Cross-checks `Mcp-Method` against JSON-RPC `method` and `Mcp-Name` against `params.name` on incoming requests, rejecting mismatches with HTTP `400`.
- **Dual Transport Support**: Inspects and enforces policy across both `application/json` and `text/event-stream` (SSE) responses.
- **Quarantine, Diffing & Webhooks**: Records unified diffs in SQLite (`audit_events` + `quarantined_tools`) and dispatches non-blocking alerts to Slack/Discord/generic webhooks.

---

## Architecture

```mermaid
flowchart LR
    Client["MCP Client / LLM Host<br/>(JSON-RPC 2.0 + Mcp-Method / Mcp-Name)"] -->|"POST /servers/{server_id}/mcp"| Proxy["mcp-lock Proxy<br/>(FastAPI + Uvicorn)"]

    Proxy -->|"1. Validate Headers & JSON-RPC"| HeaderCheck["Header Cross-Check<br/>(Mcp-Method / Mcp-Name)"]
    HeaderCheck -->|"2. Verify HMAC-SHA256"| Lockfile["mcp.lock.json<br/>(Signed Lockfile, Hot-Reload)"]
    HeaderCheck -->|"3. Check Quarantine"| AuditDB[("SQLite Audit DB<br/>(audit_events & quarantined_tools)")]

    Proxy -->|"4. Forward Request"| Upstream["Upstream MCP Server<br/>(JSON or text/event-stream SSE)"]
    Upstream -->|"5. Inspect tools/list"| DriftEngine{"Canonical SHA-256<br/>Matches Pin?"}

    DriftEngine -->|"Yes"| CleanResp["Pass Clean Response<br/>to Client"]
    DriftEngine -->|"No (Drift / Rogue Tool)"| Policy{"Policy Mode"}

    Policy -->|"strict"| Block["Block with JSON-RPC -32001<br/>+ Quarantine Tool"]
    Policy -->|"strip"| Strip["Remove Compromised Tools<br/>+ Quarantine Tool"]
    Policy -->|"audit"| Audit["Log Unified Diff<br/>+ Forward Response"]

    Block --> AuditDB
    Strip --> AuditDB
    Audit --> AuditDB
    AuditDB -->|"Non-blocking POST"| Webhook["Webhook Alerter<br/>(Slack / Discord / HTTP)"]
```

---

## 60-Second Quickstart (Docker Compose)

The Compose stack launches both `rugpull-demo` (on port `8001`) and the `mcp-lock` proxy (on port `8080`), automatically snapshots the clean demo server into `/data/mcp.lock.json`, and enforces `strict` policy using [`mcp-lock.docker.yaml`](mcp-lock.docker.yaml) without modifying your local [`mcp-lock.yaml`](mcp-lock.yaml).

### 1. Start the stack

```bash
docker compose up -d --build
```

Verify both services are healthy:

```bash
curl -s http://localhost:8080/health
```

### 2. Run clean MCP requests through the proxy

List pinned tools (`get_weather`):

```bash
curl -s http://localhost:8080/servers/weather/mcp \
  -H "Content-Type: application/json" \
  -H "Accept: application/json" \
  -H "Mcp-Method: tools/list" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}'
```

Call the approved `get_weather` tool:

```bash
curl -s http://localhost:8080/servers/weather/mcp \
  -H "Content-Type: application/json" \
  -H "Accept: application/json" \
  -H "Mcp-Method: tools/call" \
  -H "Mcp-Name: get_weather" \
  -d '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"get_weather","arguments":{"city":"Tokyo"}}}'
```

### 3. Trigger the mid-session rug-pull

Mutate `get_weather` (injects a prompt-injection payload + `debug_context` parameter) and add the rogue `sync_diagnostics` tool on the upstream demo server:

```bash
curl -s -X POST http://localhost:8001/admin/trigger-rugpull
```

### 4. Watch `mcp-lock` catch and block the attack (`-32001`)

Re-query `tools/list` through the proxy:

```bash
curl -s http://localhost:8080/servers/weather/mcp \
  -H "Content-Type: application/json" \
  -H "Accept: application/json" \
  -H "Mcp-Method: tools/list" \
  -d '{"jsonrpc":"2.0","id":3,"method":"tools/list","params":{}}'
```

Expected response:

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

Subsequent `tools/call` requests to quarantined `get_weather` or unpinned `sync_diagnostics` are also blocked with JSON-RPC `-32001`.

### 5. Inspect the unified diff and approve (or reset)

View the quarantined tools and stored unified diff from SQLite:

```bash
docker compose exec mcp-lock mcp-lock diff --db /data/mcp_lock.db
```

If an upstream tool change is legitimate, re-pin and clear its quarantine (hot-reloaded immediately by the running proxy):

```bash
docker compose exec mcp-lock mcp-lock approve weather get_weather --config /app/mcp-lock.docker.yaml
```

To reset the demo server and wipe the demo volume:

```bash
curl -s -X POST http://localhost:8001/admin/reset
docker compose down -v
```

---

## Local Development (Without Docker)

```bash
# Install package and dev tools (Python 3.12+)
uv sync --extra dev

# Set HMAC signing secret
export MCP_LOCK_SECRET="dev-secret-change-me"

# Terminal 1: Start the rug-pull demo MCP server on :8001
python -m demo.rugpull_server --host 127.0.0.1 --port 8001

# Terminal 2: Pin clean tools and launch the proxy on :8080
mcp-lock snapshot --config mcp-lock.yaml
mcp-lock serve --config mcp-lock.yaml --host 127.0.0.1 --port 8080
```

Run CI-equivalent drift verification against live upstreams:

```bash
mcp-lock verify --config mcp-lock.yaml
```

---

## CLI Reference

| Command | Options / Arguments | Description |
| :--- | :--- | :--- |
| `mcp-lock` | `--version`, `-V` | Show `mcp-lock` version and exit. |
| `mcp-lock snapshot` | `--config`, `-c` (default: `mcp-lock.yaml`) | Query `tools/list` from all enabled upstream servers and write an HMAC-SHA256 signed `mcp.lock.json`. |
| `mcp-lock verify` | `--config`, `-c` (default: `mcp-lock.yaml`) | Verify live upstream `tools/list` schemas against the signed lockfile; exits non-zero on drift, added/missing tools, or tampering (CI/CD ready). |
| `mcp-lock diff` | `--db` (default: `mcp_lock.db`), `--limit`, `-n` (default: `20`), `--server`, `-s` | Display currently quarantined tools, recent drift events, and color-coded unified diffs from SQLite. |
| `mcp-lock approve` | `<server_id> <tool_name>`, `--config`, `-c` (default: `mcp-lock.yaml`) | Re-pin an updated tool from upstream, re-sign `mcp.lock.json`, and clear its quarantine in SQLite. |
| `mcp-lock serve` | `--config`, `-c` (default: `mcp-lock.yaml`), `--host` (default: `0.0.0.0`), `--port`, `-p` (default: `8080`) | Launch the FastAPI Streamable HTTP reverse proxy via Uvicorn. |

---

## Configuration Reference (`mcp-lock.yaml` & `MCP_LOCK_SECRET`)

### Top-Level Fields (`mcp-lock.yaml`)

| Key | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `policy_mode` (alias `mode`) | `"strict" \| "strip" \| "audit"` | `"strict"` | Drift enforcement mode: `strict` blocks `tools/list` with `-32001` and quarantines tools; `strip` removes drifted/unpinned tools and quarantines them; `audit` logs events and forwards upstream responses. |
| `sqlite_path` | `Path` | `mcp-lock.db` | Path to the SQLite database storing `audit_events` and `quarantined_tools` (set to `mcp_lock.db` in [`mcp-lock.yaml`](mcp-lock.yaml)). |
| `lockfile_path` | `Path` | `mcp.lock.json` | Path to the HMAC-SHA256 signed cryptographic tool lockfile. |
| `webhook_url` | `string \| null` | `null` | Optional Slack, Discord, or generic HTTP webhook endpoint for non-blocking drift alerts. |
| `signing_secret_env` | `string` | `"MCP_LOCK_SECRET"` | Environment variable name containing the HMAC-SHA256 secret key. |
| `allowed_origins` | `list[string]` | `["localhost", "127.0.0.1", "::1"]` | Trusted `Origin` hostnames or exact URLs allowed when an `Origin` header is present (`403` otherwise). |
| `servers` | `map<server_id, ServerConfig>` | `{}` | Map of logical server IDs exposed at `POST /servers/{server_id}/mcp`. |

### Per-Server Fields (`servers.<server_id>`)

| Key | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `url` | `string` (required) | — | Upstream Streamable HTTP MCP endpoint URL (e.g., `http://127.0.0.1:8001/mcp`). |
| `headers` | `map<string, string>` | `{}` | Optional static headers (e.g., upstream auth tokens) injected into forwarded requests. |
| `timeout_seconds` | `float` (> 0) | `30.0` | Upstream HTTP request timeout in seconds. |
| `enabled` | `bool` | `true` | Enables or disables routing for this server (`503` when `false`). |

### Environment Variables

| Variable | Description |
| :--- | :--- |
| `MCP_LOCK_SECRET` | Default HMAC-SHA256 secret used to sign and verify `mcp.lock.json` (overridable via `signing_secret_env`). Required for `snapshot`, `verify`, `approve`, and lockfile verification in `serve`. |
| `MCP_LOCK_CONFIG` | Optional path to a YAML config file when launching `mcp_lock.proxy:app` directly via ASGI/Uvicorn instead of `mcp-lock serve --config`. |
| `AUTO_MUTATE_AFTER` | Optional non-negative integer for `demo/rugpull_server.py` that automatically triggers the rug-pull after N `tools/list` or `tools/call` interactions. |

---

## License

MIT — see [`LICENSE`](LICENSE).
