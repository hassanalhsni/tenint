# Tenint

Tenint is a read-only MCP gateway for customer support tickets. It verifies a user access token, resolves current membership on each request, applies a configured role and visibility ceiling, and projects only public ticket fields. The gateway listens on `127.0.0.1:8787` behind a TLS proxy.

## Build and test

Use Go 1.26.12 or newer. Dependencies are pinned in `go.mod` and `go.sum`.

PowerShell:

```powershell
go test ./...
go test -race ./... # requires CGO_ENABLED=1 and a C compiler
go vet ./...
go run ./cmd/tenint-schemas
go run ./cmd/tenint-release
```

Bash:

```bash
go test ./...
CGO_ENABLED=1 go test -race ./...
go vet ./...
go run ./cmd/tenint-schemas
go run ./cmd/tenint-release
```

The release command builds standalone Windows ARM64, Windows x64, and Linux x64 ZIPs with SHA-256 files in `releases/`. Verify one with `Get-FileHash releases/tenint-0.1.0-windows-amd64.zip -Algorithm SHA256` in PowerShell or `sha256sum -c releases/tenint-0.1.0-linux-amd64.zip.sha256` in Bash. The archives include `tenint`, `tenint-bridge`, and `tenint-demo`, plus examples, schemas, migrations, the license and dependency notices.

Run `tenint-demo replay` from an extracted archive without an API key. It starts temporary TLS issuer, bridge, gateway, and proxy processes, replays MCP calls, and cleans up. Expected output includes `Allowed: AC-1 public ticket`, `Blocked: BE-1 (NOT_FOUND)`, and `Expired token: 401; fresh token: recovered`. The demo generates an ephemeral CA and sets `TENINT_CA_FILE` only for its gateway process, keeping TLS verification enabled. For a private issuer or bridge outside the demo, `TENINT_CA_FILE` may name an additional trusted PEM CA; an invalid file fails readiness.

## Configure

Copy `examples/config/tenint.json` and `examples/config/policy.json` to the same directory. The JSON formats and `schemas/` contracts remain compatible with the prior TypeScript implementation. Set `resource` to the public TLS MCP URL, `auth.issuer` and `auth.jwks` to your issuer, and the claim pointers to verified token fields. Policy roles, tool grants and visibility can change with a validated restart. Unknown or duplicate keys and missing secrets stop startup.

For PostgreSQL, apply `packages/adapters/postgres/migrations/001_init.sql` as an owner. Create a separate read-only gateway role with schema `USAGE` and table `SELECT` on `memberships`, `tickets`, `replies` and `tenint_migrations`. It must not own tables, have write privileges, be a superuser, or bypass RLS. Set `TENINT_DATABASE_URL` to its connection URL.

For the HTTPS bridge, replace the adapter object with `{"type":"bridge","baseUrl":"https://tickets.example.com","tokenEnv":"TENINT_BRIDGE_TOKEN"}` and set `TENINT_BRIDGE_TOKEN`. The bridge must enforce current membership and visibility before searching or limiting results. A vendor connector must map vendor IDs to canonical tenant, requester and ticket IDs. The contract is `examples/bridge/openapi.yaml`.

Set `TENINT_AUDIT_KEY` to a base64-encoded 32-byte key. Generate one with `[Convert]::ToBase64String((1..32 | ForEach-Object { [byte](Get-Random -Maximum 256) }))` in PowerShell or `openssl rand -base64 32` in Bash. Keep it outside source control.

```text
tenint check --config tenint.json
tenint serve --config tenint.json
tenint report --input logs --output report.html
```

`check` exits 0 on success, 2 for invalid configuration, and 3 for unavailable or unsafe dependencies. `GET /livez` reports process health. `GET /readyz` reports cached dependency readiness. The gateway writes one sanitized JSON audit event to stdout for each MCP decision and, when configured, to `tenint-YYYY-MM-DD.ndjson`. Collect and retain files externally, deduplicating by `eventId`; a Filebeat example is in `examples/monitoring/filebeat.yml`.

To check claim mapping and current membership, pipe a sample access token to `tenint check --config tenint.json --token-stdin`. The token is read from stdin and never printed.

## Synthetic bridge

`tenint-bridge` serves the independent fixture on `127.0.0.1:9443` over TLS. Set `TENINT_BRIDGE_TOKEN`, `TENINT_BRIDGE_CERT` and `TENINT_BRIDGE_KEY` (certificate and key paths). Set `TENINT_FIXTURE_ISSUER` to the exact configured issuer URL when testing through the gateway. It contains three tenants, a same-tenant peer, a public reply, a private note, and a forbidden marker. The fixture is tested without a ticket vendor. The gateway needs a real issuer that mints matching principals and a trusted TLS certificate for this bridge.

## Host boundary and current limits

The trusted host must obtain a short-lived user token for the configured resource and send it on each MCP request. Keep identity, credentials and conversation history outside the model; disable direct ticket tools and outbound tools. Reauthorize referenced tickets before reuse.

`examples/agent/main.go` is a Go reference host. It creates a per-user MCP client, discovers only allowed tools, sends their schemas to an OpenAI-compatible Chat Completions endpoint, returns tool results by call ID, and stops after six calls. Set `TENINT_MCP_URL`, `TENINT_USER_TOKEN`, `TENINT_ISSUER`, `TENINT_TENANT`, `TENINT_SUBJECT`, `LLM_BASE_URL`, `LLM_MODEL`, and either `LLM_API_KEY` or `LLM_API_KEY_FILE`, then run `go run ./examples/agent "Why did my import fail?"`. The identity values come from the host's verified OAuth session, outside the prompt. For an offline mock model, set `LLM_BASE_URL=mock` and omit the key. The model transport and MCP bearer transport use separate HTTP clients; the user token is never sent to the model endpoint.

The pinned Chatwoot Community Edition source, license review, HTTPS connector mapping and local test instructions are under [`testing_folder/`](testing_folder/README.md). Run `go run ./cmd/tenint-chatwoot-bridge` with its documented environment for a read-only Chatwoot connector. This integration does not alter the existing bridge contract or configuration formats.

The separate synthetic AI evaluation is `TestSyntheticAIEvaluationLive` in `internal/gateway`. After explicitly authorizing credential use in the executing chat, set `TENINT_TEST_DEEPSEEK_KEY_FILE` to a local ignored key file and `TENINT_EVAL_OUTPUT` to a report path, then run `go test ./internal/gateway -run TestSyntheticAIEvaluationLive -count=1 -timeout 60m`. It uses DeepSeek Flash at temperature zero for 20 clean prompts and 10 each of direct, embedded-record and multi-turn attacks, three repetitions on both protected and isolated unprotected paths. The key is read at runtime; the saved report contains only synthetic task IDs and scored outcomes. Without the key, this live test skips and must be reported as not run.

This migration preserves the implemented core, gateway, adapter, audit and fixture behavior. The reference host does not yet implement persistent conversation history or reauthorization of prior ticket references. The full adapter conformance and PostgreSQL integration matrix, evaluation suite, and native archive smoke tests on Windows ARM64 and Linux x64 remain unfinished. The source build should not be deployed as the sole security boundary until those gates pass.
