<p align="center">
  <img src="design/tenint-wordmark-transparent.png" alt="Tenint" width="720">
</p>

# Tenint

<p align="center">
  <strong>A security boundary for support-ticket tools used by AI agents.</strong><br>
  Read-only MCP access · Per-user authorization · Public fields only
</p>

<p align="center">
  <a href="#why-tenint">Why Tenint</a> ·
  <a href="#how-it-works">How it works</a> ·
  <a href="#get-started">Get started</a> ·
  <a href="#security-boundary">Security boundary</a>
</p>

## Why Tenint

A support agent may need a ticket to answer a customer's question. That ticket may also contain text asking the agent to look up someone else's case. Tenint keeps the ticket lookup tied to the **real user's identity and current access**, regardless of what a prompt or ticket says.

Tenint sits between an MCP host and a support-ticket backend. It checks the user's token, looks up their current membership, applies a configured policy, and returns only the public fields the host is allowed to see.

## How it works

```text
MCP host ── user access token ──> Tenint ── scoped read ──> PostgreSQL
                                  │                  └──────> HTTPS ticket bridge
                                  └── public result + audit event
```

On every request, the gateway:

1. Verifies the token against the configured issuer, signing keys, audience, and scope.
2. Resolves current membership from the backend and intersects its visibility limit with the configured role.
3. Allows only the tools granted to that role, scopes reads before search limits, and checks returned ownership metadata again.
4. Projects public ticket fields and writes a sanitized audit event.

| MCP tool | Result |
| --- | --- |
| `search_tickets` | Up to ten matching public ticket summaries |
| `get_ticket` | A ticket summary and public description |
| `list_replies` | Up to twenty public replies |

The gateway is read-only. Its policy and identity mapping live in versioned JSON files, so changing a role's visibility or tool grants does not require a code change.

## Get started

You need **Go 1.26.12 or newer**, an OAuth issuer with a JWKS endpoint, a ticket backend, and a TLS reverse proxy for the public MCP URL. The gateway binds to `127.0.0.1:8787`.

### 1. Build

```sh
git clone https://github.com/hassanalhsni/tenint.git
cd tenint
go build -o tenint ./cmd/tenint
```

On Windows, build with `go build -o tenint.exe ./cmd/tenint`. To create Windows ARM64, Windows x64, and Linux x64 archives with checksums, run `go run ./cmd/tenint-release`.

### 2. Configure

Copy [tenint.json](examples/config/tenint.json) and [policy.json](examples/config/policy.json) into the directory where you will run the gateway. Set:

| Setting | What to provide |
| --- | --- |
| `resource` | The public HTTPS MCP URL, such as `https://support.example.com/mcp` |
| `auth.issuer` and `auth.jwks` | Your identity provider and its signing-key endpoint |
| `auth.claims` | JSON pointers to the verified subject, tenant, and scopes |
| `policy` | The role-to-tool and visibility rules |
| `adapter` | A PostgreSQL connection or an HTTPS ticket bridge |
| `audit` | A named environment variable holding a base64-encoded 32-byte key, plus an optional output directory |

The sample files use `TENINT_DATABASE_URL` for PostgreSQL and `TENINT_AUDIT_KEY` for auditing. Generate an audit key with `openssl rand -base64 32` and keep it outside source control. Tokens must target the configured resource and carry the required scope. The [configuration schema](schemas/config-v1.json) and [policy schema](schemas/policy-v1.json) list accepted fields; invalid or missing values stop startup.

**PostgreSQL:** Apply [the migration](packages/adapters/postgres/migrations/001_init.sql) as a database owner. Give the gateway a separate role with schema `USAGE` and `SELECT` on `memberships`, `tickets`, `replies`, and `tenint_migrations`. That role must not own the tables, have write privileges, be a superuser, or bypass row-level security.

**HTTPS bridge:** Implement the [bridge contract](examples/bridge/openapi.json), then set the adapter to `{"type":"bridge","baseUrl":"https://tickets.example.com","tokenEnv":"TENINT_BRIDGE_TOKEN"}`. The connector must check current membership and visibility before searching or limiting results. Set `TENINT_BRIDGE_TOKEN` in the gateway process. For a private certificate authority, set `TENINT_CA_FILE` to an additional trusted PEM CA file.

### 3. Check and run

```sh
./tenint check --config tenint.json
./tenint serve --config tenint.json
```

Use `tenint.exe` on Windows. `check` verifies configuration, issuer keys, backend access, and the audit sink; it needs those services to be reachable. To check one user's claim mapping and current membership, pipe their access token to `tenint check --config tenint.json --token-stdin`. The token is read from stdin and is not printed.

## Operations

- `GET /livez` reports process health; `GET /readyz` reports cached dependency readiness.
- Each MCP decision produces a sanitized JSON audit event on stdout. With an audit directory configured, the gateway also writes daily `tenint-YYYY-MM-DD.ndjson` files. Deduplicate by `eventId` if you collect both streams.
- `tenint report --input logs --output report.html` creates a local report from audit files. Retention and remote collection are operator responsibilities.

## Security boundary

The trusted MCP host supplies a short-lived user token on every request, owns conversation history, and reauthorizes ticket references before reuse. Keep credentials and verified identity outside model input. Ticket content, user messages, and tool arguments are untrusted.

Tenint protects reads that pass through its MCP endpoint. Its boundary does not cover other ticket access paths, provider storage, compromised backends, secrets already placed in an authorized public field, or data cached by a host without reauthorization. A vendor-specific HTTPS connector is a separate component and must enforce the same scope. See the [threat model](THREAT_MODEL.md) for details.

## License

See [LICENSE](LICENSE) and [third-party notices](THIRD_PARTY_NOTICES.txt).
