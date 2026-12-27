<p align="center"><img src="design/tenint-wordmark.svg" alt="Tenint" width="720"></p>

# Tenint

Tenint is a read-only Model Context Protocol (MCP) gateway for customer support tickets. It verifies a user access token, resolves current membership for every request, applies role and visibility limits, and returns only public ticket fields. It serves MCP on `127.0.0.1:8787` behind a TLS reverse proxy.

## Requirements

- Go 1.26.12 or newer to build from source.
- An OAuth issuer with a JWKS endpoint and user tokens issued for the configured MCP resource.
- A PostgreSQL ticket database or an HTTPS ticket bridge that implements the [bridge contract](examples/bridge/openapi.json).
- A TLS reverse proxy for the public MCP URL.

## Build

```sh
go build -o tenint ./cmd/tenint
```

On Windows, use `go build -o tenint.exe ./cmd/tenint`. To create platform archives with checksums, run `go run ./cmd/tenint-release`; output goes to `releases/`.

## Configure

Copy [tenint.json](examples/config/tenint.json) and [policy.json](examples/config/policy.json) into the same directory. Set `resource` to the public HTTPS MCP URL, `auth.issuer` and `auth.jwks` to your identity provider, and `auth.claims` to JSON pointers for the verified subject, tenant, and scopes. Tokens must include the configured audience and required scope. The [configuration](schemas/config-v1.json) and [policy](schemas/policy-v1.json) schemas describe the accepted fields. Unknown or duplicate keys and missing secrets stop startup.

For PostgreSQL, apply [the migration](packages/adapters/postgres/migrations/001_init.sql) as a database owner. Create a separate gateway role with schema `USAGE` and `SELECT` on `memberships`, `tickets`, `replies`, and `tenint_migrations`. The gateway role must not own these tables, have write privileges, be a superuser, or bypass row-level security. Set `TENINT_DATABASE_URL` to that role's connection URL.

For an HTTPS bridge, replace the adapter with:

```json
{"type":"bridge","baseUrl":"https://tickets.example.com","tokenEnv":"TENINT_BRIDGE_TOKEN"}
```

Set `TENINT_BRIDGE_TOKEN` in the gateway process. The bridge must check current membership and visibility before searching or limiting results. Vendor connectors map vendor IDs to canonical tenant, requester, and ticket IDs. The gateway rechecks returned records before projection. For private certificate authorities, set `TENINT_CA_FILE` to an additional trusted PEM CA file.

Set `TENINT_AUDIT_KEY` to a base64-encoded 32-byte key, stored outside source control. For example, generate one with `openssl rand -base64 32`. The configured audit directory must be writable by the gateway.

## Run

```sh
./tenint check --config tenint.json
./tenint serve --config tenint.json
```

Use `tenint.exe` on Windows. `check` validates configuration, issuer keys, backend access, and the audit sink. It exits with 0 on success, 2 for invalid configuration, and 3 for unavailable or unsafe dependencies. To verify claim mapping and current membership, pipe a sample access token to `tenint check --config tenint.json --token-stdin`. The token is read from stdin and is never printed.

The gateway exposes `GET /livez` for process health and `GET /readyz` for cached dependency readiness. It writes a sanitized JSON audit event to stdout for every MCP decision and, when configured, to daily `tenint-YYYY-MM-DD.ndjson` files. Collect and retain audit data externally; deduplicate by `eventId` when collecting from both outputs. Generate a local audit report with `tenint report --input logs --output report.html`.

## Host integration

A trusted host obtains a short-lived user token for the configured resource and sends it with every MCP request. It owns conversation history and must reauthorize ticket references before reuse. Keep identity and credentials outside model input and remove direct ticket data tools. The gateway offers `search_tickets`, `get_ticket`, and `list_replies` according to the configured policy and current membership.

See [the threat model](THREAT_MODEL.md) for trust boundaries and limits. This repository includes the gateway and adapter interface; a vendor-specific HTTPS connector must be implemented separately against the bridge contract.

## License

See [LICENSE](LICENSE) and [third-party notices](THIRD_PARTY_NOTICES.txt).
