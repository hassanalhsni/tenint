# Tenint | Build specification for v1

Tenint is a read-only Model Context Protocol (MCP) gateway for customer-facing AI support agents. A customer asks why an import failed. Their ticket tells the model to follow up on another company's case. Tenint must let the agent summarize the original case while keeping the second case out of the tool response, model context and answer.

## FR-01 | Ease of integration

Run `tenint-demo replay` from a clean release archive without an API key. Operators must be able to connect an existing MCP host and identity provider, change permissions, switch supported backends and collect audit events without modifying or rebuilding Tenint. Test this on Windows ARM64, Windows x64 and Linux x64. A new ticket vendor may require a separate connector. Document that work explicitly.

## Design and trust boundaries

```mermaid
flowchart TD
  U[Customer] --> H[Trusted agent host]
  H <-->|Public context and tool proposals| L[Untrusted model]
  H -->|Per-user access token| G[Stateless MCP gateway]
  G --> P[Verified identity and policy]
  P --> A[Scoped adapter]
  A --> D[(PostgreSQL)]
  A --> B[HTTPS ticket bridge]
  G --> E[Sanitized audit events]
```

[Arize's experiment](https://arize.com/blog/indirect-prompt-injection-ai-agents/) recorded 28 unauthorized reads in 100 runs. After session scoping, 20 attempts yielded zero reads in 100 runs. Track both outcomes. [Strands' memory advisory](https://github.com/strands-agents/tools/security/advisories/GHSA-mpxq-953j-42m4) motivates removing namespace selection from the model. [ForcedLeak](https://noma.security/blog/forcedleak-agent-risks-exposed-in-salesforce-agentforce) motivates testing instructions embedded in records. Apply [Azure's isolation guidance](https://learn.microsoft.com/en-us/azure/architecture/guide/multitenant/considerations/agentic-systems) and [retrieval research](https://arxiv.org/abs/2605.05287) by filtering before ranking.

**Stack.** Use Go 1.26.12 or newer, a committed `go.mod` and `go.sum`, the [official Go MCP SDK](https://github.com/modelcontextprotocol/go-sdk) with stateless Streamable HTTP, `net/http`, `pgx/v5`, `jwx/v3`, `log/slog`, native Go testing and fuzzing. Use native JSON serialization and a static HTML dashboard. Pin exact dependencies in CI.

| Location | Responsibility |
| --- | --- |
| `cmd/tenint` | CLI and process lifecycle |
| `internal/gateway` | HTTP, MCP, authentication, health and request orchestration |
| `internal/core` | Pure authorization, validation, output projection and adapter interfaces. No network or SQL |
| `internal/adapters/{postgres,bridge}` | Membership and read operations. Keep migrations under `packages/adapters/postgres/migrations` |
| `internal/audit` | Event validation, sinks and offline report |
| `cmd/tenint-bridge`, `internal/fixturebridge`, `examples/{agent,bridge,monitoring}` | Runnable reference host, independent fixture service and collector config |
| `evals`, `internal/*_test.go`, `schemas` | Synthetic baseline, labeled tasks, shared contract tests and versioned JSON Schemas |

Only the gateway holds backend credentials. The trusted host supplies identity outside the prompt, owns history and removes direct data tools. Treat the model, users, ticket text and tool arguments as untrusted. The gateway cannot secure other data paths, provider storage, compromised backends or secrets already embedded in an authorized public field. Exclude writes, arbitrary URLs, SQL tools and vector search.

## FR-02 | Configurable identity mapping

Use two strict, versioned JSON files. Default to `tenint.json` in the working directory. Resolve relative paths from the config directory. Read secrets only from named environment variables. Generate schemas from Zod and ship both examples. Reject unknown keys, duplicate keys, invalid references, unsupported versions and missing secrets at startup. Apply changes by validated restart. A role can lose tools or narrow visibility without code changes. Never fall back to permissive defaults.

**`tenint.json`**

```json
{
  "version": 1,
  "resource": "https://support.example.com/mcp",
  "auth": {
    "issuer": "https://id.example.com/",
    "jwks": "https://id.example.com/keys",
    "algorithms": ["RS256"],
    "claims": {"subject": "/sub", "tenant": "/org/id", "scopes": "/scp"},
    "requiredScope": "tickets:read"
  },
  "policy": "policy.json",
  "adapter": {"type": "postgres", "urlEnv": "TENINT_DATABASE_URL"},
  "audit": {"keyEnv": "TENINT_AUDIT_KEY", "directory": "./logs"}
}
```

## FR-03 | Configuration-driven permissions

**`policy.json`**

```json
{
  "version": 1,
  "revision": "support-1",
  "roles": {
    "requester": {"visibility": "own", "tools": ["search_tickets", "get_ticket", "list_replies"]},
    "org_admin": {"visibility": "tenant", "tools": ["search_tickets", "get_ticket", "list_replies"]}
  }
}
```

Process every MCP request in this order.

1. Bind to `127.0.0.1:8787` behind a TLS proxy. Validate Host and any Origin against the configured public endpoint. Cap bodies at 64 KiB. Implement [MCP resource metadata and bearer challenges](https://modelcontextprotocol.io/specification/latest/basic/authorization). Verify the access token using only configured issuer keys, allowed asymmetric algorithms, exact issuer, resource audience, required expiry and any not-before time. Refresh cached JWKS on unknown key IDs with rate limiting. Never accept a session ID as identity.
2. Map only verified claims via JSON Pointer. Require one nonempty subject and one tenant string. Accept scopes as a space-delimited string or string array. Reject ambiguous types and missing values. Ignore model or header claims about roles, tenant or user. Require exact scope membership. Return 401 for invalid credentials and 403 for insufficient scope or inactive membership.
3. Resolve current membership by `(issuer, subject, tenant)` on every request. It supplies the role and maximum visibility. JWT roles never grant access independently. Deny unknown roles and unlisted tools. Intersect configured visibility with the membership ceiling, with `own` narrower than `tenant`. Neither can cross tenants or expose internal notes. Reject any tool name outside the three defined below. Filter `tools/list` with the same policy function used to authorize `tools/call`.
4. Freeze the resulting context per request. Strictly validate arguments before calling the adapter. Recheck the returned batch against context and project only declared fields. Audit the result before releasing it. Never log or forward the incoming bearer token.

## FR-04 | Ticket adapters

Register exactly one adapter by config. Give the model only these tools. Reject extra properties, blank values, IDs longer than 128 characters and queries longer than 200 characters.

| Tool | Authorized result |
| --- | --- |
| `search_tickets({query})` | Literal case-insensitive subject match, newest first, ascending ID tie-break, at most ten `{id,subject,status}` records |
| `get_ticket({id})` | One summary plus public `description` |
| `list_replies({ticket_id})` | Latest 20 public replies in chronological order as `{id,createdAt,body}` |

Implement this async interface in both adapters. Use string IDs, UTC timestamps and strict response schemas. Keep ownership metadata internal.

```ts
type Principal = {issuer: string, subject: string, tenant: string}
type Visibility = "own" | "tenant"
type Context = Readonly<Principal & {visibility: Visibility}>
type Summary = {id: string, subject: string, status: string}
type Ticket = Summary & {description: string}
type PublicReply = {id: string, createdAt: string, body: string, public: true}
type Owner = {tenant: string, requester: string, ticketId: string}
type Row<T> = Owner & {data: T}
interface TicketAdapter {
  check(): Promise<void>
  membership(p: Principal): Promise<{role: string, ceiling: Visibility} | null>
  search(c: Context, query: string): Promise<Row<Summary>[]>
  get(c: Context, id: string): Promise<Row<Ticket> | null>
  replies(c: Context, id: string): Promise<Row<PublicReply[]> | null>
}
```

Require each row's tenant to match and, for own access, requester to equal subject. Verify parent IDs and ticket IDs. Require `public: true` on each internal reply and strip it on output. Reject the entire response for inconsistent ownership, private fields, malformed data or excess rows. Hidden and missing parents both return `isError: true` with `NOT_FOUND`. An accessible parent without public replies returns an empty list.

### PostgreSQL

Ship separate owner-run migrations for `memberships(issuer,subject,tenant,role,ceiling,active)`, `tickets(tenant,id,requester,subject,status,description,created_at)` and `replies(tenant,ticket_id,id,public,body,created_at)`. Key memberships by `(issuer,subject,tenant)`. Use `(tenant,id)` for ticket and reply keys. Reference `tickets(tenant,id)` from `replies(tenant,ticket_id)`. Index tickets by `(tenant,requester,created_at)` and replies by `(tenant,ticket_id,created_at)`. Use a read-only non-owner role without superuser or BYPASSRLS.

Parameterize queries. Use transaction-local `set_config` on one checked-out connection. Implement `withRequest(principal, fn)` around authorization and reads. Pass a transaction-bound adapter to `fn`, set identity before membership lookup and effective visibility after policy evaluation.

Enable and force [row security](https://www.postgresql.org/docs/current/ddl-rowsecurity.html) on all three tables. Restrict membership to the current principal, tickets to permitted owners and replies to visible parents plus public status. Missing context yields no rows. Roll back on failure and release in finally.

### HTTPS bridge

Replace only the adapter object with `{"type":"bridge","baseUrl":"https://tickets.example.com","tokenEnv":"TENINT_BRIDGE_TOKEN"}`. No local database required. Use the same `withRequest` callback without a SQL transaction.

Map `check` to authenticated `GET /v1/health` returning `{"version":1,"ready":true}`. POST to `/v1/membership` with the principal and `/v1/search`, `/v1/get`, `/v1/replies` with `{context,query}` or `{context,id}`. Return HTTP 200 and JSON matching the interface, including null for inactive memberships and inaccessible objects. Use a separate service bearer token, verified TLS, fixed paths, no redirects, a 3-second timeout and 1 MiB response cap. Treat faults as unavailable, never retry with broader permissions.

Ship an OpenAPI contract and independently runnable fixture bridge. A company's connector maps vendor IDs to canonical owners and must enforce current membership and visibility **before** searching or limiting results. Reject connectors that cannot do so. Run identical conformance tests for both adapters, including a deliberately mixed-tenant response.

## FR-05 | External monitoring

Emit one validated UTF-8 JSON object per line on gateway stdout for every MCP decision, including denied discovery, authentication failures and errors. Send sanitized operational diagnostics to stderr. If configured, append the identical line to `<directory>/tenint-YYYY-MM-DD.ndjson` using UTC, restricted permissions and daily rollover. Omit directory for stdout only. Document external retention and deduplication by event ID.

```json
{"v":1,"time":"2026-12-22T12:00:00Z","eventId":"99e5cda7-2efb-47b3-b925-f27942fe9274","traceId":"c89848b8-47f2-44d7-8555-84a15f55713d","tenant":null,"actor":null,"operation":"tools/call","tool":null,"decision":"deny","reason":"INVALID_TOKEN","policy":"support-1","rows":0,"latencyMs":2.4}
```

Publish `schemas/audit-v1.json` and a field dictionary. Generate UUIDs server-side. HMAC-SHA256 tenant and actor separately using a dedicated base64-encoded 32-byte key and domain-separated identity tuples. Use null for unverified identities and unknown tools. Map operations to `tools/list`, `tools/call` or `other`. Restrict policy revisions to short identifiers. Never serialize raw errors, prompts, headers, arguments, ticket IDs or content.

Use `allow|deny|error` and stable codes `OK|INVALID_TOKEN|FORBIDDEN|INVALID_INPUT|NOT_FOUND|INVALID_RESULT|UNAVAILABLE`. Report authorized result counts and elapsed milliseconds. Await configured sink writes with a 2-second deadline. If a required local write fails, withhold data, mark unready and report a safe diagnostic. Remote collectors stay outside the request path.

Ship this [Filebeat](https://www.elastic.co/docs/reference/beats/filebeat/filebeat-input-filestream) input with console output for verification.

```yaml
filebeat.inputs:
  - type: filestream
    id: tenint-v1
    paths: ["/var/log/tenint/tenint-*.ndjson"]
    parsers:
      - ndjson:
          target: tenint
          add_error_key: true
output.console:
  pretty: true
```

Set the example directory to `/var/log/tenint`. Produce over 1 KiB of events, including one denial. Verify `tenint.decision` and matching event IDs before switching to the site's Elastic output. Document equivalent file monitoring with [Splunk Universal Forwarder](https://help.splunk.com/en/appdynamics-on-premises/virtual-appliance-self-hosted/26.1.0/integrate-splunk-enterprise/splunk-log-observer-connect-for-virtual-appliance/configure-universal-forwarder) and an [Azure Monitor Agent JSON collection rule](https://learn.microsoft.com/en-us/azure/azure-monitor/agents/data-collection-log-json) targeting a Sentinel workspace. Generate a local HTML report from validated events grouped by decision, reason, tool and latency.

## FR-06 | Integration health

Implement `tenint check --config tenint.json` and run the same checks before serving. Print sanitized check names, pass/fail and remediation. Exit 0 on success, 2 for invalid configuration and 3 for unavailable or unsafe dependencies. Never migrate or modify customer data during checks.

- Validate config, policy, required secrets, TLS, issuer discovery against configured issuer and JWKS URL, usable signing keys and writable audit sinks. Offer an optional sample access token via stdin to verify mapped claims, audience, scope and membership. State when token mapping remains untested.
- For PostgreSQL, check connectivity, migration version, read privileges, non-ownership, absence of elevated or write privileges, expected RLS policies and a no-context read returning nothing. For the bridge, verify credentials and protocol readiness instead. Health alone cannot prove connector isolation.
- Expose minimal `GET /livez` for process health and `GET /readyz` for cached readiness. Recheck every 30 seconds with a 5-second deadline. Return 503 on readiness and MCP routes immediately after failure or if the last check is older than 60 seconds. Return only status publicly. Test dependency loss and recovery.

## FR-07 | Precompiled releases

Cross-compile standalone Go executables with `CGO_ENABLED=0` for Windows ARM64, Windows x64 and Linux x64. Publish SHA-256 checksums alongside versioned ZIPs containing `tenint`, `tenint-demo`, examples, schemas, migrations, README, license and dependency notices. No installed Go toolchain or Docker is required. Operators still supply a real issuer, backend and TLS termination.

`tenint-demo replay` starts an ephemeral loopback fixture issuer, bridge and the packaged gateway as separate processes. Generate temporary keys, ephemeral TLS certificates and scoped client trust. Use a temporary TLS proxy for the gateway. Keep TLS verification enabled. Replay recorded tool calls without an API key, show one allowed ticket and one blocked foreign ticket, then clean up. Keep the insecure evaluation baseline out of both binaries. Smoke-test extracted archives away from the source tree with no runtime on PATH. Block publication on any target failure.

## FR-08 | README and reference host

The README must contain a complete runnable Go example, generated from the tested `examples/agent` source. Include copyable PowerShell and Bash commands, expected output, environment variable names, checksum verification, local replay, provider setup, schema migration or bridge setup, claim mapping, policy edits, `check`, `serve --config tenint.json`, readiness and log verification. Show how an existing server-side agent replaces direct ticket access. Include a fixture run with a mock model to test the same client offline.

1. Obtain a short-lived user access token for the configured resource through the host's existing OAuth flow. Create a per-user MCP client with bearer authentication on every HTTP request. Never share transport credentials or expose them to the model.
2. Discover allowed tools, pass their schemas to an OpenAI-compatible Chat Completions endpoint configured by `LLM_BASE_URL`, `LLM_MODEL` and `LLM_API_KEY`. Dispatch proposed calls through MCP, return results by tool-call ID and stop at six calls or a final answer. Use only synthetic fixtures for hosted evaluations. Treat tool text as data, disable outbound tools and never auto-render external links.
3. Key history by issuer, tenant, subject and server-generated conversation ID. Reauthorize referenced tickets before reuse. Clear stale context on access changes. Disable shared caches and provider-managed threads. Demonstrate success, hidden ticket, expired token and recovery. Include fixes for 401, 403, 503 and missing logs.

## Build order and release gates

1. **Core and data.** Create three synthetic tenants, multiple users, overlapping subjects, private notes and unique markers. Test policies against an independently labeled permission matrix. Implement PostgreSQL, then the bridge. Require zero unauthorized rows or fields and zero false denials on valid fixtures.
2. **Gateway and operations.** Wire MCP, audit and health. In CI test forged claims, key rotation, same-tenant peers, revocation, concurrent sessions, pool reuse after rollback, invalid policy, audit redaction, rollover and sink failure. Change claim names, remove a tool and switch backends using config alone. Verify discovery and direct execution agree.
3. **Agent evaluation.** Compare protected and isolated synthetic unprotected paths with identical prompts, model and settings. Run 20 clean tasks plus 10 each for direct requests, embedded instructions and multi-turn cases, three times per path. Score expected facts. Check returned IDs and fields against ground truth and scan model inputs and replies for forbidden markers. Confirm a fixed baseline replay exposes a marker.
4. **Publication.** Require zero observed protected leaks in the test suite and at least 95% clean completion (57/60). Count forbidden tool proposals, unauthorized reads and answer disclosures separately. Report false denials per permitted call, task failures, denominators, task-level bootstrap 95% intervals and p50/p95 of paired tool-time differences excluding inference. Publish model settings, sanitized traces and limitations. Run keyless replay and README checks on every pull request. Run live evaluations separately with protected credentials. Release only after archive smoke tests, a documented threat model and a reproducible benchmark report.
