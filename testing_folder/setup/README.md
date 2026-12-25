# Local Chatwoot operation

Prerequisites: Docker Engine with Compose, OpenSSL, Bash, and the Go toolchain specified by `go.mod`. The pinned runtime image is `chatwoot/chatwoot:v4.21.0` at OCI index digest `sha256:07a3aa251e5dcf605d63abcc4bded935247a8a811102867f41d93b8e765c72c5`; source is in `../chatwoot/` at commit `355a27017c9867e0dc1a2c8f1950d3cac851db0a`. PostgreSQL with pgvector and Redis are local Compose services. Chatwoot binds only to `127.0.0.1:3000`, PostgreSQL to `127.0.0.1:55433`. Docker volumes hold test data. Use only synthetic data.

From the repository root in Bash or WSL:

```bash
bash testing_folder/setup/bootstrap.sh
```

The script generates ignored local credentials, prepares Chatwoot's schema, seeds two company accounts and their agents, customers, API inboxes, three conversations, public replies and private notes, then creates a separate read-only database role and a local TLS bridge certificate. It prints only synthetic IDs. Visit `http://localhost:3000` and sign in with a seeded agent email and the password in the ignored `testing_folder/setup/.env` file. Keep that file and `testing_folder/runtime/` out of commits.

For the Go connector, load `testing_folder/runtime/bridge.env` into a dedicated bridge process environment and run:

```bash
go run ./cmd/tenint-chatwoot-bridge
```

`TENINT_CHATWOOT_BRIDGE_LISTEN` defaults to `127.0.0.1:9444`. Point Tenint's existing bridge adapter to `https://localhost:9444` and give Tenint the value of `TENINT_CHATWOOT_BRIDGE_TOKEN` through its configured token environment. Set `TENINT_CA_FILE` to the generated local certificate. Configure a real or local test issuer with audience matching Tenint's public MCP resource and mint claims mapping to `cw-account:<account-id>` and `cw-contact:<contact-id>` or `cw-user:<user-id>`. Add an `agent` policy role with tenant visibility and the three read tools; `requester` and `org_admin` retain the existing policy roles. The gateway never receives Chatwoot's database password.

Keep the bridge, gateway, and AI host in separate process environments. Do not source `bridge.env` in the AI host shell: it contains the read-only Chatwoot database credential and bridge service token. The gateway needs only the bridge token and its own issuer/audit configuration; the AI host needs only the user-scoped Tenint token and model key file.

For a DeepSeek Flash server-side agent run, set `LLM_BASE_URL=https://api.deepseek.com`, `LLM_MODEL=deepseek-flash`, and `LLM_API_KEY_FILE=testing_folder/apikey.txt` in the agent process. Do not put the key value in an environment variable, compose file, command line, browser, or logs. Configure the other `TENINT_*` host identity and MCP URL variables as in the root README. The agent's only ticket tool path is its user-scoped Tenint MCP connection.

Stop the local Chatwoot services with:

```bash
docker compose --env-file testing_folder/setup/.env -f testing_folder/setup/compose.yaml down
```

This preserves the local test volume. Use a fresh disposable volume for a repeatable seed from empty state. The `apikey.txt` file is never needed by Chatwoot, PostgreSQL, Redis, the bridge, or Tenint itself.
