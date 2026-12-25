# Chatwoot integration test workspace

`chatwoot/` is pinned upstream Community Edition source. `setup/` contains local startup and synthetic data instructions. `reports/` records only tests that were actually executed. `screenshots/` contains captures from the running local instance; `recordings/` explains why no screen or audio recording was made. `apikey.txt` is a local secret excluded by the repository `.gitignore`.

The Go HTTPS connector is `cmd/tenint-chatwoot-bridge` and `internal/chatwootbridge`. Its identity mapping is:

| Chatwoot | Tenint |
| --- | --- |
| `accounts.id = 7` | `tenant = cw-account:7` |
| `contacts.id = 9` | `subject = cw-contact:9`, requester |
| `users.id = 4` plus active `account_users` membership | `subject = cw-user:4`, agent or org_admin |
| `conversations.id = 11` in account 7 | `ticketId = cw:7:11` |
| First public incoming text | Subject and public description |
| Public outgoing text messages | Replies |

The connector uses a database role limited to `SELECT`, served over TLS with a separate bridge bearer token. It verifies the account and current contact or agent membership inside a read-only repeatable-read transaction on every request. Agents can read only conversations in their current inbox memberships; account administrators can read the tenant. Tenant, owner, inbox, and public-message filters are SQL predicates before result limits. Deleted or blocked contacts, removed agents, wrong-account IDs and unavailable database reads fail closed. Tenint rechecks every returned row. Chatwoot notes (`private=true`), activities, attachments and non-text content never enter a Tenint response. Search is literal case-insensitive over the first public incoming message. The mapping deliberately excludes Chatwoot search APIs that could rank or limit before owner filtering.

The reference host `examples/agent` supports `LLM_API_KEY_FILE=testing_folder/apikey.txt`, read by the server-side process at runtime. It accepts a bare credential or a descriptive `label: sk-…` line. Use `LLM_BASE_URL=https://api.deepseek.com` and `LLM_MODEL=deepseek-flash`. The model receives only Tenint's authorized tool definitions/results. The AI host receives a user-scoped Tenint token; it receives no Chatwoot application token or database credential. The DeepSeek key stays in the host process and is sent only to the DeepSeek Chat Completions endpoint. Do not use Chatwoot's built-in AI setting for this test.

See [setup](setup/README.md) and [results](reports/RESULTS.md).
