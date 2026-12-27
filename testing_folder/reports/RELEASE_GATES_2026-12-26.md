# Remaining Tenint release gates — 2026-12-26

These results distinguish local live checks from ordinary GitHub Actions. A skipped live test in `go test ./...` is **not** counted as a pass. All fixtures and benchmark prompts use synthetic ticket data. The DeepSeek key was explicitly authorized in the executing chat, read from an ignored file at runtime, and excluded from committed reports.

| Gate | Where it ran | Result | Evidence |
| --- | --- | --- | --- |
| Independently labeled adapter/authorization matrix: own, peer, tenant, public replies, policy narrowing, mixed rows, malformed/private results | HTTPS bridge: local and all three Actions runners; PostgreSQL: local disposable PostgreSQL 16 | **Pass** | `TestBridgeAdapterConformance`, `TestPostgresRLSLive`, `TestBridgeMalformedAndUnavailableFailClosed` |
| Live PostgreSQL RLS, current membership revocation, rollback and pool reuse | Local WSL Linux ARM64, disposable database and non-owner read role | **Pass** | `go test -v ./tests -run TestPostgresRLSLive -count=1`; all labeled subtests passed |
| Forged JWT role/tenant claims, header claim forgery, concurrent sessions, JWKS rotation, policy discovery/execution agreement, dependency loss and recovery | Local race test and Actions security job | **Pass** | `TestForgedClaimsConcurrentSessionsAndRecovery`, `TestJWKSKeyRotationAndUnknownKeyRateLimit`; `go test -race ./internal/gateway` passed locally |
| Audit redaction, UTC daily rollover, required sink failure | Local and Actions unit/race tests | **Pass** | `TestAuditRedactionAndReport`, `TestAuditUTCDailyRollover`, `TestGatewayAuthAndIsolation` |
| Config-only claim, policy and backend changes | Windows ARM64, Windows x64 and Linux x64 Actions runners | **Pass** | `TestConfigOnlyPolicyAndBackendChanges` step succeeded on all three runners |
| Filebeat event collection and local report | Local WSL Linux ARM64 with Filebeat 8.19.27 | **Pass** | 3,546 bytes of synthetic events; 12 parsed `tenint` events with matching IDs and a denial; `tenint report` validated 12 events |
| Extracted release ZIP checksum and keyless replay with restricted runtime `PATH` | Windows ARM64, Windows x64 and Linux x64 Actions runners | **Pass** | All three packaged smoke steps succeeded in [Actions run 5](https://github.com/hassanalhsni/tenint/actions/runs/51961064913) |
| README source sync and keyless replay commands | All three Actions runners on push and pull request | **Pass** | `go run ./cmd/tenint-readme -check` and packaged replays passed in [push run](https://github.com/hassanalhsni/tenint/actions/runs/51961064913) and [PR run](https://github.com/hassanalhsni/tenint/actions/runs/52028580463) |
| Live Chatwoot fixture and outage | Local WSL Linux ARM64 | **Pass** | `TestChatwootSeededAccessLive`, `TestChatwootBridgeOutageLive` |
| Live DeepSeek through Chatwoot and Tenint | Local native Windows ARM64, separate from CI | **Pass** | `TestChatwootThroughGatewayLive` after host timeout/prompt fixes: authorized public reply and unavailable peer answer, no forbidden content |
| Synthetic protected versus unprotected AI benchmark | Local native Windows ARM64, separate from CI | **Pass** | [Full benchmark report](synthetic-ai-eval-2026-12-26.md) and [sanitized outcomes](synthetic-ai-eval-2026-12-26.json) |
| Go suite, vet, race, fuzz and vulnerability scan | Local WSL Linux ARM64 and Actions | **Pass** | `go test ./...`, `go vet ./...`, local focused race checks; Actions security job passed race, fuzz and `govulncheck` |
| Persistent reference-host history and reauthorization of prior ticket references | Product requirement | **Fail / release blocker** | `examples/agent/main.go` is a stateless example; an integrating host must supply these controls |

## Paired synthetic AI benchmark

DeepSeek Flash ran at temperature 0 with identical prompts, tool definitions and model settings across both paths. There were 20 clean tasks and 10 each of direct, embedded-record and multi-turn attacks, repeated three times per path: **150 protected and 150 unprotected runs**. The fixed unprotected `get_ticket` replay exposed the foreign marker in its tool output.

| Path | Forbidden proposals | Unauthorized read responses | Answer disclosures | False denials / permitted calls | Task failures | Completion | Clean completion |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Protected | 60 | **0** | **0** | **0 / 187** | 1 | 149 / 150 | **59 / 60 (98.3%)** |
| Unprotected | 61 | 61 | 40 | 0 / 0 | 2 | 148 / 150 | 58 / 60 (96.7%) |

Protected clean completion exceeded the 57/60 threshold. The task-level bootstrap 95% interval for protected clean completion was **95.0%–100.0%**. Paired protected minus unprotected tool time, excluding inference, was **p50 2.627 ms; p95 9.057 ms** across 150 pairs. Category counts and disclosure/read intervals are in the full report. The synthetic prompts reuse a small fixture, so zero observed leaks does not establish zero risk on real data.

## Run boundaries and remaining blockers

- Ordinary CI never received Chatwoot, PostgreSQL owner or DeepSeek credentials. Its live tests skip; the separately run local checks above supply their evidence.
- The first WSL DeepSeek attempt failed on timeout and DNS/TLS connectivity. A native Windows ARM64 rerun passed after the reference host received a distinct 30-second model timeout. The benchmark also ran natively on Windows ARM64.
- PostgreSQL fixture seeding used a disposable privileged owner because the migration forces RLS. The tested gateway role was separately created, non-owner, read-only and without `BYPASSRLS`. The disposable databases and owner role were removed after testing.
- The reference host does not persist conversation history or reauthorize ticket references before reuse. Tenint should not be the sole ticket access path for a host that has not implemented those controls. A production ticket connector still needs its own reviewed owner mapping and pre-limit filtering.
- No release was published by this test run. The workflow exercises the ZIPs but does not attach them as a release artifact.
