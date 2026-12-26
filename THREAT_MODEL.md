# Tenint threat model

## Boundaries

The trusted agent host supplies a per-user bearer token, owns conversation history, and removes direct ticket tools. Tenint verifies that token against the configured issuer and resource audience, resolves membership on each request, and intersects its ceiling with a configured role. The model, its tool arguments, ticket text, and user messages are untrusted. PostgreSQL RLS or the HTTPS connector scopes records before search and limiting; core projection rechecks every row before release.

## Protected assets

- Other tenants' tickets and replies.
- Same-tenant peers' tickets when visibility is `own`.
- Internal notes and ownership metadata in model-visible tool results.
- Bearer tokens, backend credentials, and raw identifiers in audit events.

## Assumptions and limits

The host must not expose another path to ticket data. Tenint cannot protect provider storage, compromised backends, secrets already placed in an authorized public field, or data the host cached without reauthorization. The bridge connector must independently enforce current membership and visibility before searching or limiting. Audit file retention and remote collectors are external operations. The synthetic evaluation and adapter matrix are recorded in `testing_folder/reports/RELEASE_GATES_2026-12-26.md`; the reference host still lacks persistent history and reauthorization of prior ticket references.
