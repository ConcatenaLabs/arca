# bark-rest

The REST API server (`arca-rest`, library `bark_rest`) for `barkd`, built on top
of `arca-wallet` (`bark`) with `axum` and `utoipa`.

## Architecture notes

- The background daemon (`bark/src/daemon/mod.rs`) runs alongside the REST
  server in `barkd`. They share the same underlying `Wallet` and therefore the
  same exit state.
- Unless `daemon_manual_sync` is enabled, the daemon automatically progresses
  unilateral exits at the cadence configured by `daemon_sync_interval_secs`
  (`bark/src/config.rs`).
- The daemon does **not** auto-claim — `claim` must be called via the API.
- `ExitProgressResponse.done` becomes `true` when all exits reach the
  `Claimable` state (`wallet.exit_mgr().has_pending_exits()` returns `false`).

## Writing OpenAPI documentation

Endpoints in `bark-rest/src/` are annotated with `utoipa` (`summary` and
`description` fields). For terminology, formatting, and general writing
conventions, see [CONTRIBUTING/style_guide.md](../CONTRIBUTING/style_guide.md).

### Summaries

Summaries appear as page titles and sidebar entries in the API reference. Keep
them short and descriptive — typically 2–5 words — phrased as imperative actions
(for example, "Get exit status", "Board a specific amount").

### Descriptions

- **Self-contained**: Each endpoint's description stands on its own. Repeat
  essential detail rather than cross-referencing another endpoint (avoid phrases
  such as "same detail as the single VTXO endpoint").
- **Accurate**: Match the implementation in source, including what the endpoint
  triggers and any background side effects (such as the daemon progressing
  exits).
- **Concise**: Cover what the endpoint does and what callers need to know to use
  it, without unnecessary repetition.
- **Daemon awareness**: Where the daemon automates follow-up behaviour (such as
  exit progression), say so and reference the configuration setting
  (`daemon_sync_interval_secs`) rather than hardcoding a duration.

## Regenerating the OpenAPI spec and client

Before pushing changes that touch `bark-rest/src/`, regenerate the OpenAPI
specification and the generated client crate:

```bash
just generate-bark-rest-client
```

This writes `bark-rest/openapi.json` and regenerates `bark-rest-client` from it.
Stage the regenerated files alongside your source changes so the schema, client,
and handlers stay in sync.
