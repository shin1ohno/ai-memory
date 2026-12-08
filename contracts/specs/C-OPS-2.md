# C-OPS-2: Environment variables

Plan section 2.6. Python reference: `0d44015` (round-trip goldens captured at `612b1cb`/`17debf2`). Round-trip coverage: **partial**.

## Contract

Required: ES_URL, ES_PASSWORD, VOYAGE_API_KEY (the server does not start without them). Defaults: index
names memory-fact/-knowledge/-episode/-stats, alias memory-all, session indices memory-session and
memory-session-message, ES_USER elastic, EMBEDDING_PROVIDER voyage, EMBEDDING_MODEL voyage-4-large,
EMBEDDING_DIMENSIONS 1024, MCP_SESSION_IDLE_TIMEOUT 1800.

Inert when unset: CLIENT_POLICY (gate off), MEMORY_AUDIENCES in the proxy (no enforcement).
PROXY_SHARED_SECRET unset turns off the secret check on the MCP path only; the sessions API then refuses
every request with 403 `gate_unconfigured` (C-SES-2).

The proxy reads OIDC_ISSUER, OIDC_JWKS_URL, UPSTREAM_URL, PORT, PATH_PREFIX, RESOURCE_ID and
RESOURCE_METADATA_URL (both default to values derived from OIDC_ISSUER and PATH_PREFIX, C-HTTP-3/4),
MEMORY_AUDIENCES, ALLOWED_SUBS, ALLOWED_CLIENT_IDS, PROXY_SHARED_SECRET, and for telemetry
OTEL_SERVICE_NAME, DEPLOYMENT_ENVIRONMENT, MEMORY_PROXY_METRICS_FILE and MEMORY_PROXY_JWKS_METRICS_FILE.

Opt-in Claude features, all off by default (a switch is on only when its value, stripped and lower-cased,
is `1` or `true`): CLAUDE_RERANK (recall reorder, C-MCP-4), CLAUDE_ENRICH (an `enrichment` object on
written documents, C-MCP-4) and CLAUDE_ENRICH_EMBED (context header in the embedding input, C-EMB-1, only
together with CLAUDE_ENRICH). They read ANTHROPIC_API_KEY, CLAUDE_API_BASE_URL (default
`https://api.anthropic.com`), RERANK_MODEL (default `claude-haiku-5-5`), RERANK_TOP_N (20),
RERANK_TIMEOUT (5 s), ENRICH_MODEL (`claude-haiku-5-5`), ENRICH_TIMEOUT (8 s), MEMORY_DATA_CLASS (only
`personal` lets memory text reach the Claude API) and WORK_DATA_MARKERS (extra words that mark a memory as
work-sensitive).

## Python reference

- `memory-mcp/es_backend.py:39-50`
- `memory-mcp/es_backend.py:551-552 (switches)`
- `memory-mcp/voyage.py:27-35`
- `memory-mcp/identity.py:54,194,477`
- `memory-mcp/sessions_app.py:68-71`
- `memory-mcp/sessions_app.py:1556-1560 (gate_unconfigured)`
- `memory-mcp/server.py:83-85`
- `memory-mcp/rerank.py:1-18`, `memory-mcp/enrich.py:1-11`
- `memory-mcp/timing.py:28-31`
- `auth-proxy/proxy.py:49-52,63-90,156-157,343-348`

## Test

case `env_contract`.

## Notes

Every variable is set by name in run.py; the suite does not yet enumerate each default one by one.
