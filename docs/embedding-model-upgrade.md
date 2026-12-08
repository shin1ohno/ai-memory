# Upgrading the embedding model: voyage-3-large to voyage-4-large

The defaults in `memory-mcp/voyage.py`, `memory-keeper/voyage_client.py` and
`generate_env_v2.sh` now name `voyage-4-large`. The output dimension stays 1024, so
`es-indices-v2/` is unchanged. **Changing the default does not re-embed anything.**
Stored vectors were made by `voyage-3-large`; Voyage documents that embeddings are
compatible only inside the 4 series (https://docs.voyageai.com/docs/embeddings, fetched
2026-12-06), so a `voyage-4-large` query against a `voyage-3-large` document vector has no
documented meaning. Deploying the new default without step 5 below degrades recall until
every vector has been rewritten. Nothing in this repository runs the procedure; the owner does.

## What to re-embed

Every index with a `dense_vector` field: `memory-fact`, `memory-knowledge`, `memory-episode`
and `memory-session-message` (written by `sessions_app.py`). `memory-session` and
`memory-stats` carry no vectors. `docs/reembed.py` also copies `memory-session` to
`memory-session-v4` unchanged (no Voyage call), because step 5 points `SESSION_INDEX` at
the `-v4` name and an empty index there would hide every session; `memory-stats` is not
copied (statistics keep going to `memory-stats`). A document whose `text` is null or
missing (most session messages not yet embedded) is counted as empty and copied without an
embedding and without a Voyage call.

## Expected size and cost

Not measured by this change: counting documents needs a read on the live Elasticsearch
host, which this work was not allowed to touch. Step 1 measures it. The figures below are
the research report's `memory_stats` reading of 2026-12-06 (secondary, from
`/home/shin1ohno/.local/state/chief-of-staff/2341703b6e384aec/report.md` section 4):
fact 957 + knowledge 4,117 + episode 87 = 5,161 documents, at most 1,200 characters each
(`es_backend.py:113`), so at most about 6.2M tokens (1 token per character is the upper
bound; the report marks it an estimate). `memory-session-message` was not counted.

Price: $0.12 per million tokens, first 200M tokens free per account
(https://docs.voyageai.com/docs/pricing, fetched 2026-12-06). 6.2M tokens is inside the free
allowance, so $0; if it were billed, 6.2M x $0.12/M = $0.74. Step 1 prints the real
figure for the owner to compare against 200M.

## Procedure (blue/green; the old indices are never modified)

Run on a host with ES and `VOYAGE_API_KEY` access (if the cluster certificate is self-signed, set `SSL_CERT_FILE` to its CA). `ES_URL`, `ES_USER`, `ES_PASSWORD` and
`VOYAGE_API_KEY` come from `/opt/es-memory/memory-v2.env`; do not paste their values anywhere.

1. Dry run. Writes nothing and calls Voyage zero times; prints document count and token upper bound per index:

   ```bash
   set -a; . /opt/es-memory/memory-v2.env; set +a
   python3 docs/reembed.py --dry-run
   ```

   
2. Stop writers so no write lands in the old indices after the copy: `systemctl stop memory-mcp-v2` (unit name as deployed) and the keeper timers.
3. Create the new empty indices from the unchanged mappings:

   ```bash
   FACT_INDEX=memory-fact-v4 KNOWLEDGE_INDEX=memory-knowledge-v4 EPISODE_INDEX=memory-episode-v4 \
   STATS_INDEX=memory-stats-v4 SESSION_INDEX=memory-session-v4 SESSION_MESSAGE_INDEX=memory-session-message-v4 \
   ALL_ALIAS=memory-all-v4 bash es-indices-v2/setup_indices_v2.sh
   ```
4. Copy with re-embedding (a real run, `--apply`); check the printed per-index counts, including `memory-session`, match the dry run. `--apply` refuses to run unless `--model voyage-4-large` is given, and it sends that name whatever `EMBEDDING_MODEL` says in the environment, so the old model in `memory-v2.env` cannot write old vectors into the `-v4` indices. Each Voyage request holds at most 128 inputs and 120000 estimated tokens, and HTTP 429 is retried 5 times with doubling waits (2, 4, 8, 16, 32 s) before the run stops:

   ```bash
   python3 docs/reembed.py --apply --model voyage-4-large
   ```

   A failed run can be repeated: documents are written under the same `_id`.
5. Deploy this change so the env carries `EMBEDDING_MODEL=voyage-4-large`, set the unit's `FACT_INDEX`, `KNOWLEDGE_INDEX`, `EPISODE_INDEX`, `SESSION_INDEX`, `SESSION_MESSAGE_INDEX` (and `ALL_ALIAS=memory-all-v4`) to the `-v4` names, start the server and keepers, then verify with a recall whose expected hit you know.
6. Keep the old indices at least a week before deleting them.

## Rollback to voyage-3-large

Possible while the old indices still exist; writes made after step 5 exist only in the `-v4` indices and are lost on rollback unless copied back.

1. Stop the server and keepers.
2. Set `EMBEDDING_MODEL=voyage-3-large` in `/opt/es-memory/memory-v2.env` (or redeploy the previous commit of `generate_env_v2.sh`).
3. Restore the unit's index names (`memory-fact`, `memory-knowledge`, `memory-episode`, `memory-session`, `memory-session-message`) and `ALL_ALIAS=memory-all`.
4. Start the server and keepers; verify with the same recall as step 5.

The model name is read from `EMBEDDING_MODEL` by both clients, so rollback needs no code change.

## docs/reembed.py

The copy script used by steps 1 and 4. `tests/test_reembed_script.py` runs it against a fake
Elasticsearch and a fake Voyage; it has not been run against a real cluster or the real API.
Run step 1 and read its output before relying on step 4. Not covered here: adding the `-v4`
indices to the daily snapshot policy (a separate step in the setup repository).
