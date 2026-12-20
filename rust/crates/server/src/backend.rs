//! `mcp_adapter::McpBackend` implementation wired to `memory_core::es` and `SHADOW_READONLY`.
//!
//! Owner: `S-A3`.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use contracts::identity::{Grant, SourceClass};
use contracts::mcp::DEGRADED_BM25_ONLY;
use mcp_adapter::{
    BrowseArgs, ForgetArgs, GetArgs, IngestArgs, McpBackend, RecallArgs, RememberArgs, ReviseArgs,
    ToolCallContext, ToolExecError,
};
use memory_core::es::{
    BackendError, EsConfig, IngestPlan, append_episode, browse, bump_use_counts, content_hash,
    get_with_chain, ingest_chunks, plan_ingest, recall, remember_fact, revise, stats, supersede,
};
use memory_core::identity::build_provenance;
use memory_core::rerank::ClaudeClient;
use memory_core::scoring::{format_iso_utc, now_unix_secs};
use memory_core::{Embedder, EsBackend};
use serde_json::{Map, Value, json};
use telemetry::Metrics;

fn has_iso_date(s: &str) -> bool {
    let bytes = s.as_bytes();
    for i in 0..bytes.len() {
        if bytes[i] != b'2' || i + 7 >= bytes.len() || bytes[i + 1] != b'0' {
            continue;
        }
        if i > 0 && bytes[i - 1].is_ascii_alphanumeric() {
            continue;
        }
        if !bytes[i + 2].is_ascii_digit() || !bytes[i + 3].is_ascii_digit() {
            continue;
        }
        let sep1 = bytes[i + 4];
        if sep1 != b'-' && sep1 != b'/' {
            continue;
        }
        let rest = &bytes[i + 5..];
        let m_len = if rest.len() >= 2 && rest[0].is_ascii_digit() && rest[1].is_ascii_digit() {
            2
        } else if !rest.is_empty() && rest[0].is_ascii_digit() {
            1
        } else {
            continue;
        };
        if rest.len() <= m_len || (rest[m_len] != b'-' && rest[m_len] != b'/') {
            continue;
        }
        let d_rest = &rest[m_len + 1..];
        let d_len = if d_rest.len() >= 2 && d_rest[0].is_ascii_digit() && d_rest[1].is_ascii_digit()
        {
            2
        } else if !d_rest.is_empty() && d_rest[0].is_ascii_digit() {
            1
        } else {
            continue;
        };
        if d_rest.len() == d_len || !d_rest[d_len].is_ascii_alphanumeric() {
            return true;
        }
    }
    false
}

fn contains_ci_word(haystack_lower: &str, needle: &str) -> bool {
    let mut start = 0;
    while let Some(pos) = haystack_lower[start..].find(needle) {
        let abs = start + pos;
        let before_ok = abs == 0 || !haystack_lower.as_bytes()[abs - 1].is_ascii_alphanumeric();
        if before_ok {
            return true;
        }
        start = abs + needle.len();
    }
    false
}

fn auto_route(content: &str) -> &'static str {
    if has_iso_date(content) {
        return "episode";
    }
    let lower = content.to_ascii_lowercase();
    for marker in [
        "i ",
        "we ",
        "today",
        "yesterday",
        "this session",
        "session summary",
    ] {
        if contains_ci_word(&lower, marker) {
            return "episode";
        }
    }
    for ja in ["完了", "した", "しました", "やった", "対応した"] {
        if content.contains(ja) {
            return "episode";
        }
    }
    "knowledge"
}

fn provenance_to_map(prov: contracts::identity::Provenance) -> Map<String, Value> {
    match serde_json::to_value(prov) {
        Ok(Value::Object(map)) => map,
        _ => Map::new(),
    }
}

fn map_backend_error(err: BackendError) -> ToolExecError {
    match err {
        BackendError::PolicyDenied => ToolExecError::PolicyDenied,
        other => ToolExecError::Execution(other.to_string()),
    }
}

#[derive(Clone, Debug)]
struct IngestJob {
    job_id: String,
    dataset: String,
    doc_key: String,
    doc_id: String,
    status: String,
    chunk_count: usize,
    started_at: String,
    finished_at: Option<String>,
    error: Option<String>,
}

pub struct ServerMcpBackend<E, M, C> {
    es: Arc<E>,
    embedder: Arc<M>,
    claude: Option<Arc<C>>,
    es_config: EsConfig,
    shadow_readonly: bool,
    jobs: Arc<Mutex<HashMap<String, IngestJob>>>,
    metrics: Arc<Metrics>,
}

impl<E, M, C> ServerMcpBackend<E, M, C> {
    pub fn new(
        es: Arc<E>,
        embedder: Arc<M>,
        claude: Option<Arc<C>>,
        es_config: EsConfig,
        shadow_readonly: bool,
        metrics: Arc<Metrics>,
    ) -> Self {
        Self {
            es,
            embedder,
            claude,
            es_config,
            shadow_readonly,
            jobs: Arc::new(Mutex::new(HashMap::new())),
            metrics,
        }
    }

    fn reject_if_shadow_readonly(&self) -> Result<(), ToolExecError> {
        if self.shadow_readonly {
            Err(ToolExecError::Execution(
                "shadow_readonly: write operations are disabled in shadow mode".to_owned(),
            ))
        } else {
            Ok(())
        }
    }

    fn claude_ref(&self) -> Option<&C> {
        self.claude.as_deref()
    }
}

impl<E, M, C> ServerMcpBackend<E, M, C>
where
    E: EsBackend + 'static,
    M: Embedder + 'static,
    C: ClaudeClient + 'static,
{
    async fn run_ingest(
        &self,
        ctx: &ToolCallContext,
        document: &str,
        dataset: &str,
        doc_key: Option<&str>,
        tags: Option<&[String]>,
        background: bool,
    ) -> Result<Value, ToolExecError> {
        let prov = provenance_to_map(build_provenance(
            &ctx.identity,
            &ctx.session_id,
            SourceClass::ToolOutput,
        ));

        match plan_ingest(document, doc_key, background) {
            IngestPlan::Empty => Ok(json!({
                "doc_id": Value::Null,
                "chunk_count": 0,
            })),
            IngestPlan::Inline {
                doc_key,
                new_doc_id,
                chunks,
            } => {
                let count = ingest_chunks(
                    self.es.as_ref(),
                    self.embedder.as_ref(),
                    self.claude_ref(),
                    &self.es_config,
                    &chunks,
                    dataset,
                    &doc_key,
                    &new_doc_id,
                    prov,
                    None,
                    tags,
                )
                .await
                .map_err(map_backend_error)?;
                Ok(json!({
                    "doc_id": new_doc_id,
                    "chunk_count": count,
                }))
            }
            IngestPlan::Background {
                job_id,
                doc_key,
                new_doc_id,
                chunks,
            } => {
                let chunk_count = chunks.len();
                let started_at = format_iso_utc(now_unix_secs() as i64);
                {
                    let mut jobs = self.jobs.lock().unwrap();
                    jobs.insert(
                        job_id.clone(),
                        IngestJob {
                            job_id: job_id.clone(),
                            dataset: dataset.to_owned(),
                            doc_key: doc_key.clone(),
                            doc_id: new_doc_id.clone(),
                            status: "running".to_owned(),
                            chunk_count,
                            started_at,
                            finished_at: None,
                            error: None,
                        },
                    );
                }
                let es = Arc::clone(&self.es);
                let embedder = Arc::clone(&self.embedder);
                let claude = self.claude.clone();
                let es_config = self.es_config.clone();
                let jobs = Arc::clone(&self.jobs);
                let dataset_bg = dataset.to_owned();
                let doc_key_bg = doc_key.clone();
                let new_doc_id_bg = new_doc_id.clone();
                let tags_bg = tags.map(ToOwned::to_owned);
                let job_id_bg = job_id.clone();

                tokio::spawn(async move {
                    let res = ingest_chunks(
                        es.as_ref(),
                        embedder.as_ref(),
                        claude.as_deref(),
                        &es_config,
                        &chunks,
                        &dataset_bg,
                        &doc_key_bg,
                        &new_doc_id_bg,
                        prov,
                        None,
                        tags_bg.as_deref(),
                    )
                    .await;
                    let finished_at = format_iso_utc(now_unix_secs() as i64);
                    let mut jobs = jobs.lock().unwrap();
                    if let Some(job) = jobs.get_mut(&job_id_bg) {
                        job.finished_at = Some(finished_at);
                        match res {
                            Ok(count) => {
                                job.status = "done".to_owned();
                                job.chunk_count = count;
                            }
                            Err(e) => {
                                job.status = "error".to_owned();
                                job.error = Some(e.to_string());
                            }
                        }
                    }
                });

                Ok(json!({ "job_id": job_id }))
            }
        }
    }
}

impl<E, M, C> McpBackend for ServerMcpBackend<E, M, C>
where
    E: EsBackend + 'static,
    M: Embedder + 'static,
    C: ClaudeClient + 'static,
{
    async fn recall(
        &self,
        _ctx: ToolCallContext,
        args: RecallArgs,
    ) -> Result<Value, ToolExecError> {
        let start = Instant::now();
        let res = recall(
            self.es.as_ref(),
            self.embedder.as_ref(),
            self.claude_ref(),
            &self.es_config,
            &args.query,
            args.memory_type.as_deref(),
            args.top_k,
            args.filters.as_ref(),
            args.include_auto,
        )
        .await
        .map_err(map_backend_error)?;
        self.metrics
            .record_phase("recall", "total", start.elapsed());

        if !self.shadow_readonly && !res.hits.is_empty() {
            let top_ids: Vec<String> = res.hits.iter().take(3).map(|h| h.id.clone()).collect();
            let es = Arc::clone(&self.es);
            let es_config = self.es_config.clone();
            tokio::spawn(async move {
                bump_use_counts(es.as_ref(), &es_config, &top_ids).await;
            });
        }

        let mut hits = Vec::with_capacity(res.hits.len());
        for h in res.hits {
            let mut obj = match serde_json::to_value(&h) {
                Ok(Value::Object(m)) => m,
                _ => Map::new(),
            };
            let memory_type = obj.remove("memory_type").unwrap_or(Value::Null);
            obj.insert("type".to_owned(), memory_type);
            hits.push(Value::Object(obj));
        }
        let mut out = Map::new();
        out.insert("hits".to_owned(), Value::Array(hits));
        if let Some(degraded) = res.degraded {
            out.insert(
                "degraded".to_owned(),
                Value::String(if degraded.is_empty() {
                    DEGRADED_BM25_ONLY.to_owned()
                } else {
                    degraded
                }),
            );
        }
        Ok(Value::Object(out))
    }

    async fn remember(
        &self,
        ctx: ToolCallContext,
        args: RememberArgs,
    ) -> Result<Value, ToolExecError> {
        self.reject_if_shadow_readonly()?;
        let start = Instant::now();

        let (routed, reason) = if args.memory_type == "auto" {
            let r = auto_route(&args.content);
            (
                r.to_owned(),
                format!("auto-routed to {r}; fact requires explicit type='fact'"),
            )
        } else {
            (args.memory_type.clone(), String::new())
        };

        let out = match routed.as_str() {
            "fact" => {
                let source_class = if ctx.identity.grant_enum() == Some(Grant::AuthorizationCode) {
                    SourceClass::UserStated
                } else {
                    SourceClass::ToolOutput
                };
                let prov = provenance_to_map(build_provenance(
                    &ctx.identity,
                    &ctx.session_id,
                    source_class,
                ));
                let res = remember_fact(
                    self.es.as_ref(),
                    self.embedder.as_ref(),
                    self.claude_ref(),
                    &self.es_config,
                    &args.content,
                    args.tags.as_deref(),
                    prov,
                )
                .await
                .map_err(map_backend_error)?;
                let mut obj = Map::new();
                obj.insert("action".to_owned(), Value::String(res.action));
                obj.insert("id".to_owned(), Value::String(res.id));
                obj.insert("routed_type".to_owned(), Value::String("fact".to_owned()));
                obj.insert(
                    "reason".to_owned(),
                    Value::String(if reason.is_empty() {
                        "explicit fact".to_owned()
                    } else {
                        reason
                    }),
                );
                obj.insert(
                    "reconcile_status".to_owned(),
                    Value::String(res.reconcile_status),
                );
                if let Some(tags_added) = res.tags_added {
                    obj.insert("tags_added".to_owned(), json!(tags_added));
                }
                Value::Object(obj)
            }
            "knowledge" => {
                let doc_key = content_hash(&args.content);
                let res = self
                    .run_ingest(
                        &ctx,
                        &args.content,
                        "notes",
                        Some(&doc_key),
                        args.tags.as_deref(),
                        true,
                    )
                    .await?;
                if let Some(job_id) = res.get("job_id").and_then(Value::as_str) {
                    json!({
                        "action": "added",
                        "id": job_id,
                        "job_id": job_id,
                        "routed_type": "knowledge",
                        "reason": if reason.is_empty() { "explicit knowledge".to_owned() } else { reason },
                    })
                } else if let Some(doc_id) = res.get("doc_id").and_then(Value::as_str) {
                    json!({
                        "action": "added",
                        "id": doc_id,
                        "routed_type": "knowledge",
                        "reason": if reason.is_empty() { "explicit knowledge".to_owned() } else { reason },
                    })
                } else {
                    json!({
                        "action": "noop",
                        "id": Value::Null,
                        "routed_type": "knowledge",
                        "reason": if reason.is_empty() { "explicit knowledge".to_owned() } else { reason },
                    })
                }
            }
            "episode" => {
                let prov = provenance_to_map(build_provenance(
                    &ctx.identity,
                    &ctx.session_id,
                    SourceClass::Reflection,
                ));
                let tags = args.tags.unwrap_or_default();
                let res = append_episode(
                    self.es.as_ref(),
                    self.embedder.as_ref(),
                    self.claude_ref(),
                    &self.es_config,
                    &args.content,
                    Some(&tags),
                    prov,
                )
                .await
                .map_err(map_backend_error)?;
                json!({
                    "action": res.action,
                    "id": res.id,
                    "routed_type": "episode",
                    "reason": if reason.is_empty() { "explicit episode".to_owned() } else { reason },
                })
            }
            other => {
                json!({
                    "action": "noop",
                    "id": Value::Null,
                    "routed_type": other,
                    "reason": format!("unknown type {:?}", args.memory_type),
                })
            }
        };

        self.metrics
            .record_phase("remember", "total", start.elapsed());
        Ok(out)
    }

    async fn ingest(&self, ctx: ToolCallContext, args: IngestArgs) -> Result<Value, ToolExecError> {
        self.reject_if_shadow_readonly()?;
        let start = Instant::now();
        let background = ctx.allowed_datasets.is_none();
        let out = self
            .run_ingest(
                &ctx,
                &args.document,
                &args.dataset,
                args.doc_key.as_deref(),
                args.tags.as_deref(),
                background,
            )
            .await?;
        self.metrics
            .record_phase("ingest", "total", start.elapsed());
        Ok(out)
    }

    async fn revise(&self, ctx: ToolCallContext, args: ReviseArgs) -> Result<Value, ToolExecError> {
        self.reject_if_shadow_readonly()?;
        let start = Instant::now();
        let source_class = if ctx.identity.grant_enum() == Some(Grant::AuthorizationCode) {
            SourceClass::UserStated
        } else {
            SourceClass::ToolOutput
        };
        let prov = provenance_to_map(build_provenance(
            &ctx.identity,
            &ctx.session_id,
            source_class,
        ));
        let new_id = revise(
            self.es.as_ref(),
            self.embedder.as_ref(),
            self.claude_ref(),
            &self.es_config,
            &args.id,
            &args.content,
            prov,
            ctx.identity.grant_enum(),
            &ctx.identity.agent,
        )
        .await
        .map_err(map_backend_error)?;
        self.metrics
            .record_phase("revise", "total", start.elapsed());
        Ok(json!({
            "action": "revised",
            "old_id": args.id,
            "new_id": new_id,
        }))
    }

    async fn forget(&self, ctx: ToolCallContext, args: ForgetArgs) -> Result<Value, ToolExecError> {
        self.reject_if_shadow_readonly()?;
        let start = Instant::now();
        let count = supersede(
            self.es.as_ref(),
            &self.es_config,
            args.id.as_deref(),
            args.dataset.as_deref(),
            args.doc_key.as_deref(),
            ctx.identity.grant_enum(),
            &ctx.identity.agent,
            ctx.allowed_datasets.as_ref(),
        )
        .await
        .map_err(map_backend_error)?;
        self.metrics
            .record_phase("forget", "total", start.elapsed());
        Ok(json!({
            "action": "superseded",
            "superseded_count": count,
        }))
    }

    async fn get(&self, _ctx: ToolCallContext, args: GetArgs) -> Result<Value, ToolExecError> {
        let start = Instant::now();
        let out = get_with_chain(
            self.es.as_ref(),
            &self.es_config,
            &args.id,
            args.include_chain,
        )
        .await
        .map_err(map_backend_error)?;
        self.metrics.record_phase("get", "total", start.elapsed());
        Ok(out)
    }

    async fn browse(
        &self,
        _ctx: ToolCallContext,
        args: BrowseArgs,
    ) -> Result<Value, ToolExecError> {
        let start = Instant::now();
        let res = browse(
            self.es.as_ref(),
            &self.es_config,
            args.memory_type.as_deref(),
            args.filters.as_ref(),
            &args.sort,
            args.limit,
        )
        .await
        .map_err(map_backend_error)?;
        self.metrics
            .record_phase("browse", "total", start.elapsed());
        serde_json::to_value(res).map_err(|e| ToolExecError::Execution(e.to_string()))
    }

    async fn memory_stats(&self, _ctx: ToolCallContext) -> Result<Value, ToolExecError> {
        let start = Instant::now();
        let job_values: Vec<Value> = {
            let jobs = self.jobs.lock().unwrap();
            jobs.values()
                .map(|j| {
                    let mut m = Map::new();
                    m.insert("job_id".into(), json!(j.job_id));
                    m.insert("dataset".into(), json!(j.dataset));
                    m.insert("doc_key".into(), json!(j.doc_key));
                    m.insert("doc_id".into(), json!(j.doc_id));
                    m.insert("status".into(), json!(j.status));
                    m.insert("chunk_count".into(), json!(j.chunk_count));
                    m.insert("started_at".into(), json!(j.started_at));
                    if let Some(fin) = &j.finished_at {
                        m.insert("finished_at".into(), json!(fin));
                    }
                    if let Some(err) = &j.error {
                        m.insert("error".into(), json!(err));
                    }
                    Value::Object(m)
                })
                .collect()
        };
        let out = stats(self.es.as_ref(), &self.es_config, job_values).await;
        self.metrics
            .record_phase("memory_stats", "total", start.elapsed());
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use memory_core::EsResponse;

    struct DummyEs;
    impl EsBackend for DummyEs {
        async fn call(
            &self,
            _request: memory_core::EsRequest,
        ) -> Result<EsResponse, memory_core::EsError> {
            Ok(EsResponse {
                status: 200,
                body: json!({}),
            })
        }
    }

    struct DummyEmbedder;
    impl Embedder for DummyEmbedder {
        fn dimensions(&self) -> usize {
            4
        }
        async fn embed_batch(
            &self,
            inputs: &[String],
            _input_type: memory_core::InputType,
        ) -> Result<Vec<Vec<f32>>, memory_core::EmbedError> {
            Ok(inputs.iter().map(|_| vec![0.0; 4]).collect())
        }
    }

    #[tokio::test]
    async fn recall_bumps_top_3_use_counts_unless_shadow_readonly() {
        struct RecordingEs(Mutex<Vec<String>>);
        impl EsBackend for RecordingEs {
            async fn call(
                &self,
                request: memory_core::EsRequest,
            ) -> Result<EsResponse, memory_core::EsError> {
                self.0.lock().unwrap().push(request.path.clone());
                if request.path.ends_with("/_search") {
                    let hits: Vec<Value> = (1..=5)
                        .map(|i| {
                            json!({
                                "_id": format!("doc-{i}"),
                                "_score": 10.0 - i as f64,
                                "_source": {
                                    "doc_id": format!("doc-{i}"),
                                    "content": format!("tea {i}"),
                                    "memory_type": "fact",
                                    "tags": [],
                                    "provenance": {"agent": "alice", "session_id": "s1", "source_class": "user-stated", "written_at": "2026-12-20T00:00:00Z"}
                                }
                            })
                        })
                        .collect();
                    Ok(EsResponse {
                        status: 200,
                        body: json!({"hits": {"hits": hits}}),
                    })
                } else {
                    Ok(EsResponse {
                        status: 200,
                        body: json!({}),
                    })
                }
            }
        }

        let ctx = ToolCallContext {
            identity: memory_core::identity::Identity {
                sub: "alice".into(),
                client_id: "claude".into(),
                grant: "authorization_code".into(),
                agent: "alice".into(),
            },
            session_id: "s1".into(),
            allowed_datasets: None,
        };

        let es_rw = Arc::new(RecordingEs(Mutex::new(Vec::new())));
        let rw = ServerMcpBackend::new(
            Arc::clone(&es_rw),
            Arc::new(DummyEmbedder),
            None::<Arc<crate::claude::ReqwestClaudeClient>>,
            EsConfig::default(),
            false,
            Arc::new(Metrics::with_path(telemetry::Component::Mcp, None)),
        );
        let _ = rw
            .recall(
                ctx.clone(),
                RecallArgs {
                    query: "tea".into(),
                    memory_type: None,
                    top_k: 5,
                    filters: None,
                    include_auto: true,
                },
            )
            .await
            .unwrap();
        for _ in 0..20 {
            if es_rw
                .0
                .lock()
                .unwrap()
                .iter()
                .any(|p| p.ends_with("/_update_by_query"))
            {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        assert!(
            es_rw
                .0
                .lock()
                .unwrap()
                .iter()
                .any(|p| p.ends_with("/_update_by_query")),
            "expected bump_use_counts _update_by_query call"
        );

        let es_ro = Arc::new(RecordingEs(Mutex::new(Vec::new())));
        let ro = ServerMcpBackend::new(
            Arc::clone(&es_ro),
            Arc::new(DummyEmbedder),
            None::<Arc<crate::claude::ReqwestClaudeClient>>,
            EsConfig::default(),
            true,
            Arc::new(Metrics::with_path(telemetry::Component::Mcp, None)),
        );
        let _ = ro
            .recall(
                ctx,
                RecallArgs {
                    query: "tea".into(),
                    memory_type: None,
                    top_k: 5,
                    filters: None,
                    include_auto: true,
                },
            )
            .await
            .unwrap();
        assert!(
            !es_ro
                .0
                .lock()
                .unwrap()
                .iter()
                .any(|p| p.ends_with("/_update_by_query")),
            "shadow_readonly must skip bump_use_counts"
        );
    }

    #[tokio::test]
    async fn remember_knowledge_uses_plan_ingest_and_empty_is_noop() {
        let backend = ServerMcpBackend::new(
            Arc::new(DummyEs),
            Arc::new(DummyEmbedder),
            None::<Arc<crate::claude::ReqwestClaudeClient>>,
            EsConfig::default(),
            false,
            Arc::new(Metrics::with_path(telemetry::Component::Mcp, None)),
        );
        let ctx = ToolCallContext {
            identity: memory_core::identity::Identity {
                sub: "alice".into(),
                client_id: "claude".into(),
                grant: "authorization_code".into(),
                agent: "alice".into(),
            },
            session_id: "s1".into(),
            allowed_datasets: None,
        };
        let empty = backend
            .remember(
                ctx.clone(),
                RememberArgs {
                    content: "   ".into(),
                    memory_type: "knowledge".into(),
                    tags: None,
                },
            )
            .await
            .unwrap();
        assert_eq!(empty["action"], "noop");

        // >40 chunks routes through background plan_ingest and returns job_id.
        let big = "word ".repeat(30_000);
        let bg = backend
            .remember(
                ctx,
                RememberArgs {
                    content: big,
                    memory_type: "knowledge".into(),
                    tags: None,
                },
            )
            .await
            .unwrap();
        assert!(
            bg.get("job_id").is_some(),
            "expected background job_id, got {bg}"
        );
    }

    #[tokio::test]
    async fn ingest_returns_chunk_count_and_records_job_fields() {
        let backend = ServerMcpBackend::new(
            Arc::new(DummyEs),
            Arc::new(DummyEmbedder),
            None::<Arc<crate::claude::ReqwestClaudeClient>>,
            EsConfig::default(),
            false,
            Arc::new(Metrics::with_path(telemetry::Component::Mcp, None)),
        );
        let ctx = ToolCallContext {
            identity: memory_core::identity::Identity {
                sub: "alice".into(),
                client_id: "claude".into(),
                grant: "authorization_code".into(),
                agent: "alice".into(),
            },
            session_id: "s1".into(),
            allowed_datasets: None,
        };
        let empty = backend
            .ingest(
                ctx.clone(),
                IngestArgs {
                    document: "".into(),
                    dataset: "notes".into(),
                    doc_key: None,
                    tags: None,
                },
            )
            .await
            .unwrap();
        assert_eq!(empty["chunk_count"], 0);
        assert_eq!(empty["doc_id"], Value::Null);

        let inline = backend
            .ingest(
                ctx.clone(),
                IngestArgs {
                    document: "hello world".into(),
                    dataset: "notes".into(),
                    doc_key: Some("k1".into()),
                    tags: None,
                },
            )
            .await
            .unwrap();
        assert_eq!(inline["chunk_count"], 1);
        assert!(inline["doc_id"].is_string());

        let big = "word ".repeat(30_000);
        let queued = backend
            .ingest(
                ctx.clone(),
                IngestArgs {
                    document: big,
                    dataset: "notes".into(),
                    doc_key: None,
                    tags: None,
                },
            )
            .await
            .unwrap();
        assert!(queued["job_id"].is_string());
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        let st = backend.memory_stats(ctx).await.unwrap();
        let jobs = st["ingest_jobs"].as_array().unwrap();
        assert!(!jobs.is_empty());
        let j = &jobs[0];
        assert!(j.get("chunk_count").is_some());
        assert!(j.get("doc_id").is_some());
        assert!(j.get("started_at").is_some());
    }

    #[tokio::test]
    async fn shadow_readonly_rejects_writes_but_allows_reads() {
        let backend = ServerMcpBackend::new(
            Arc::new(DummyEs),
            Arc::new(DummyEmbedder),
            None::<Arc<crate::claude::ReqwestClaudeClient>>,
            EsConfig::default(),
            true,
            Arc::new(Metrics::with_path(telemetry::Component::Mcp, None)),
        );
        let ctx = ToolCallContext {
            identity: memory_core::identity::Identity {
                sub: "alice".into(),
                client_id: "claude".into(),
                grant: "authorization_code".into(),
                agent: "alice".into(),
            },
            session_id: "s1".into(),
            allowed_datasets: None,
        };
        let err = backend
            .remember(
                ctx.clone(),
                RememberArgs {
                    content: "x".into(),
                    memory_type: "fact".into(),
                    tags: None,
                },
            )
            .await
            .unwrap_err();
        assert!(matches!(err, ToolExecError::Execution(m) if m.contains("shadow_readonly")));

        let err = backend
            .forget(
                ctx.clone(),
                ForgetArgs {
                    id: Some("1".into()),
                    dataset: None,
                    doc_key: None,
                },
            )
            .await
            .unwrap_err();
        assert!(matches!(err, ToolExecError::Execution(m) if m.contains("shadow_readonly")));

        // Read path (memory_stats) succeeds.
        let stats_res = backend.memory_stats(ctx).await.unwrap();
        assert!(stats_res.get("counts").is_some());
    }
}
