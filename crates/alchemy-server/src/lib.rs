//! Package `alchemy-server` implements the Alchemy control-plane `FunctionsService`,
//! `MetricsService`, authentication middleware (`modules-identity`), secret management
//! (`modules-secret`), plain HTTP invoke endpoints, and SPA UI hosting.
#![allow(clippy::result_large_err)]

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use alchemy_artifact::configure as configure_artifact;
use alchemy_bus::{
    Bus, BusError, BusMessage, HEARTBEAT_WILDCARD, HOST_SECRETS_INVALIDATE_SUBJECT,
    INSTANCES_SUBJECT, INVOCATION_WILDCARD, INVOCATIONS_SERVER_SUBJECT, InvocationStreamConfig,
    InvokeQueue, InvokeQueueConfig, LogStreamConfig, SERVER_HEARTBEAT_WILDCARD,
    SERVER_INVOCATIONS_SUBJECT, SERVER_SECRETS_SUBJECT, Subscription, attempt_log_subject,
    host_build_subject, host_compile_subject, invocation_subject, server_heartbeat_subject,
    server_result_subject, server_state_subject,
};
use alchemy_contract::compile as compile_contract;
use alchemy_datastore::{
    CreateFunctionParams, DEFAULT_TENANT_ID, DatastoreError, FinishBuildParams, FunctionRow,
    FunctionVersionRow, FunctionVersionStatus, InvocationRow, InvocationStatusRow,
    ListInvocationsParams, MetricsQuery, StartKindRow, Store, TimeseriesQuery,
    UpdateFunctionParams,
};
use alchemy_logs::{
    Bucket, attempt_key, key as log_key, output_key, read as read_log_bucket, read_output,
};
use alchemy_proto::functions::v1::functions_service_server::FunctionsService;
use alchemy_proto::functions::v1::{
    ContractViolation, CreateFunctionRequest, CreateFunctionResponse, CreateFunctionVersionRequest,
    CreateFunctionVersionResponse, DeleteFunctionRequest, DeleteFunctionResponse, Function,
    FunctionError, FunctionErrorKind, FunctionSpec, FunctionVersion,
    FunctionVersionStatus as ProtoVersionStatus, GetFunctionRequest, GetFunctionResponse,
    GetFunctionVersionRequest, GetFunctionVersionResponse, GetHostRequest, GetHostResponse,
    GetInvocationLogsRequest, GetInvocationLogsResponse, GetInvocationRequest,
    GetInvocationResponse, GetVersionRequest, GetVersionResponse, Host, Invocation,
    InvocationProtocol, InvocationStats, InvocationStatus, InvokeAsyncRequest, InvokeAsyncResponse,
    InvokeRequest, InvokeResponse, ListFunctionVersionsRequest, ListFunctionVersionsResponse,
    ListFunctionsRequest, ListFunctionsResponse, ListHostsRequest, ListHostsResponse,
    ListInstancesRequest, ListInstancesResponse, ListInvocationsRequest, ListInvocationsResponse,
    ListRuntimesRequest, ListRuntimesResponse, ListTemplatesRequest, ListTemplatesResponse,
    Network, PaginationRequest, PaginationResponse, Resources, SourceFile, SourceLayer,
    SourceLimits, StartKind, TailInvocationsRequest, TailInvocationsResponse,
    UpdateFunctionRequest, UpdateFunctionResponse, contract, invoke_response,
};
use alchemy_proto::host::v1::{
    ActiveInvocationsRequest, ActiveInvocationsResponse, Artifact as ProtoArtifact, ArtifactState,
    BuildRequest, BuildResponse, CompileRequest, CompileResponse,
    FunctionConfig as ProtoFunctionConfig, FunctionRunning, Heartbeat, InvocationEvent,
    InvocationRecords, InvokeRequest as HostInvokeRequest, InvokeResult as HostInvokeResult,
    Layer as ProtoLayer, ListInstancesRequest as HostListInstancesRequest,
    ListInstancesResponse as HostListInstancesResponse, SecretsInvalidate, SecretsRequest,
    SecretsResponse, ServerHeartbeat, build_response::Result as BuildResponseResult,
    invoke_response as host_invoke_response,
};
use alchemy_proto::metrics::v1::metrics_service_server::MetricsService as MetricsServiceTrait;
use alchemy_proto::metrics::v1::{
    GetQueueRequest, GetQueueResponse, Metric, MetricDimension, MetricGranularity,
    QueryAggregateRequest, QueryAggregateResponse, QueryTimeseriesRequest, QueryTimeseriesResponse,
};
use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path as AxumPath, Query as AxumQuery, State as AxumState};
use axum::http::{HeaderMap, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, TimeZone, Utc};
use dashmap::DashMap;
use futures::StreamExt;
use modules_identity::{Authenticator, caller_from_current};
use modules_secret::{Scope as SecretScopeType, Secret, SecretError, Secrets};
use parking_lot::Mutex;
use prost::Message as _;
use rand::RngCore;
use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::{mpsc, oneshot, watch};
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Code, Request, Response as TonicResponse, Status};
use tracing::{info, warn};
use url::Url;
use uuid::Uuid;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const COMMIT: &str = "HEAD";
pub const BUILD_DATE: &str = "2026-12-06";

pub const RECENT_FOR: Duration = Duration::from_secs(10);
pub const MAX_RETRY_BACKOFF: Duration = Duration::from_secs(3600);
pub const HOST_GRACE: Duration = Duration::from_secs(15);
pub const INVOKE_ACK_WAIT: Duration = Duration::from_secs(30);
pub const QUEUED_HOST: &str = "queue";
pub const QUEUE_MARGIN: Duration = Duration::from_secs(600);
pub const DEFAULT_RETRIES: i32 = 2;
pub const MAX_RETRIES: i32 = 10;
pub const MAX_NAME_LEN: usize = 128;
pub const MAX_IDEMPOTENCY_KEY_LEN: usize = 255;
pub const MAX_VCPUS: u32 = 8;
pub const MIN_MEMORY_MIB: u32 = 64;
pub const MAX_MEMORY_MIB: u32 = 8192;
pub const MAX_SOURCE_FILES: usize = 64;
pub const MAX_SOURCE_BYTES: usize = 1 << 20;
pub const MAX_SOURCE_PATH_LEN: usize = 255;
pub const SOURCE_ROOT: &str = "app/";
pub const JSON_CONTENT_TYPE: &str = "application/json";
pub const ARROW_CONTENT_TYPE: &str = "application/vnd.apache.arrow.stream";
pub const DEFAULT_PAGE_SIZE: i32 = 50;
pub const MAX_PAGE_SIZE: i32 = 200;
pub const ALL_ROWS: i32 = 10_000;

#[must_use]
pub fn secret_scope() -> SecretScopeType {
    SecretScopeType::new("alchemy/")
}

#[derive(Clone, Debug)]
pub struct Config {
    pub default_timeout: Duration,
    pub max_timeout: Duration,
    pub max_payload_bytes: usize,
    pub default_vcpus: u32,
    pub default_mem_mib: u32,
    pub build_timeout: Duration,
    pub gather_window: Duration,
    pub host_ttl: Duration,
    pub invoke_deadline: Duration,
    pub invoke_max_deadline: Duration,
    pub invoke_replicas: usize,
    pub async_max_age: Duration,
    pub retry_backoff: Duration,
    pub retry_backoff_max: Duration,
    pub idempotency_window: Duration,
    pub log_retention: Duration,
    pub log_max_bytes: i64,
    pub name: String,
    pub invocation_retention: Duration,
    pub invocation_replicas: usize,
    pub runtime_image_prefix: String,
    pub runtime_icon_base_url: String,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            default_timeout: Duration::from_secs(30),
            max_timeout: Duration::from_secs(300),
            max_payload_bytes: 64 << 20,
            default_vcpus: 1,
            default_mem_mib: 128,
            build_timeout: Duration::from_secs(300),
            gather_window: Duration::from_millis(500),
            host_ttl: Duration::from_secs(10),
            invoke_deadline: Duration::from_secs(300),
            invoke_max_deadline: Duration::from_secs(3600),
            invoke_replicas: 1,
            async_max_age: Duration::from_secs(24 * 3600),
            retry_backoff: Duration::from_secs(1),
            retry_backoff_max: Duration::from_secs(300),
            idempotency_window: Duration::from_secs(24 * 3600),
            log_retention: Duration::from_secs(3600),
            log_max_bytes: 1 << 30,
            name: "server".to_string(),
            invocation_retention: Duration::from_secs(24 * 3600),
            invocation_replicas: 1,
            runtime_image_prefix: "ghcr.io/galaxy-io/alchemy/runtime".to_string(),
            runtime_icon_base_url: "https://cdn.getgalaxy.io/sources".to_string(),
        }
    }
}

impl Config {
    pub fn validate(&self) -> std::result::Result<(), String> {
        if self.retry_backoff.is_zero() || self.retry_backoff > MAX_RETRY_BACKOFF {
            return Err(format!(
                "retry backoff {:?} must be over 0 and at most {:?}",
                self.retry_backoff, MAX_RETRY_BACKOFF
            ));
        }
        if self.retry_backoff_max < self.retry_backoff || self.retry_backoff_max > MAX_RETRY_BACKOFF
        {
            return Err(format!(
                "retry backoff max {:?} must be at least the retry backoff {:?} and at most {:?}",
                self.retry_backoff_max, self.retry_backoff, MAX_RETRY_BACKOFF
            ));
        }
        Ok(())
    }
}

#[must_use]
pub fn queue_max_age(cfg: &Config) -> Duration {
    cfg.invoke_max_deadline.max(cfg.async_max_age) + QUEUE_MARGIN
}

#[must_use]
pub const fn terminal(status: InvocationStatus) -> bool {
    !matches!(
        status,
        InvocationStatus::Unspecified
            | InvocationStatus::Pending
            | InvocationStatus::Starting
            | InvocationStatus::Running
    )
}

#[must_use]
pub fn terminal_i32(status: i32) -> bool {
    let s = InvocationStatus::try_from(status).unwrap_or(InvocationStatus::Unspecified);
    terminal(s)
}

pub fn valid_retries(n: i32) -> std::result::Result<i32, Status> {
    if !(0..=MAX_RETRIES).contains(&n) {
        return Err(Status::invalid_argument(format!(
            "retries must be between 0 and {MAX_RETRIES}"
        )));
    }
    Ok(n)
}

#[must_use]
pub fn prefers_async(headers: &HeaderMap) -> bool {
    for val in headers.get_all("Prefer") {
        let Ok(s) = val.to_str() else {
            continue;
        };
        for pref in s.split(',') {
            let name = pref.split(';').next().unwrap_or("");
            if name.trim().eq_ignore_ascii_case("respond-async") {
                return true;
            }
        }
    }
    false
}

#[must_use]
pub fn attempt_ended(inv: &Invocation, attempt: i32) -> bool {
    let status = InvocationStatus::try_from(inv.status).unwrap_or(InvocationStatus::Unspecified);
    inv.ended_at != 0
        || attempt < inv.attempts
        || (status == InvocationStatus::Pending && attempt == inv.attempts)
}

#[must_use]
pub fn never_ran(inv: &Invocation) -> bool {
    let status = InvocationStatus::try_from(inv.status).unwrap_or(InvocationStatus::Unspecified);
    match status {
        InvocationStatus::Errored | InvocationStatus::Canceled => inv.host.is_empty(),
        _ => false,
    }
}

#[must_use]
pub fn host_code(code: &str) -> Code {
    match code {
        "resource_exhausted" => Code::ResourceExhausted,
        "invalid_argument" => Code::InvalidArgument,
        "unavailable" => Code::Unavailable,
        "not_found" => Code::NotFound,
        "failed_precondition" => Code::FailedPrecondition,
        "aborted" => Code::Aborted,
        _ => Code::Internal,
    }
}

#[must_use]
pub fn platform_error(canceled: bool, deadline_exceeded: bool, err: &str) -> Status {
    if canceled {
        Status::cancelled(err)
    } else if deadline_exceeded || err.contains("deadline") || err.contains("timed out") {
        Status::deadline_exceeded(err)
    } else {
        Status::unavailable(err)
    }
}

#[derive(Clone, Debug)]
struct EndedInvocation {
    inv: Invocation,
    at: Instant,
}

/// Tracks in-flight and recently ended invocations on this server.
#[derive(Default)]
pub struct InvocationTracker {
    inner: Mutex<TrackerState>,
}

#[derive(Default)]
struct TrackerState {
    active: HashMap<String, Invocation>,
    recent: HashMap<String, EndedInvocation>,
}

impl InvocationTracker {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn put(&self, inv: Invocation) {
        self.inner.lock().active.insert(inv.id.clone(), inv);
    }

    pub fn update<F>(&self, id: &str, f: F) -> Option<Invocation>
    where
        F: FnOnce(&mut Invocation),
    {
        let mut g = self.inner.lock();
        let inv = g.active.get_mut(id)?;
        f(inv);
        let cloned = inv.clone();
        if terminal_i32(cloned.status) {
            g.active.remove(id);
            g.recent.insert(
                id.to_string(),
                EndedInvocation {
                    inv: cloned.clone(),
                    at: Instant::now(),
                },
            );
        }
        Some(cloned)
    }

    pub fn settle(&self, id: &str) -> Option<Invocation> {
        let mut g = self.inner.lock();
        let inv = g.active.remove(id)?;
        g.recent.insert(
            id.to_string(),
            EndedInvocation {
                inv: inv.clone(),
                at: Instant::now(),
            },
        );
        Some(inv)
    }

    pub fn drop_id(&self, id: &str) {
        self.inner.lock().active.remove(id);
    }

    #[must_use]
    pub fn get(&self, id: &str) -> Option<Invocation> {
        let g = self.inner.lock();
        if let Some(inv) = g.active.get(id) {
            return Some(inv.clone());
        }
        g.recent.get(id).map(|e| e.inv.clone())
    }

    #[must_use]
    pub fn is_active(&self, id: &str) -> bool {
        self.inner.lock().active.contains_key(id)
    }

    #[must_use]
    pub fn list(&self) -> Vec<Invocation> {
        let g = self.inner.lock();
        let mut out = Vec::with_capacity(g.active.len() + g.recent.len());
        out.extend(g.active.values().cloned());
        out.extend(g.recent.values().map(|e| e.inv.clone()));
        out
    }

    pub fn forget(&self, now: Instant) {
        let mut g = self.inner.lock();
        g.recent
            .retain(|_, e| now.checked_duration_since(e.at).unwrap_or_default() <= RECENT_FOR);
    }
}

#[derive(Clone, Debug)]
pub struct CompiledVersion {
    pub row: FunctionVersionRow,
    pub spec: FunctionSpec,
    pub artifact: ProtoArtifact,
    pub timeout: Duration,
    pub retries: i32,
}

impl CompiledVersion {
    #[must_use]
    pub fn pinned_spec(&self) -> FunctionSpec {
        let mut spec = self.spec.clone();
        if !self.row.image_digest.is_empty() && !spec.image.contains('@') {
            let repo = match spec.image.rfind(':') {
                Some(idx) if !spec.image[idx..].contains('/') => &spec.image[..idx],
                _ => &spec.image,
            };
            spec.image = format!("{repo}@{}", self.row.image_digest);
        }
        spec
    }
}

#[derive(Clone, Debug)]
pub struct KnownHost {
    pub host: Host,
    pub artifacts: HashMap<String, ArtifactState>,
    pub running: Vec<FunctionRunning>,
    pub seen: Instant,
}

#[derive(Clone, Debug)]
pub struct KnownServer {
    pub seen: Instant,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Scaling {
    pub hosts: usize,
    pub slots: usize,
    #[serde(rename = "slotsInUse")]
    pub slots_in_use: usize,
    pub waiting: usize,
    pub demand: usize,
}

#[derive(Clone)]
pub struct Service {
    pub cfg: Config,
    pub store: Store,
    pub bus: Bus,
    pub logs: Option<Arc<Bucket>>,
    pub artifacts: Option<Arc<Bucket>>,
    pub secrets: Option<Arc<dyn Secrets>>,
    pub tracker: Arc<InvocationTracker>,
    pub queue: InvokeQueue,
    pub versions: Arc<Mutex<HashMap<String, Arc<CompiledVersion>>>>,
    pub hosts: Arc<Mutex<HashMap<String, KnownHost>>>,
    pub servers: Arc<Mutex<HashMap<String, KnownServer>>>,
    pub waiting: Arc<Mutex<HashMap<String, oneshot::Sender<HostInvokeResult>>>>,
    stop_tx: watch::Sender<bool>,
    subs: Arc<Mutex<Vec<Subscription>>>,
}

impl Service {
    pub async fn new(
        cfg: Config,
        store: Store,
        bus: Bus,
        logs: Option<Arc<Bucket>>,
        artifacts: Option<Arc<Bucket>>,
        secrets: Option<Arc<dyn Secrets>>,
    ) -> anyhow::Result<Arc<Self>> {
        cfg.validate().map_err(|e| anyhow::anyhow!(e))?;
        bus.ensure_log_stream(LogStreamConfig {
            max_age: cfg.log_retention,
            max_bytes: cfg.log_max_bytes,
        })
        .await?;
        bus.ensure_invocation_stream(InvocationStreamConfig {
            max_age: cfg.invocation_retention,
            replicas: cfg.invocation_replicas,
        })
        .await?;
        bus.ensure_invoke_queue(InvokeQueueConfig {
            replicas: cfg.invoke_replicas,
            max_age: queue_max_age(&cfg),
            ack_wait: INVOKE_ACK_WAIT,
        })
        .await?;
        let queue = bus.invoke_queue().await?;

        let (stop_tx, stop_rx) = watch::channel(false);
        let svc = Arc::new(Self {
            cfg: cfg.clone(),
            store: store.clone(),
            bus: bus.clone(),
            logs,
            artifacts,
            secrets,
            tracker: Arc::new(InvocationTracker::new()),
            queue,
            versions: Arc::new(Mutex::new(HashMap::new())),
            hosts: Arc::new(Mutex::new(HashMap::new())),
            servers: Arc::new(Mutex::new(HashMap::new())),
            waiting: Arc::new(Mutex::new(HashMap::new())),
            stop_tx,
            subs: Arc::new(Mutex::new(Vec::new())),
        });

        svc.sync_function_configs().await?;
        let released = store.release_server_idempotency_keys(&cfg.name).await?;
        if released > 0 {
            info!(
                count = released,
                "released idempotency keys a previous process never sent"
            );
        }

        svc.listen().await?;
        svc.spawn_background(stop_rx);
        Ok(svc)
    }

    pub async fn close(&self) {
        let _ = self.stop_tx.send(true);
        let subs: Vec<Subscription> = std::mem::take(&mut *self.subs.lock());
        for sub in subs {
            sub.unsubscribe();
        }
    }

    async fn listen(self: &Arc<Self>) -> anyhow::Result<()> {
        let mut subs = Vec::new();
        {
            let s = Arc::clone(self);
            subs.push(
                self.bus
                    .subscribe(
                        HEARTBEAT_WILDCARD,
                        Arc::new(move |data| {
                            let s = Arc::clone(&s);
                            Box::pin(async move {
                                s.on_heartbeat(&data);
                                None
                            })
                        }),
                    )
                    .await?,
            );
        }
        {
            let s = Arc::clone(self);
            subs.push(
                self.bus
                    .subscribe(
                        SERVER_HEARTBEAT_WILDCARD,
                        Arc::new(move |data| {
                            let s = Arc::clone(&s);
                            Box::pin(async move {
                                s.on_server_heartbeat(&data);
                                None
                            })
                        }),
                    )
                    .await?,
            );
        }
        {
            let s = Arc::clone(self);
            let subj = server_state_subject(&self.cfg.name);
            subs.push(
                self.bus
                    .subscribe(
                        &subj,
                        Arc::new(move |data| {
                            let s = Arc::clone(&s);
                            Box::pin(async move {
                                s.on_invocation_state(&data).await;
                                None
                            })
                        }),
                    )
                    .await?,
            );
        }
        {
            let s = Arc::clone(self);
            let subj = server_result_subject(&self.cfg.name);
            subs.push(
                self.bus
                    .subscribe(
                        &subj,
                        Arc::new(move |data| {
                            let s = Arc::clone(&s);
                            Box::pin(async move {
                                s.on_result(&data);
                                None
                            })
                        }),
                    )
                    .await?,
            );
        }
        {
            let s = Arc::clone(self);
            subs.push(
                self.bus
                    .serve(
                        SERVER_INVOCATIONS_SUBJECT,
                        Arc::new(move |_data| {
                            let s = Arc::clone(&s);
                            Box::pin(async move {
                                let resp = ActiveInvocationsResponse {
                                    invocations: s.tracker.list(),
                                };
                                Some(resp.encode_to_vec())
                            })
                        }),
                    )
                    .await?,
            );
        }
        {
            let s = Arc::clone(self);
            subs.push(
                self.bus
                    .serve(
                        SERVER_SECRETS_SUBJECT,
                        Arc::new(move |data| {
                            let s = Arc::clone(&s);
                            Box::pin(async move {
                                let resp = s.handle_secrets(&data).await;
                                Some(resp.encode_to_vec())
                            })
                        }),
                    )
                    .await?,
            );
        }
        *self.subs.lock() = subs;
        Ok(())
    }

    fn spawn_background(self: &Arc<Self>, stop_rx: watch::Receiver<bool>) {
        // 1. Heartbeat loop
        {
            let s = Arc::clone(self);
            let mut rx = stop_rx.clone();
            tokio::spawn(async move {
                let mut ticker = tokio::time::interval(Duration::from_secs(2));
                loop {
                    s.tracker.forget(Instant::now());
                    let hb = ServerHeartbeat {
                        name: s.cfg.name.clone(),
                    };
                    let _ = s
                        .bus
                        .publish(&server_heartbeat_subject(&s.cfg.name), &hb)
                        .await;
                    tokio::select! {
                        _ = ticker.tick() => {}
                        _ = rx.changed() => break,
                    }
                }
            });
        }

        // 2. Recorder loop
        {
            let s = Arc::clone(self);
            let mut rx = stop_rx.clone();
            tokio::spawn(async move {
                loop {
                    if *rx.borrow() {
                        break;
                    }
                    match s
                        .bus
                        .consume_invocations_batch(200, Duration::from_millis(100))
                        .await
                    {
                        Ok(msgs) if !msgs.is_empty() => {
                            let _ = s.write_records(&msgs).await;
                        }
                        Ok(_) => {}
                        Err(e) => {
                            warn!(err = %e, "record invocations");
                            tokio::time::sleep(Duration::from_secs(1)).await;
                        }
                    }
                    tokio::select! {
                        () = tokio::task::yield_now() => {}
                        _ = rx.changed() => break,
                    }
                }
            });
        }

        // 3. Stale builds & expired keys loop
        {
            let s = Arc::clone(self);
            let mut rx = stop_rx;
            tokio::spawn(async move {
                let mut ticker = tokio::time::interval(Duration::from_secs(5));
                loop {
                    tokio::select! {
                        _ = ticker.tick() => {
                            s.resume_stale_builds().await;
                            let _ = s.store.delete_expired_idempotency_keys(s.cfg.idempotency_window).await;
                        }
                        _ = rx.changed() => break,
                    }
                }
            });
        }
    }

    pub fn on_heartbeat(&self, data: &[u8]) {
        let Ok(msg) = Heartbeat::decode(data) else {
            return;
        };
        let Some(host) = msg.host else {
            return;
        };
        let artifacts = msg
            .artifacts
            .into_iter()
            .map(|a| (a.id.clone(), a))
            .collect();
        self.hosts.lock().insert(
            host.hostname.clone(),
            KnownHost {
                host,
                artifacts,
                running: msg.running,
                seen: Instant::now(),
            },
        );
    }

    pub fn on_server_heartbeat(&self, data: &[u8]) {
        let Ok(msg) = ServerHeartbeat::decode(data) else {
            return;
        };
        if msg.name.is_empty() {
            return;
        }
        self.servers.lock().insert(
            msg.name,
            KnownServer {
                seen: Instant::now(),
            },
        );
    }

    pub async fn on_invocation_state(&self, data: &[u8]) {
        let Ok(ev) = InvocationEvent::decode(data) else {
            return;
        };
        let ev_status =
            InvocationStatus::try_from(ev.status).unwrap_or(InvocationStatus::Unspecified);
        let updated = self.tracker.update(&ev.invocation_id, |inv| {
            if terminal_i32(inv.status) {
                return;
            }
            if !ev.host.is_empty() {
                inv.host.clone_from(&ev.host);
            }
            if ev.attempts < inv.attempts {
                return;
            }
            match ev_status {
                InvocationStatus::Pending => {
                    inv.status = ev.status;
                    inv.attempts = ev.attempts;
                    inv.error.clone_from(&ev.error);
                    inv.platform_error.clone_from(&ev.platform_error);
                    inv.instance_id.clear();
                }
                InvocationStatus::Starting => {
                    if inv.status == InvocationStatus::Pending as i32 {
                        inv.status = ev.status;
                        inv.attempts = ev.attempts;
                    }
                }
                InvocationStatus::Running => {
                    inv.status = ev.status;
                    inv.attempts = ev.attempts;
                    inv.error = None;
                    inv.platform_error.clear();
                    inv.start_kind = ev.start_kind;
                    inv.instance_id.clone_from(&ev.instance_id);
                    inv.started_at = Utc::now().timestamp_millis();
                    inv.stats = Some(InvocationStats {
                        start_kind: ev.start_kind,
                        acquire_us: ev.acquire_us,
                        run_us: 0,
                        total_us: 0,
                    });
                }
                _ => {}
            }
        });
        if let Some(inv) = updated {
            self.publish_invocation(&inv).await;
        }
    }

    pub fn on_result(&self, data: &[u8]) {
        let Ok(res) = HostInvokeResult::decode(data) else {
            warn!("decode invocation result failed");
            return;
        };
        let tx = self.waiting.lock().remove(&res.invocation_id);
        if let Some(tx) = tx {
            let _ = tx.send(res);
        }
    }

    #[must_use]
    pub fn hosts_by_load(&self) -> Vec<String> {
        let now = Instant::now();
        let g = self.hosts.lock();
        let mut live: Vec<(i32, String)> = g
            .iter()
            .filter(|(_, k)| {
                now.checked_duration_since(k.seen).unwrap_or_default() <= self.cfg.host_ttl
            })
            .map(|(name, k)| (k.host.slots_in_use, name.clone()))
            .collect();
        live.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        live.into_iter().map(|(_, n)| n).collect()
    }

    #[must_use]
    pub fn host_live(&self, name: &str) -> bool {
        let now = Instant::now();
        self.hosts.lock().get(name).is_some_and(|k| {
            now.checked_duration_since(k.seen).unwrap_or_default() <= self.cfg.host_ttl
        })
    }

    #[must_use]
    pub fn live_hosts(&self) -> Vec<Host> {
        let now = Instant::now();
        let mut g = self.hosts.lock();
        let ttl = self.cfg.host_ttl;
        g.retain(|_, k| now.checked_duration_since(k.seen).unwrap_or_default() <= ttl);
        let mut out: Vec<Host> = g.values().map(|k| k.host.clone()).collect();
        out.sort_by(|a, b| a.hostname.cmp(&b.hostname));
        out
    }

    #[must_use]
    pub fn live_servers(&self) -> Vec<String> {
        let now = Instant::now();
        let mut g = self.servers.lock();
        let ttl = self.cfg.host_ttl;
        g.retain(|_, k| now.checked_duration_since(k.seen).unwrap_or_default() <= ttl);
        g.keys()
            .filter(|name| *name != &self.cfg.name)
            .cloned()
            .collect()
    }

    #[must_use]
    pub fn server_live(&self, name: &str) -> bool {
        name == self.cfg.name || self.live_servers().iter().any(|s| s == name)
    }

    #[must_use]
    pub fn deadline(&self, caller_remaining: Option<Duration>) -> Duration {
        let max_d = self.cfg.invoke_max_deadline;
        match caller_remaining {
            Some(d) if !d.is_zero() => d.min(max_d),
            _ => self.cfg.invoke_deadline.min(max_d),
        }
    }

    #[must_use]
    pub fn host_window(&self, cv: &CompiledVersion) -> Duration {
        let attempts = u32::try_from(cv.retries.max(0) + 1).unwrap_or(1);
        let mut window = (cv.timeout + HOST_GRACE) * attempts;
        let mut wait = self.cfg.retry_backoff;
        for _ in 0..cv.retries.max(0) {
            window += wait + wait / 5;
            wait = (wait * 5).min(self.cfg.retry_backoff_max);
        }
        window
    }

    #[must_use]
    pub fn host_may_still_report(&self, inv: &Invocation, window: Duration) -> bool {
        let status =
            InvocationStatus::try_from(inv.status).unwrap_or(InvocationStatus::Unspecified);
        if !matches!(
            status,
            InvocationStatus::Errored | InvocationStatus::Canceled
        ) {
            return false;
        }
        if inv.host.is_empty() {
            return false;
        }
        let now_ms = Utc::now().timestamp_millis();
        let elapsed_ms = now_ms.saturating_sub(inv.ended_at);
        let window_ms = i64::try_from(window.as_millis()).unwrap_or(i64::MAX);
        elapsed_ms < window_ms
    }

    pub async fn scaling(&self) -> anyhow::Result<Scaling> {
        let (waiting, running) = self.queue.depth().await?;
        let mut out = Scaling {
            hosts: 0,
            slots: 0,
            slots_in_use: 0,
            waiting,
            demand: waiting + running,
        };
        let now = Instant::now();
        let g = self.hosts.lock();
        for k in g.values() {
            if now.checked_duration_since(k.seen).unwrap_or_default() > self.cfg.host_ttl {
                continue;
            }
            out.hosts += 1;
            out.slots += usize::try_from(k.host.slots.max(0)).unwrap_or(0);
            out.slots_in_use += usize::try_from(k.host.slots_in_use.max(0)).unwrap_or(0);
        }
        Ok(out)
    }

    async fn publish_invocation(&self, inv: &Invocation) {
        let _ = self
            .bus
            .publish(&invocation_subject(&inv.function_id), inv)
            .await;
    }

    async fn publish_record(&self, inv: Invocation) {
        let recs = InvocationRecords {
            invocations: vec![inv],
        };
        let _ = self
            .bus
            .publish_invocations(INVOCATIONS_SERVER_SUBJECT, &recs)
            .await;
    }

    pub async fn write_records(&self, msgs: &[BusMessage]) -> anyhow::Result<()> {
        let mut from_servers = Vec::new();
        let mut from_hosts = Vec::new();
        for m in msgs {
            let Ok(decoded) = InvocationRecords::decode(m.data.as_slice()) else {
                continue;
            };
            if m.subject == INVOCATIONS_SERVER_SUBJECT {
                from_servers.extend(decoded.invocations);
            } else {
                from_hosts.extend(decoded.invocations);
            }
        }
        for (invs, override_existing) in [(from_servers, false), (from_hosts, true)] {
            if invs.is_empty() {
                continue;
            }
            let deduped = last_by_id(invs);
            let rows: Vec<InvocationRow> = deduped
                .into_iter()
                .filter_map(|inv| proto_to_invocation_row(&inv))
                .collect();
            if !rows.is_empty() {
                self.store
                    .insert_invocations(&rows, override_existing)
                    .await?;
            }
        }
        Ok(())
    }

    async fn sync_function_configs(&self) -> anyhow::Result<()> {
        let rows = self.store.list_function_configs().await?;
        for r in rows {
            let cfg = ProtoFunctionConfig {
                max_concurrency: r.max_concurrency,
                retries: r.retries,
                network: r.network,
                updated_at: r.updated_at.timestamp_micros(),
                resources: Some(Resources {
                    vcpus: u32::try_from(r.vcpus.max(0)).unwrap_or(1),
                    memory_mib: u32::try_from(r.memory_mib.max(0)).unwrap_or(128),
                }),
            };
            self.queue
                .set_function_config(&r.tenant_id, &r.id, Some(&cfg))
                .await?;
        }
        Ok(())
    }

    async fn sync_function_config(&self, fn_row: &FunctionRow) -> std::result::Result<(), Status> {
        let cfg = ProtoFunctionConfig {
            max_concurrency: fn_row.max_concurrency,
            retries: fn_row.retries,
            network: fn_row.network,
            updated_at: fn_row.updated_at.timestamp_micros(),
            resources: Some(function_resources(fn_row)),
        };
        self.queue
            .set_function_config(&fn_row.tenant_id, &fn_row.id, Some(&cfg))
            .await
            .map_err(|e| {
                Status::unavailable(format!(
                    "the function is saved but hosts did not get its settings, save again: {e}"
                ))
            })
    }

    async fn resume_stale_builds(&self) {
        let stale = self.cfg.build_timeout + Duration::from_secs(60);
        let Ok(rows) = self.store.claim_stale_function_version_builds(stale).await else {
            return;
        };
        for v in rows {
            let s = self.clone();
            tokio::spawn(async move {
                s.run_build(v).await;
            });
        }
    }

    fn start_build(&self, v: FunctionVersionRow) {
        let s = self.clone();
        tokio::spawn(async move {
            let Ok(claimed) = s.store.claim_function_version_build(&v.id).await else {
                return;
            };
            s.run_build(claimed).await;
        });
    }

    async fn run_build(&self, v: FunctionVersionRow) {
        let Some(build_started_at) = v.build_started_at else {
            return;
        };
        let spec_res = decode_spec(&v.spec);
        let mut compile_log = String::new();
        let mut build_log = String::new();
        let mut artifact_opt = None;

        let outcome: Result<(FunctionSpec, ProtoArtifact), String> = async {
            let spec = spec_res.map_err(|e| e.to_string())?;
            compile_contract(spec.contract.as_ref()).map_err(|e| e.to_string())?;
            let (ver_layers, clog) = self.version_layers(&v, &spec).await?;
            compile_log = clog;
            let fn_row = self
                .store
                .get_function(&v.tenant_id, &v.function_id)
                .await
                .map_err(|e| e.to_string())?;
            let (art, blog) = self
                .request_build(
                    &v,
                    &spec,
                    function_resources(&fn_row),
                    fn_row.network,
                    ver_layers,
                )
                .await?;
            build_log = blog;
            Ok((spec, art))
        }
        .await;

        let combined_log = format!("{compile_log}{build_log}");
        let finish = match outcome {
            Ok((spec, art)) => {
                let art_json = serde_json::to_vec(&art).unwrap_or_default();
                artifact_opt = Some((spec, art.clone()));
                FinishBuildParams {
                    id: v.id.clone(),
                    build_started_at,
                    status: FunctionVersionStatus::Ready,
                    status_message: String::new(),
                    image_digest: art.digest.clone(),
                    rootfs_bytes: art.rootfs_bytes,
                    build_log: combined_log,
                    artifact_id: art.id.clone(),
                    artifact: Some(art_json),
                }
            }
            Err(err_msg) => FinishBuildParams {
                id: v.id.clone(),
                build_started_at,
                status: FunctionVersionStatus::Failed,
                status_message: err_msg.clone(),
                image_digest: String::new(),
                rootfs_bytes: 0,
                build_log: if combined_log.is_empty() {
                    err_msg
                } else {
                    combined_log
                },
                artifact_id: String::new(),
                artifact: None,
            },
        };

        if let Ok(row) = self.store.finish_function_version_build(finish).await {
            let _ = self.store.touch_function(&v.function_id).await;
            if let Some((spec, artifact)) = artifact_opt {
                self.versions.lock().insert(
                    v.id,
                    Arc::new(CompiledVersion {
                        row,
                        spec,
                        artifact,
                        timeout: self.cfg.default_timeout,
                        retries: DEFAULT_RETRIES,
                    }),
                );
            }
        }
    }

    async fn version_layers(
        &self,
        v: &FunctionVersionRow,
        spec: &FunctionSpec,
    ) -> std::result::Result<(Vec<ProtoLayer>, String), String> {
        let source = source_layers(spec);
        let Some(build_img) =
            alchemy_runtimes::build_image(&self.cfg.runtime_image_prefix, &spec.image)
        else {
            return Ok((source, String::new()));
        };
        let Some(first_src) = source.first().cloned() else {
            return Ok((source, String::new()));
        };
        let req = CompileRequest {
            tenant_id: v.tenant_id.clone(),
            image: build_img,
            source: Some(first_src),
            timeout_ms: 180_000,
            vcpus: 2,
            memory_mib: 2048,
        };
        let mut last_err = "no host is available".to_string();
        for name in self.hosts_by_load() {
            let res: Result<CompileResponse, BusError> = self
                .bus
                .request(&host_compile_subject(&name), &req, Duration::from_secs(240))
                .await;
            match res {
                Err(BusError::NoResponders) => {
                    last_err = "no host is available".to_string();
                    continue;
                }
                Err(e) => {
                    last_err = e.to_string();
                    continue;
                }
                Ok(resp) => {
                    let err_obj = match resp.result {
                        Some(alchemy_proto::host::v1::compile_response::Result::Layer(layer)) => {
                            return Ok((vec![layer], resp.build_log));
                        }
                        Some(alchemy_proto::host::v1::compile_response::Result::Error(e)) => e,
                        None => Default::default(),
                    };
                    if matches!(err_obj.code.as_str(), "resource_exhausted" | "unavailable") {
                        last_err = err_obj.message;
                        continue;
                    }
                    return Err(err_obj.message);
                }
            }
        }
        Err(last_err)
    }

    async fn request_build(
        &self,
        v: &FunctionVersionRow,
        spec: &FunctionSpec,
        resources: Resources,
        network: i32,
        layers: Vec<ProtoLayer>,
    ) -> std::result::Result<(ProtoArtifact, String), String> {
        let req = BuildRequest {
            tenant_id: v.tenant_id.clone(),
            function_id: v.function_id.clone(),
            version: v.version,
            spec: Some(spec.clone()),
            resources: Some(resources),
            network,
            layers,
        };
        let mut last_err = "no host is available".to_string();
        for name in self.hosts_by_load() {
            let res: Result<BuildResponse, BusError> = self
                .bus
                .request(&host_build_subject(&name), &req, self.cfg.build_timeout)
                .await;
            match res {
                Err(BusError::NoResponders) => continue,
                Err(e) => return Err(e.to_string()),
                Ok(resp) => {
                    let result = match &resp.result {
                        Some(BuildResponseResult::Artifact(art)) => {
                            return Ok((art.clone(), resp.build_log));
                        }
                        Some(BuildResponseResult::Error(err_obj)) => err_obj.clone(),
                        None => Default::default(),
                    };
                    if result.code == "unavailable" {
                        last_err = result.message;
                        continue;
                    }
                    return Err(result.message);
                }
            }
        }
        Err(last_err)
    }

    fn compiled(
        &self,
        row: &FunctionVersionRow,
    ) -> std::result::Result<Arc<CompiledVersion>, Status> {
        if let Some(cv) = self.versions.lock().get(&row.id).cloned() {
            return Ok(cv);
        }
        let spec = decode_spec(&row.spec).map_err(|e| Status::internal(e.to_string()))?;
        let artifact: ProtoArtifact = row
            .artifact
            .as_deref()
            .map(serde_json::from_slice)
            .transpose()
            .map_err(|e| Status::internal(format!("stored artifact: {e}")))?
            .unwrap_or_default();
        let cv = Arc::new(CompiledVersion {
            row: row.clone(),
            spec,
            artifact,
            timeout: self.cfg.default_timeout,
            retries: DEFAULT_RETRIES,
        });
        self.versions.lock().insert(row.id.clone(), Arc::clone(&cv));
        Ok(cv)
    }

    pub async fn resolve(
        &self,
        tenant: &str,
        function_id: &str,
        version: i64,
    ) -> std::result::Result<CompiledVersion, Status> {
        let fn_row = self
            .store
            .get_function(tenant, function_id)
            .await
            .map_err(|e| map_not_found(e, &format!("function {function_id:?} not found")))?;
        let row = if version == 0 {
            self.store
                .get_current_function_version(function_id)
                .await
                .map_err(|e| match e {
                    DatastoreError::NotFound => Status::failed_precondition(format!(
                        "function {function_id:?} has no ready version"
                    )),
                    other => Status::internal(other.to_string()),
                })?
        } else {
            let r = self
                .store
                .get_function_version(function_id, version)
                .await
                .map_err(|e| {
                    map_not_found(
                        e,
                        &format!("function {function_id:?} has no version {version}"),
                    )
                })?;
            if r.status != FunctionVersionStatus::Ready {
                return Err(Status::failed_precondition(format!(
                    "version {version} of function {function_id:?} is not ready"
                )));
            }
            r
        };
        let cached = self.compiled(&row)?;
        let mut cv = (*cached).clone();
        cv.timeout =
            Duration::from_millis(u64::try_from(fn_row.timeout_ms.max(0)).unwrap_or(30_000));
        cv.retries = fn_row.retries;
        let net = Network::try_from(fn_row.network).unwrap_or(Network::None);
        cv.artifact = configure_artifact(&cv.artifact, Some(&function_resources(&fn_row)), net);
        Ok(cv)
    }

    fn check_call(
        &self,
        raw: &[u8],
        key: &str,
        retries: Option<i32>,
    ) -> std::result::Result<(), Status> {
        if let Some(r) = retries {
            valid_retries(r)?;
        }
        if raw.len() > self.cfg.max_payload_bytes {
            return Err(Status::invalid_argument(format!(
                "input is {} bytes; the limit is {}",
                raw.len(),
                self.cfg.max_payload_bytes
            )));
        }
        if key.len() > MAX_IDEMPOTENCY_KEY_LEN {
            return Err(Status::invalid_argument(format!(
                "idempotency_key is {} bytes; the limit is {MAX_IDEMPOTENCY_KEY_LEN}",
                key.len()
            )));
        }
        Ok(())
    }

    pub async fn invoke_resolved(
        &self,
        cv: &CompiledVersion,
        req: &InvokeRequest,
    ) -> std::result::Result<InvokeResponse, Status> {
        let start = Instant::now();
        self.check_call(&req.input, &req.idempotency_key, req.retries)?;

        let inv_id = Uuid::new_v4().to_string();
        let created_ms = Utc::now().timestamp_millis();
        let accepted = Invocation {
            tenant_id: cv.row.tenant_id.clone(),
            id: inv_id.clone(),
            function_id: cv.row.function_id.clone(),
            version: cv.row.version,
            status: InvocationStatus::Pending as i32,
            created_at: created_ms,
            input_bytes: i64::try_from(req.input.len()).unwrap_or(0),
            idempotency_key: req.idempotency_key.clone(),
            r#async: false,
            ..Default::default()
        };
        self.tracker.put(accepted.clone());

        if !req.idempotency_key.is_empty() {
            if self.logs.is_none() {
                self.tracker.drop_id(&inv_id);
                return Err(Status::failed_precondition(
                    "idempotency keys need a function logs bucket to keep outputs in",
                ));
            }
            let claimed = self
                .store
                .claim_idempotency_key(
                    &cv.row.tenant_id,
                    &cv.row.function_id,
                    &req.idempotency_key,
                    &inv_id,
                    &self.cfg.name,
                    self.cfg.idempotency_window,
                )
                .await
                .map_err(|e| Status::internal(e.to_string()))?;
            if claimed.is_none() {
                self.tracker.drop_id(&inv_id);
                if let Some(held) = self
                    .store
                    .get_idempotency_key(
                        &cv.row.tenant_id,
                        &cv.row.function_id,
                        &req.idempotency_key,
                    )
                    .await
                    .map_err(|e| Status::internal(e.to_string()))?
                {
                    let prior = self
                        .lookup_invocation(&cv.row.tenant_id, &held.invocation_id)
                        .await?;
                    if prior.error.is_some() {
                        return Ok(InvokeResponse {
                            invocation_id: prior.id,
                            version: prior.version,
                            stats: prior.stats,
                            attempts: prior.attempts,
                            replayed: true,
                            result: prior.error.map(invoke_response::Result::Error),
                        });
                    }
                    let created_dt = Utc
                        .timestamp_millis_opt(prior.created_at)
                        .single()
                        .unwrap_or_else(Utc::now);
                    let okey =
                        output_key(&prior.tenant_id, &prior.function_id, created_dt, &prior.id);
                    let out_opt = read_output(self.logs.as_deref(), &okey)
                        .map_err(|e| Status::unavailable(e.to_string()))?;
                    let Some(out_bytes) = out_opt else {
                        return Err(Status::aborted(format!(
                            "invocation {} succeeded but its output was not kept; the key is held, use a new key to run again",
                            prior.id
                        )));
                    };
                    return Ok(InvokeResponse {
                        invocation_id: prior.id,
                        version: prior.version,
                        stats: prior.stats,
                        attempts: prior.attempts,
                        replayed: true,
                        result: Some(invoke_response::Result::Output(out_bytes)),
                    });
                }
            }
        }

        self.publish_invocation(&accepted).await;
        let created_dt = Utc
            .timestamp_millis_opt(created_ms)
            .single()
            .unwrap_or_else(Utc::now);
        let output_key_str = if req.idempotency_key.is_empty() {
            String::new()
        } else {
            output_key(
                &accepted.tenant_id,
                &accepted.function_id,
                created_dt,
                &inv_id,
            )
        };

        let wait_dur = self.deadline(None);
        let deadline_ms =
            Utc::now().timestamp_millis() + i64::try_from(wait_dur.as_millis()).unwrap_or(300_000);
        let host_req = HostInvokeRequest {
            invocation: Some(accepted.clone()),
            artifact: Some(cv.artifact.clone()),
            input: req.input.clone(),
            timeout_ms: i64::try_from(cv.timeout.as_millis()).unwrap_or(30_000),
            log_key: log_key(
                &accepted.tenant_id,
                &accepted.function_id,
                created_dt,
                &inv_id,
            ),
            state_subject: server_state_subject(&self.cfg.name),
            max_output_bytes: i64::try_from(self.cfg.max_payload_bytes).unwrap_or(64 << 20),
            output_key: output_key_str,
            reply_subject: server_result_subject(&self.cfg.name),
            deadline_ms,
            build: Some(build_for(cv)),
            r#async: false,
            retries: req.retries,
            retry_backoff_ms: i64::try_from(self.cfg.retry_backoff.as_millis()).unwrap_or(1000),
            retry_backoff_max_ms: i64::try_from(self.cfg.retry_backoff_max.as_millis())
                .unwrap_or(300_000),
            input_object: String::new(),
        };

        let (tx, rx) = oneshot::channel();
        self.waiting.lock().insert(inv_id.clone(), tx);

        if !req.idempotency_key.is_empty() {
            let n = self
                .store
                .mark_idempotency_key_sent(
                    &accepted.tenant_id,
                    &accepted.function_id,
                    &req.idempotency_key,
                    &inv_id,
                    QUEUED_HOST,
                )
                .await
                .map_err(|e| Status::unavailable(e.to_string()))?;
            if n == 0 {
                self.waiting.lock().remove(&inv_id);
                return Err(Status::aborted(
                    "idempotency key claimed by another call; retry",
                ));
            }
        }
        self.tracker.update(&inv_id, |i| {
            i.host = QUEUED_HOST.to_string();
        });

        if let Err(e) = self.queue.publish(&host_req).await {
            self.waiting.lock().remove(&inv_id);
            self.tracker.update(&inv_id, |i| i.host.clear());
            self.finish_errored(&inv_id, &e.to_string()).await;
            return Err(platform_error(false, false, &e.to_string()));
        }

        let res = match tokio::time::timeout(wait_dur, rx).await {
            Ok(Ok(mut r)) => {
                if !r.output_object.is_empty() {
                    let out = self
                        .queue
                        .output(&r.output_object)
                        .await
                        .map_err(|e| Status::unavailable(e.to_string()))?;
                    if let Some(resp) = r.response.as_mut() {
                        resp.result = Some(host_invoke_response::Result::Output(out));
                    }
                }
                r
            }
            _ => {
                self.waiting.lock().remove(&inv_id);
                let msg = format!("no result for invocation {inv_id} by its deadline");
                self.finish_errored(&inv_id, &msg).await;
                return Err(Status::deadline_exceeded(msg));
            }
        };

        let out = res.response.unwrap_or_default();
        if let Some(host_invoke_response::Result::Error(e)) = &out.result {
            self.finish_errored(&inv_id, &e.message).await;
            return Err(Status::new(host_code(&e.code), e.message.clone()));
        }
        if let Some(host_invoke_response::Result::FunctionError(fe)) = &out.result
            && fe.kind == FunctionErrorKind::InputInvalid as i32
        {
            let now_ms = Utc::now().timestamp_millis();
            let fe_clone = fe.clone();
            if let Some(ended) = self.tracker.update(&inv_id, |i| {
                i.status = InvocationStatus::Rejected as i32;
                i.error = Some(fe_clone);
                i.ended_at = now_ms;
            }) {
                self.publish_invocation(&ended).await;
            }
            return Err(input_violation_status(&fe.violations));
        }

        let total_us = i64::try_from(start.elapsed().as_micros()).unwrap_or(0);
        let stats = InvocationStats {
            start_kind: out.start_kind,
            acquire_us: out.acquire_us,
            run_us: out.run_us,
            total_us,
        };
        let result_field = match out.result {
            Some(host_invoke_response::Result::FunctionError(fe)) => {
                Some(invoke_response::Result::Error(fe))
            }
            Some(host_invoke_response::Result::Output(bytes)) => {
                Some(invoke_response::Result::Output(bytes))
            }
            _ => Some(invoke_response::Result::Output(Vec::new())),
        };
        let resp = InvokeResponse {
            invocation_id: inv_id.clone(),
            version: cv.row.version,
            stats: Some(stats),
            attempts: res.attempts,
            replayed: false,
            result: result_field,
        };

        let now_ms = Utc::now().timestamp_millis();
        let resp_clone = resp.clone();
        let instance_id = out.instance_id;
        if let Some(ended) = self.tracker.update(&inv_id, move |i| {
            i.stats = Some(stats);
            i.start_kind = out.start_kind;
            i.instance_id = instance_id;
            i.attempts = resp_clone.attempts;
            i.ended_at = now_ms;
            match &resp_clone.result {
                Some(invoke_response::Result::Error(fe)) => {
                    i.status = InvocationStatus::Failed as i32;
                    i.error = Some(fe.clone());
                }
                Some(invoke_response::Result::Output(b)) => {
                    i.status = InvocationStatus::Succeeded as i32;
                    i.output_bytes = i64::try_from(b.len()).unwrap_or(0);
                }
                None => {
                    i.status = InvocationStatus::Succeeded as i32;
                }
            }
        }) {
            self.publish_invocation(&ended).await;
        }

        Ok(resp)
    }

    async fn finish_errored(&self, id: &str, msg: &str) {
        let now_ms = Utc::now().timestamp_millis();
        let msg_str = msg.to_string();
        if let Some(ended) = self.tracker.update(id, move |i| {
            i.status = InvocationStatus::Errored as i32;
            i.platform_error = msg_str;
            i.ended_at = now_ms;
        }) {
            self.publish_invocation(&ended).await;
            self.publish_record(ended).await;
        }
    }

    pub async fn invoke_async_resolved(
        &self,
        cv: &CompiledVersion,
        raw: &[u8],
        key: &str,
        retries: Option<i32>,
    ) -> std::result::Result<InvokeAsyncResponse, Status> {
        self.check_call(raw, key, retries)?;
        let inv_id = Uuid::new_v4().to_string();
        let created_ms = Utc::now().timestamp_millis();
        let accepted = Invocation {
            tenant_id: cv.row.tenant_id.clone(),
            id: inv_id.clone(),
            function_id: cv.row.function_id.clone(),
            version: cv.row.version,
            status: InvocationStatus::Pending as i32,
            created_at: created_ms,
            input_bytes: i64::try_from(raw.len()).unwrap_or(0),
            idempotency_key: key.to_string(),
            r#async: true,
            ..Default::default()
        };
        self.tracker.put(accepted.clone());

        if !key.is_empty() {
            let claimed = self
                .store
                .claim_idempotency_key(
                    &cv.row.tenant_id,
                    &cv.row.function_id,
                    key,
                    &inv_id,
                    &self.cfg.name,
                    self.cfg.idempotency_window,
                )
                .await
                .map_err(|e| Status::internal(e.to_string()))?;
            if claimed.is_none()
                && let Some(held) = self
                    .store
                    .get_idempotency_key(&cv.row.tenant_id, &cv.row.function_id, key)
                    .await
                    .map_err(|e| Status::internal(e.to_string()))?
            {
                let abandoned = match self
                    .lookup_invocation(&cv.row.tenant_id, &held.invocation_id)
                    .await
                {
                    Ok(inv) => never_ran(&inv),
                    Err(s) if s.code() == Code::NotFound => {
                        held.host.is_empty() && !self.server_live(&held.server)
                    }
                    Err(s) => {
                        self.tracker.drop_id(&inv_id);
                        return Err(s);
                    }
                };
                if !abandoned {
                    self.tracker.drop_id(&inv_id);
                    return Ok(InvokeAsyncResponse {
                        invocation_id: held.invocation_id,
                        replayed: true,
                    });
                }
                let n = self
                    .store
                    .take_over_idempotency_key(
                        &cv.row.tenant_id,
                        &cv.row.function_id,
                        key,
                        &held.invocation_id,
                        &inv_id,
                        &self.cfg.name,
                    )
                    .await
                    .map_err(|e| Status::internal(e.to_string()))?;
                if n == 0 {
                    self.tracker.drop_id(&inv_id);
                    return Err(Status::aborted(
                        "idempotency key claimed by another call; retry",
                    ));
                }
            }
        }

        self.publish_invocation(&accepted).await;
        let created_dt = Utc
            .timestamp_millis_opt(created_ms)
            .single()
            .unwrap_or_else(Utc::now);
        let deadline_ms = created_ms
            + i64::try_from(self.cfg.async_max_age.as_millis()).unwrap_or(24 * 3600 * 1000);
        let req = HostInvokeRequest {
            invocation: Some(accepted.clone()),
            artifact: Some(cv.artifact.clone()),
            input: raw.to_vec(),
            timeout_ms: i64::try_from(cv.timeout.as_millis()).unwrap_or(30_000),
            log_key: log_key(
                &accepted.tenant_id,
                &accepted.function_id,
                created_dt,
                &inv_id,
            ),
            state_subject: String::new(),
            max_output_bytes: i64::try_from(self.cfg.max_payload_bytes).unwrap_or(64 << 20),
            output_key: String::new(),
            reply_subject: String::new(),
            deadline_ms,
            build: Some(build_for(cv)),
            r#async: true,
            retries,
            retry_backoff_ms: i64::try_from(self.cfg.retry_backoff.as_millis()).unwrap_or(1000),
            retry_backoff_max_ms: i64::try_from(self.cfg.retry_backoff_max.as_millis())
                .unwrap_or(300_000),
            input_object: String::new(),
        };

        if !key.is_empty() {
            let n = self
                .store
                .mark_idempotency_key_sent(
                    &accepted.tenant_id,
                    &accepted.function_id,
                    key,
                    &inv_id,
                    QUEUED_HOST,
                )
                .await
                .map_err(|e| Status::unavailable(e.to_string()))?;
            if n == 0 {
                self.finish_errored(&inv_id, "idempotency key claimed")
                    .await;
                return Err(Status::aborted(
                    "idempotency key claimed by another call; retry",
                ));
            }
        }
        self.tracker.update(&inv_id, |i| {
            i.host = QUEUED_HOST.to_string();
        });

        if let Err(e) = self.queue.publish(&req).await {
            self.tracker.update(&inv_id, |i| i.host.clear());
            self.finish_errored(&inv_id, &e.to_string()).await;
            return Err(platform_error(false, false, &e.to_string()));
        }
        if let Some(mut rec) = self.tracker.settle(&inv_id) {
            rec.host.clear();
            self.publish_record(rec).await;
        }
        Ok(InvokeAsyncResponse {
            invocation_id: inv_id,
            replayed: false,
        })
    }

    pub async fn lookup_invocation(
        &self,
        tenant: &str,
        id: &str,
    ) -> std::result::Result<Invocation, Status> {
        match self.store.get_invocation(tenant, id).await {
            Ok(row) => Ok(invocation_proto(&row)),
            Err(DatastoreError::NotFound) => {
                if let Some(inv) = self.tracked_by(id).await
                    && inv.tenant_id == tenant
                {
                    return Ok(inv);
                }
                Err(Status::not_found(format!("invocation {id:?} not found")))
            }
            Err(e) => Err(Status::internal(e.to_string())),
        }
    }

    async fn tracked_by(&self, id: &str) -> Option<Invocation> {
        if let Some(inv) = self.tracker.get(id) {
            return Some(inv);
        }
        let expect = self.live_servers().len() + 1;
        let reply: ActiveInvocationsResponse = self
            .bus
            .first(
                SERVER_INVOCATIONS_SUBJECT,
                &ActiveInvocationsRequest {},
                expect,
                self.cfg.gather_window,
                |r: &ActiveInvocationsResponse| r.invocations.iter().any(|i| i.id == id),
            )
            .await
            .ok()?;
        reply.invocations.into_iter().find(|i| i.id == id)
    }

    async fn tracked_anywhere(
        &self,
        function_id: &str,
    ) -> std::result::Result<Vec<Invocation>, Status> {
        let replies: Vec<ActiveInvocationsResponse> = self
            .bus
            .gather(
                SERVER_INVOCATIONS_SUBJECT,
                &ActiveInvocationsRequest {},
                self.cfg.gather_window,
            )
            .await
            .map_err(|e| Status::unavailable(e.to_string()))?;
        let mut out = Vec::new();
        for r in replies {
            for inv in r.invocations {
                if function_id.is_empty() || inv.function_id == function_id {
                    out.push(inv);
                }
            }
        }
        Ok(out)
    }

    async fn handle_secrets(&self, data: &[u8]) -> SecretsResponse {
        let req = match SecretsRequest::decode(data) {
            Ok(r) => r,
            Err(e) => {
                return SecretsResponse {
                    values: HashMap::new(),
                    error: Some(alchemy_proto::host::v1::Error {
                        code: "invalid_argument".to_string(),
                        message: e.to_string(),
                    }),
                };
            }
        };
        let Some(secrets_provider) = &self.secrets else {
            return SecretsResponse {
                values: HashMap::new(),
                error: Some(alchemy_proto::host::v1::Error {
                    code: "failed_precondition".to_string(),
                    message: "the server has no secret provider".to_string(),
                }),
            };
        };
        if !self.host_live(&req.host) {
            return SecretsResponse {
                values: HashMap::new(),
                error: Some(alchemy_proto::host::v1::Error {
                    code: "permission_denied".to_string(),
                    message: format!("host {:?} is not live", req.host),
                }),
            };
        }
        let Ok(row) = self
            .store
            .get_function_version(&req.function_id, req.version)
            .await
        else {
            return SecretsResponse {
                values: HashMap::new(),
                error: Some(alchemy_proto::host::v1::Error {
                    code: "not_found".to_string(),
                    message: "version not found".to_string(),
                }),
            };
        };
        if row.tenant_id != req.tenant_id {
            return SecretsResponse {
                values: HashMap::new(),
                error: Some(alchemy_proto::host::v1::Error {
                    code: "not_found".to_string(),
                    message: "version not found".to_string(),
                }),
            };
        }
        let Ok(spec) = decode_spec(&row.spec) else {
            return SecretsResponse {
                values: HashMap::new(),
                error: Some(alchemy_proto::host::v1::Error {
                    code: "internal".to_string(),
                    message: "invalid stored spec".to_string(),
                }),
            };
        };
        let named: HashSet<String> = spec.secrets.values().cloned().collect();
        for name in &req.names {
            if !named.contains(name) {
                return SecretsResponse {
                    values: HashMap::new(),
                    error: Some(alchemy_proto::host::v1::Error {
                        code: "permission_denied".to_string(),
                        message: format!(
                            "version {} of function {:?} does not name secret {name:?}",
                            req.version, req.function_id
                        ),
                    }),
                };
            }
        }
        let scope = secret_scope();
        let mut values = HashMap::with_capacity(req.names.len());
        for name in &req.names {
            let r = scope.ref_for(&req.tenant_id, &[name]);
            match secrets_provider.read(&r).await {
                Ok(sec) => {
                    values.insert(
                        name.clone(),
                        String::from_utf8_lossy(&sec.value).to_string(),
                    );
                }
                Err(e) => {
                    return SecretsResponse {
                        values,
                        error: Some(alchemy_proto::host::v1::Error {
                            code: "not_found".to_string(),
                            message: format!("secret {name:?}: {e}"),
                        }),
                    };
                }
            }
        }
        SecretsResponse {
            values,
            error: None,
        }
    }

    async fn prepare_spec(
        &self,
        tenant: &str,
        function_id: &str,
        in_spec: Option<&FunctionSpec>,
    ) -> std::result::Result<FunctionSpec, Status> {
        let Some(in_spec) = in_spec else {
            return Err(Status::invalid_argument("spec is required"));
        };
        let mut spec = in_spec.clone();
        if spec.image.trim().is_empty() {
            return Err(Status::invalid_argument("spec.image is required"));
        }
        let proto =
            InvocationProtocol::try_from(spec.protocol).unwrap_or(InvocationProtocol::Unspecified);
        match proto {
            InvocationProtocol::Exec => {}
            InvocationProtocol::RuntimeApi => {
                return Err(Status::unimplemented(
                    "INVOCATION_PROTOCOL_RUNTIME_API is not implemented yet",
                ));
            }
            InvocationProtocol::Unspecified => {
                return Err(Status::invalid_argument("spec.protocol is required"));
            }
        }
        compile_contract(spec.contract.as_ref())
            .map_err(|e| Status::invalid_argument(format!("spec.{e}")))?;
        self.check_secrets(tenant, function_id, &spec).await?;
        self.take_source(tenant, &mut spec).await?;
        Ok(spec)
    }

    async fn check_secrets(
        &self,
        tenant: &str,
        function_id: &str,
        spec: &FunctionSpec,
    ) -> std::result::Result<(), Status> {
        if spec.secrets.is_empty() {
            return Ok(());
        }
        let Some(secrets_provider) = &self.secrets else {
            return Err(Status::failed_precondition(
                "the server has no secret provider, so spec.secrets cannot be used",
            ));
        };
        let env_re =
            Regex::new(r"^[A-Za-z_][A-Za-z0-9_]*$").map_err(|e| Status::internal(e.to_string()))?;
        let sec_re = Regex::new(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
            .map_err(|e| Status::internal(e.to_string()))?;
        let scope = secret_scope();
        for (variable, name) in &spec.secrets {
            if !env_re.is_match(variable) {
                return Err(Status::invalid_argument(format!(
                    "spec.secrets: {variable:?} is not an environment variable name"
                )));
            }
            if !sec_re.is_match(name) {
                return Err(Status::invalid_argument(format!(
                    "spec.secrets[{variable}]: {name:?} is not a secret name"
                )));
            }
            if function_id.is_empty() || !name.starts_with(&format!("{function_id}.")) {
                return Err(Status::permission_denied(format!(
                    "spec.secrets[{variable}]: {name:?} is not this function's secret, send its value in secret_values"
                )));
            }
            let r = scope.ref_for(tenant, &[name]);
            if let Err(e) = secrets_provider.read(&r).await {
                if matches!(e, SecretError::NotFound) {
                    return Err(Status::not_found(format!(
                        "spec.secrets[{variable}]: secret {name:?} not found"
                    )));
                }
                return Err(Status::unavailable(format!(
                    "spec.secrets[{variable}]: {e}"
                )));
            }
        }
        Ok(())
    }

    async fn store_secret_values(
        &self,
        tenant: &str,
        function_id: &str,
        spec: &mut FunctionSpec,
        values: &HashMap<String, String>,
    ) -> std::result::Result<(), Status> {
        if values.is_empty() {
            return Ok(());
        }
        let Some(secrets_provider) = &self.secrets else {
            return Err(Status::failed_precondition(
                "the server has no secret provider, so secret_values cannot be used",
            ));
        };
        let mut raw = [0u8; 4];
        rand::thread_rng().fill_bytes(&mut raw);
        let prefix = format!("{function_id}.{}.", hex::encode(raw));
        let env_re =
            Regex::new(r"^[A-Za-z_][A-Za-z0-9_]*$").map_err(|e| Status::internal(e.to_string()))?;
        let sec_re = Regex::new(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
            .map_err(|e| Status::internal(e.to_string()))?;
        let scope = secret_scope();
        let mut sorted_keys: Vec<&String> = values.keys().collect();
        sorted_keys.sort();
        let mut written = Vec::new();
        for variable in sorted_keys {
            let val = &values[variable];
            if !env_re.is_match(variable) {
                return Err(Status::invalid_argument(format!(
                    "secret_values: {variable:?} is not an environment variable name"
                )));
            }
            if val.is_empty() {
                return Err(Status::invalid_argument(format!(
                    "secret_values[{variable}]: value is required"
                )));
            }
            let name = format!("{prefix}{variable}");
            if !sec_re.is_match(&name) {
                return Err(Status::invalid_argument(format!(
                    "secret_values: {variable:?} is too long for a secret name"
                )));
            }
            let r = scope.ref_for(tenant, &[&name]);
            secrets_provider
                .write(
                    &r,
                    Secret {
                        tenant: tenant.to_string(),
                        value: val.as_bytes().to_vec(),
                        meta: HashMap::new(),
                    },
                )
                .await
                .map_err(|e| Status::internal(e.to_string()))?;
            spec.secrets.insert(variable.clone(), name.clone());
            written.push(name);
        }
        if !written.is_empty() {
            let msg = SecretsInvalidate {
                tenant_id: tenant.to_string(),
                names: written,
            };
            let _ = self
                .bus
                .publish(HOST_SECRETS_INVALIDATE_SUBJECT, &msg)
                .await;
        }
        Ok(())
    }

    async fn take_source(
        &self,
        tenant: &str,
        spec: &mut FunctionSpec,
    ) -> std::result::Result<(), Status> {
        let Some(src) = spec.source.as_mut() else {
            return Ok(());
        };
        let Some(artifacts) = &self.artifacts else {
            return Err(Status::failed_precondition(
                "the server has no artifacts bucket, so functions are built from images only",
            ));
        };
        validate_source_files(&src.files)
            .map_err(|e| Status::invalid_argument(format!("spec.source.{e}")))?;

        let with_content = src.files.iter().any(|f| !f.content.is_empty());
        if !with_content {
            let Some(layer) = &src.layer else {
                return Err(Status::invalid_argument(
                    "spec.source.files carry no content and spec.source.layer names no archive",
                ));
            };
            if layer.key.is_empty() || layer.sha256.is_empty() {
                return Err(Status::invalid_argument(
                    "spec.source.files carry no content and spec.source.layer names no archive",
                ));
            }
            let expected_key = layer_key(tenant, &layer.sha256);
            if layer.key != expected_key {
                return Err(Status::invalid_argument(format!(
                    "spec.source.layer {:?} is not this tenant's archive for its digest",
                    layer.key
                )));
            }
            let exists = artifacts
                .exists(&layer.key)
                .map_err(|e| Status::internal(format!("artifacts bucket: {e}")))?;
            if !exists {
                return Err(Status::invalid_argument(format!(
                    "spec.source.layer {:?} is not in the artifacts bucket",
                    layer.key
                )));
            }
            return Ok(());
        }

        let (archive, sum) = pack_source(&src.files)
            .await
            .map_err(|e| Status::internal(e.to_string()))?;
        let key = layer_key(tenant, &sum);
        let exists = artifacts
            .exists(&key)
            .map_err(|e| Status::internal(format!("artifacts bucket: {e}")))?;
        if !exists {
            artifacts
                .write_all(&key, &archive, "application/x-tar", HashMap::new())
                .map_err(|e| Status::internal(format!("artifacts bucket: {e}")))?;
        }
        src.layer = Some(SourceLayer { key, sha256: sum });
        for f in &mut src.files {
            f.size = i64::try_from(f.content.len()).unwrap_or(0);
            f.content.clear();
        }
        Ok(())
    }

    async fn fill_source(&self, spec: &mut FunctionSpec) -> std::result::Result<(), Status> {
        let Some(src) = spec.source.as_mut() else {
            return Ok(());
        };
        let Some(layer) = &src.layer else {
            return Ok(());
        };
        let Some(artifacts) = &self.artifacts else {
            return Ok(());
        };
        let Some(bytes) = artifacts
            .read_all(&layer.key)
            .map_err(|e| Status::internal(format!("read source {}: {e}", layer.key)))?
        else {
            return Ok(());
        };
        let mut archive = tokio_tar::Archive::new(bytes.as_ref());
        let mut entries = archive
            .entries()
            .map_err(|e| Status::internal(e.to_string()))?;
        let mut contents: HashMap<String, Vec<u8>> = HashMap::new();
        while let Some(entry_res) = entries.next().await {
            let mut entry = entry_res.map_err(|e| Status::internal(e.to_string()))?;
            if entry.header().entry_type() != tokio_tar::EntryType::Regular {
                continue;
            }
            let path_str = entry
                .path()
                .map_err(|e| Status::internal(e.to_string()))?
                .to_string_lossy()
                .to_string();
            let rel = path_str
                .strip_prefix(SOURCE_ROOT)
                .unwrap_or(&path_str)
                .to_string();
            let mut buf = Vec::new();
            tokio::io::AsyncReadExt::read_to_end(&mut entry, &mut buf)
                .await
                .map_err(|e| Status::internal(e.to_string()))?;
            contents.insert(rel, buf);
        }
        for f in &mut src.files {
            if let Some(c) = contents.remove(&f.path) {
                f.content = c;
            }
        }
        Ok(())
    }

    fn valid_timeout(&self, ms: i64) -> std::result::Result<i64, Status> {
        if ms < 0 {
            return Err(Status::invalid_argument("timeout_ms must not be negative"));
        }
        if ms == 0 {
            return Ok(i64::try_from(self.cfg.default_timeout.as_millis()).unwrap_or(30_000));
        }
        let max_ms = i64::try_from(self.cfg.max_timeout.as_millis()).unwrap_or(300_000);
        if ms > max_ms {
            return Err(Status::invalid_argument(format!(
                "timeout_ms exceeds the maximum of {max_ms}ms"
            )));
        }
        Ok(ms)
    }

    fn valid_resources(&self, in_res: Option<Resources>) -> std::result::Result<Resources, Status> {
        let mut out = in_res.unwrap_or_default();
        if out.vcpus == 0 {
            out.vcpus = self.cfg.default_vcpus;
        }
        if out.memory_mib == 0 {
            out.memory_mib = self.cfg.default_mem_mib;
        }
        if out.vcpus > MAX_VCPUS {
            return Err(Status::invalid_argument(format!(
                "resources.vcpus exceeds the maximum of {MAX_VCPUS}"
            )));
        }
        if !(MIN_MEMORY_MIB..=MAX_MEMORY_MIB).contains(&out.memory_mib) {
            return Err(Status::invalid_argument(format!(
                "resources.memory_mib must be between {MIN_MEMORY_MIB} and {MAX_MEMORY_MIB}"
            )));
        }
        Ok(out)
    }
}

#[tonic::async_trait]
impl FunctionsService for Service {
    async fn create_function(
        &self,
        request: Request<CreateFunctionRequest>,
    ) -> std::result::Result<TonicResponse<CreateFunctionResponse>, Status> {
        let tenant = tenant_from_request(&request)?;
        let req = request.into_inner();
        let name = valid_name(&req.name)?;
        let timeout_ms = self.valid_timeout(req.timeout_ms)?;
        let max_concurrency = valid_concurrency(req.max_concurrency)?;
        let retries = match req.retries {
            Some(r) => valid_retries(r)?,
            None => DEFAULT_RETRIES,
        };
        let resources = self.valid_resources(req.resources)?;
        let network = valid_network(req.network)?;
        let mut spec = self.prepare_spec(&tenant, "", req.spec.as_ref()).await?;

        let fn_row = self
            .store
            .create_function(CreateFunctionParams {
                tenant_id: tenant.clone(),
                name: name.clone(),
                description: req.description,
                timeout_ms,
                max_concurrency,
                retries,
                vcpus: i32::try_from(resources.vcpus).unwrap_or(1),
                memory_mib: i32::try_from(resources.memory_mib).unwrap_or(128),
                network,
                created_by_user_id: None,
            })
            .await
            .map_err(|e| {
                map_store_error(e, &format!("a function named {name:?} already exists"))
            })?;

        self.sync_function_config(&fn_row).await?;
        self.store_secret_values(&tenant, &fn_row.id, &mut spec, &req.secret_values)
            .await?;

        let raw_spec = serde_json::to_vec(&spec).map_err(|e| Status::internal(e.to_string()))?;
        let ver_row = self
            .store
            .create_function_version(&tenant, &fn_row.id, raw_spec, None)
            .await
            .map_err(|e| Status::internal(e.to_string()))?;
        self.start_build(ver_row.clone());

        Ok(TonicResponse::new(CreateFunctionResponse {
            function: Some(function_proto(&fn_row, None, &[])),
            version: Some(version_proto(&ver_row)),
        }))
    }

    async fn update_function(
        &self,
        request: Request<UpdateFunctionRequest>,
    ) -> std::result::Result<TonicResponse<UpdateFunctionResponse>, Status> {
        let tenant = tenant_from_request(&request)?;
        let req = request.into_inner();
        let name = valid_name(&req.name)?;
        let timeout_ms = req.timeout_ms.map(|t| self.valid_timeout(t)).transpose()?;
        let max_concurrency = req.max_concurrency.map(valid_concurrency).transpose()?;
        let retries = req.retries.map(valid_retries).transpose()?;
        let (vcpus, memory_mib) = if let Some(res) = req.resources {
            let r = self.valid_resources(Some(res))?;
            (
                Some(i32::try_from(r.vcpus).unwrap_or(1)),
                Some(i32::try_from(r.memory_mib).unwrap_or(128)),
            )
        } else {
            (None, None)
        };
        let network = req.network.map(valid_network).transpose()?;

        let fn_row = self
            .store
            .update_function(UpdateFunctionParams {
                tenant_id: tenant,
                id: req.function_id,
                name: name.clone(),
                description: req.description,
                updated_by_user_id: None,
                timeout_ms,
                max_concurrency,
                retries,
                vcpus,
                memory_mib,
                network,
            })
            .await
            .map_err(|e| {
                map_store_error(e, &format!("a function named {name:?} already exists"))
            })?;

        self.sync_function_config(&fn_row).await?;
        let current = self
            .store
            .get_current_function_version(&fn_row.id)
            .await
            .ok();
        Ok(TonicResponse::new(UpdateFunctionResponse {
            function: Some(function_proto(&fn_row, current.as_ref(), &[])),
        }))
    }

    async fn get_function(
        &self,
        request: Request<GetFunctionRequest>,
    ) -> std::result::Result<TonicResponse<GetFunctionResponse>, Status> {
        let tenant = tenant_from_request(&request)?;
        let req = request.into_inner();
        let fn_row = self
            .store
            .get_function(&tenant, &req.id)
            .await
            .map_err(|e| map_not_found(e, &format!("function {:?} not found", req.id)))?;
        let current = self
            .store
            .get_current_function_version(&fn_row.id)
            .await
            .ok();
        let versions = if req.include_versions {
            self.store
                .list_function_versions(&fn_row.id, ALL_ROWS, 0)
                .await
                .map_err(|e| Status::internal(e.to_string()))?
        } else {
            Vec::new()
        };
        Ok(TonicResponse::new(GetFunctionResponse {
            function: Some(function_proto(&fn_row, current.as_ref(), &versions)),
        }))
    }

    async fn list_functions(
        &self,
        request: Request<ListFunctionsRequest>,
    ) -> std::result::Result<TonicResponse<ListFunctionsResponse>, Status> {
        let tenant = tenant_from_request(&request)?;
        let req = request.into_inner();
        let pg = page_for(req.pagination.as_ref())?;
        let search = req.search.trim();
        let rows = self
            .store
            .list_functions(&tenant, search, pg.limit, pg.offset)
            .await
            .map_err(|e| Status::internal(e.to_string()))?;
        let total = self
            .store
            .count_functions(&tenant, search)
            .await
            .map_err(|e| Status::internal(e.to_string()))?;
        let mut functions = Vec::with_capacity(rows.len());
        for fn_row in &rows {
            let current = self
                .store
                .get_current_function_version(&fn_row.id)
                .await
                .ok();
            functions.push(function_proto(fn_row, current.as_ref(), &[]));
        }
        Ok(TonicResponse::new(ListFunctionsResponse {
            functions,
            pagination: Some(pg.response(rows.len(), total)),
        }))
    }

    async fn delete_function(
        &self,
        request: Request<DeleteFunctionRequest>,
    ) -> std::result::Result<TonicResponse<DeleteFunctionResponse>, Status> {
        let tenant = tenant_from_request(&request)?;
        let req = request.into_inner();
        let n = self
            .store
            .delete_function(&tenant, &req.id, None)
            .await
            .map_err(|e| Status::internal(e.to_string()))?;
        if n == 0 {
            return Err(Status::not_found(format!(
                "function {:?} not found",
                req.id
            )));
        }
        let _ = self.queue.set_function_config(&tenant, &req.id, None).await;
        Ok(TonicResponse::new(DeleteFunctionResponse {}))
    }

    async fn create_function_version(
        &self,
        request: Request<CreateFunctionVersionRequest>,
    ) -> std::result::Result<TonicResponse<CreateFunctionVersionResponse>, Status> {
        let tenant = tenant_from_request(&request)?;
        let req = request.into_inner();
        let mut spec = self
            .prepare_spec(&tenant, &req.function_id, req.spec.as_ref())
            .await?;
        self.store
            .get_function(&tenant, &req.function_id)
            .await
            .map_err(|e| map_not_found(e, &format!("function {:?} not found", req.function_id)))?;
        self.store_secret_values(&tenant, &req.function_id, &mut spec, &req.secret_values)
            .await?;
        let raw_spec = serde_json::to_vec(&spec).map_err(|e| Status::internal(e.to_string()))?;
        let ver_row = self
            .store
            .create_function_version(&tenant, &req.function_id, raw_spec, None)
            .await
            .map_err(|e| Status::internal(e.to_string()))?;
        self.start_build(ver_row.clone());
        Ok(TonicResponse::new(CreateFunctionVersionResponse {
            version: Some(version_proto(&ver_row)),
        }))
    }

    async fn get_function_version(
        &self,
        request: Request<GetFunctionVersionRequest>,
    ) -> std::result::Result<TonicResponse<GetFunctionVersionResponse>, Status> {
        let tenant = tenant_from_request(&request)?;
        let req = request.into_inner();
        self.store
            .get_function(&tenant, &req.function_id)
            .await
            .map_err(|e| map_not_found(e, &format!("function {:?} not found", req.function_id)))?;
        let v = self
            .store
            .get_function_version(&req.function_id, req.version)
            .await
            .map_err(|e| {
                map_not_found(
                    e,
                    &format!(
                        "function {:?} has no version {}",
                        req.function_id, req.version
                    ),
                )
            })?;
        let mut version = version_proto(&v);
        if let Some(spec) = version.spec.as_mut() {
            self.fill_source(spec).await?;
        }
        Ok(TonicResponse::new(GetFunctionVersionResponse {
            version: Some(version),
        }))
    }

    async fn list_function_versions(
        &self,
        request: Request<ListFunctionVersionsRequest>,
    ) -> std::result::Result<TonicResponse<ListFunctionVersionsResponse>, Status> {
        let tenant = tenant_from_request(&request)?;
        let req = request.into_inner();
        self.store
            .get_function(&tenant, &req.function_id)
            .await
            .map_err(|e| map_not_found(e, &format!("function {:?} not found", req.function_id)))?;
        let pg = page_for(req.pagination.as_ref())?;
        let rows = self
            .store
            .list_function_versions(&req.function_id, pg.limit, pg.offset)
            .await
            .map_err(|e| Status::internal(e.to_string()))?;
        let total = self
            .store
            .count_function_versions(&req.function_id)
            .await
            .map_err(|e| Status::internal(e.to_string()))?;
        let versions = rows.iter().map(version_proto).collect();
        Ok(TonicResponse::new(ListFunctionVersionsResponse {
            versions,
            pagination: Some(pg.response(rows.len(), total)),
        }))
    }

    async fn list_runtimes(
        &self,
        _request: Request<ListRuntimesRequest>,
    ) -> std::result::Result<TonicResponse<ListRuntimesResponse>, Status> {
        Ok(TonicResponse::new(ListRuntimesResponse {
            runtimes: alchemy_runtimes::list(
                &self.cfg.runtime_image_prefix,
                &self.cfg.runtime_icon_base_url,
            ),
            limits: Some(SourceLimits {
                max_files: i32::try_from(MAX_SOURCE_FILES).unwrap_or(64),
                max_bytes: i64::try_from(MAX_SOURCE_BYTES).unwrap_or(1 << 20),
            }),
        }))
    }

    async fn list_templates(
        &self,
        _request: Request<ListTemplatesRequest>,
    ) -> std::result::Result<TonicResponse<ListTemplatesResponse>, Status> {
        let templates = alchemy_templates::list().map_err(|e| Status::internal(e.to_string()))?;
        Ok(TonicResponse::new(ListTemplatesResponse { templates }))
    }

    async fn get_version(
        &self,
        _request: Request<GetVersionRequest>,
    ) -> std::result::Result<TonicResponse<GetVersionResponse>, Status> {
        Ok(TonicResponse::new(GetVersionResponse {
            version: VERSION.to_string(),
            commit: COMMIT.to_string(),
            date: BUILD_DATE.to_string(),
        }))
    }

    async fn invoke(
        &self,
        request: Request<InvokeRequest>,
    ) -> std::result::Result<TonicResponse<InvokeResponse>, Status> {
        let tenant = tenant_from_request(&request)?;
        let req = request.into_inner();
        let cv = self.resolve(&tenant, &req.function_id, req.version).await?;
        let resp = self.invoke_resolved(&cv, &req).await?;
        Ok(TonicResponse::new(resp))
    }

    async fn invoke_async(
        &self,
        request: Request<InvokeAsyncRequest>,
    ) -> std::result::Result<TonicResponse<InvokeAsyncResponse>, Status> {
        let tenant = tenant_from_request(&request)?;
        let req = request.into_inner();
        let cv = self.resolve(&tenant, &req.function_id, req.version).await?;
        let resp = self
            .invoke_async_resolved(&cv, &req.input, &req.idempotency_key, req.retries)
            .await?;
        Ok(TonicResponse::new(resp))
    }

    async fn get_invocation(
        &self,
        request: Request<GetInvocationRequest>,
    ) -> std::result::Result<TonicResponse<GetInvocationResponse>, Status> {
        let tenant = tenant_from_request(&request)?;
        let req = request.into_inner();
        let inv = self.lookup_invocation(&tenant, &req.id).await?;
        Ok(TonicResponse::new(GetInvocationResponse {
            invocation: Some(inv),
        }))
    }

    async fn list_invocations(
        &self,
        request: Request<ListInvocationsRequest>,
    ) -> std::result::Result<TonicResponse<ListInvocationsResponse>, Status> {
        let tenant = tenant_from_request(&request)?;
        let req = request.into_inner();
        let pg = page_for(req.pagination.as_ref())?;
        let mut statuses = Vec::with_capacity(req.statuses.len());
        for raw_s in &req.statuses {
            let s = InvocationStatus::try_from(*raw_s).unwrap_or(InvocationStatus::Unspecified);
            let Some(row_s) = invocation_status_row(s) else {
                return Err(Status::invalid_argument(
                    "statuses contains an invalid status",
                ));
            };
            statuses.push(row_s.as_str().to_string());
        }
        let mut start_kinds = Vec::with_capacity(req.start_kinds.len());
        for raw_k in &req.start_kinds {
            let k = StartKind::try_from(*raw_k).unwrap_or(StartKind::Unspecified);
            let Some(row_k) = start_kind_row(k) else {
                return Err(Status::invalid_argument(
                    "start_kinds contains an invalid start kind",
                ));
            };
            start_kinds.push(row_k.as_str().to_string());
        }
        let params = ListInvocationsParams {
            tenant_id: tenant,
            function_ids: req.function_ids,
            statuses,
            start_kinds,
            since: null_millis(req.since_ms),
            until: null_millis(req.until_ms),
            limit: pg.limit,
            offset: pg.offset,
        };
        let rows = self
            .store
            .list_invocations(&params)
            .await
            .map_err(|e| Status::internal(e.to_string()))?;
        let total = self
            .store
            .count_invocations(&params)
            .await
            .map_err(|e| Status::internal(e.to_string()))?;
        let invocations = rows.iter().map(invocation_proto).collect();
        Ok(TonicResponse::new(ListInvocationsResponse {
            invocations,
            pagination: Some(pg.response(rows.len(), total)),
        }))
    }

    type GetInvocationLogsStream =
        ReceiverStream<std::result::Result<GetInvocationLogsResponse, Status>>;

    async fn get_invocation_logs(
        &self,
        request: Request<GetInvocationLogsRequest>,
    ) -> std::result::Result<TonicResponse<Self::GetInvocationLogsStream>, Status> {
        let tenant = tenant_from_request(&request)?;
        let req = request.into_inner();
        let inv = self.lookup_invocation(&tenant, &req.id).await?;
        let latest = inv.attempts.max(1);
        let attempt = if req.attempt == 0 {
            latest
        } else if req.attempt < 0 || req.attempt > latest {
            return Err(Status::not_found(format!(
                "invocation {:?} has no attempt {}",
                inv.id, req.attempt
            )));
        } else {
            req.attempt
        };

        let (tx, rx) = mpsc::channel(32);
        let svc = self.clone();
        tokio::spawn(async move {
            if attempt_ended(&inv, attempt) {
                let created_dt = Utc
                    .timestamp_millis_opt(inv.created_at)
                    .single()
                    .unwrap_or_else(Utc::now);
                let k = attempt_key(
                    &log_key(&inv.tenant_id, &inv.function_id, created_dt, &inv.id),
                    attempt,
                );
                let mut buf = Vec::new();
                if let Ok(true) = read_log_bucket(svc.logs.as_deref(), &k, |chunk| {
                    buf.extend_from_slice(chunk);
                    Ok(())
                }) {
                    if !buf.is_empty() {
                        let _ = tx.send(Ok(GetInvocationLogsResponse { data: buf })).await;
                    }
                    return;
                }
            }
            let subj = attempt_log_subject(&inv.tenant_id, &inv.id, attempt);
            let follow = req.follow && !attempt_ended(&inv, attempt);
            let mut chunks = Vec::new();
            let _ = svc
                .bus
                .read_log(
                    &subj,
                    follow,
                    || true,
                    |chunk| {
                        chunks.push(chunk.to_vec());
                        Ok(())
                    },
                )
                .await;
            for c in chunks {
                if tx
                    .send(Ok(GetInvocationLogsResponse { data: c }))
                    .await
                    .is_err()
                {
                    break;
                }
            }
        });

        Ok(TonicResponse::new(ReceiverStream::new(rx)))
    }

    type TailInvocationsStream =
        ReceiverStream<std::result::Result<TailInvocationsResponse, Status>>;

    async fn tail_invocations(
        &self,
        request: Request<TailInvocationsRequest>,
    ) -> std::result::Result<TonicResponse<Self::TailInvocationsStream>, Status> {
        let tenant = tenant_from_request(&request)?;
        let req = request.into_inner();
        let (tx, rx) = mpsc::channel(256);

        if req.should_replay {
            let active = self.tracked_anywhere(&req.function_id).await?;
            for inv in active {
                if terminal_i32(inv.status) || inv.tenant_id != tenant {
                    continue;
                }
                let ev_type = event_type(inv.status);
                let emitted_at = inv.created_at;
                let _ = tx
                    .send(Ok(TailInvocationsResponse {
                        invocation: Some(inv),
                        event_type: ev_type,
                        replay: true,
                        emitted_at,
                    }))
                    .await;
            }
        }

        let subject = if req.function_id.is_empty() {
            INVOCATION_WILDCARD.to_string()
        } else {
            invocation_subject(&req.function_id)
        };
        let sub = self
            .bus
            .subscribe(
                &subject,
                Arc::new(move |data| {
                    let tx = tx.clone();
                    let tenant = tenant.clone();
                    Box::pin(async move {
                        if let Ok(inv) = Invocation::decode(data.as_slice())
                            && inv.tenant_id == tenant
                        {
                            let ev_type = event_type(inv.status);
                            let _ = tx.try_send(Ok(TailInvocationsResponse {
                                invocation: Some(inv),
                                event_type: ev_type,
                                replay: false,
                                emitted_at: Utc::now().timestamp_millis(),
                            }));
                        }
                        None
                    })
                }),
            )
            .await
            .map_err(|e| Status::unavailable(e.to_string()))?;
        self.subs.lock().push(sub);

        Ok(TonicResponse::new(ReceiverStream::new(rx)))
    }

    async fn list_instances(
        &self,
        request: Request<ListInstancesRequest>,
    ) -> std::result::Result<TonicResponse<ListInstancesResponse>, Status> {
        let tenant = tenant_from_request(&request)?;
        let req = request.into_inner();
        let replies: Vec<HostListInstancesResponse> = self
            .bus
            .gather(
                INSTANCES_SUBJECT,
                &HostListInstancesRequest {},
                self.cfg.gather_window,
            )
            .await
            .map_err(|e| Status::unavailable(e.to_string()))?;
        let mut instances = Vec::new();
        for r in replies {
            for inst in r.instances {
                if inst.tenant_id != tenant {
                    continue;
                }
                if !req.function_id.is_empty() && inst.function_id != req.function_id {
                    continue;
                }
                instances.push(inst);
            }
        }
        instances.sort_by_key(|i| i.started_at);
        Ok(TonicResponse::new(ListInstancesResponse { instances }))
    }

    async fn list_hosts(
        &self,
        _request: Request<ListHostsRequest>,
    ) -> std::result::Result<TonicResponse<ListHostsResponse>, Status> {
        Ok(TonicResponse::new(ListHostsResponse {
            hosts: self.live_hosts(),
        }))
    }

    async fn get_host(
        &self,
        _request: Request<GetHostRequest>,
    ) -> std::result::Result<TonicResponse<GetHostResponse>, Status> {
        let hosts = self.live_hosts();
        let Some(first) = hosts.into_iter().next() else {
            return Err(Status::unavailable("no host is available"));
        };
        Ok(TonicResponse::new(GetHostResponse { host: Some(first) }))
    }
}

pub struct MetricsService {
    svc: Arc<Service>,
}

impl MetricsService {
    #[must_use]
    pub fn new(svc: Arc<Service>) -> Self {
        Self { svc }
    }
}

#[tonic::async_trait]
impl MetricsServiceTrait for MetricsService {
    async fn query_timeseries(
        &self,
        request: Request<QueryTimeseriesRequest>,
    ) -> std::result::Result<TonicResponse<QueryTimeseriesResponse>, Status> {
        let tenant = tenant_from_request(&request)?;
        let req = request.into_inner();
        let (since, until) = metrics_window(req.since_ms, req.until_ms)?;
        let metrics: Vec<Metric> = req
            .metrics
            .iter()
            .map(|&m| Metric::try_from(m).unwrap_or(Metric::Unspecified))
            .collect();
        let group_by =
            MetricDimension::try_from(req.group_by).unwrap_or(MetricDimension::Unspecified);
        let granularity =
            MetricGranularity::try_from(req.granularity).unwrap_or(MetricGranularity::Unspecified);

        let series = self
            .svc
            .store
            .query_timeseries(&TimeseriesQuery {
                query: MetricsQuery {
                    tenant,
                    metrics,
                    since,
                    until,
                    group_by,
                    filters: req.filters,
                },
                granularity,
                tz_offset_minutes: req.tz_offset_minutes,
            })
            .await
            .map_err(|e| Status::invalid_argument(e.to_string()))?;
        Ok(TonicResponse::new(QueryTimeseriesResponse { series }))
    }

    async fn query_aggregate(
        &self,
        request: Request<QueryAggregateRequest>,
    ) -> std::result::Result<TonicResponse<QueryAggregateResponse>, Status> {
        let tenant = tenant_from_request(&request)?;
        let req = request.into_inner();
        let (since, until) = metrics_window(req.since_ms, req.until_ms)?;
        let metrics: Vec<Metric> = req
            .metrics
            .iter()
            .map(|&m| Metric::try_from(m).unwrap_or(Metric::Unspecified))
            .collect();
        let group_by =
            MetricDimension::try_from(req.group_by).unwrap_or(MetricDimension::Unspecified);

        let rows = self
            .svc
            .store
            .query_aggregate(&MetricsQuery {
                tenant,
                metrics,
                since,
                until,
                group_by,
                filters: req.filters,
            })
            .await
            .map_err(|e| Status::invalid_argument(e.to_string()))?;
        Ok(TonicResponse::new(QueryAggregateResponse { rows }))
    }

    async fn get_queue(
        &self,
        request: Request<GetQueueRequest>,
    ) -> std::result::Result<TonicResponse<GetQueueResponse>, Status> {
        let tenant = tenant_from_request(&request)?;
        let req = request.into_inner();
        let in_flight = self
            .svc
            .queue
            .in_flight(&tenant)
            .await
            .map_err(|e| Status::unavailable(e.to_string()))?;
        let wanted =
            |id: &str| req.function_ids.is_empty() || req.function_ids.iter().any(|f| f == id);
        let mut held = 0i64;
        for (id, n) in in_flight {
            if wanted(&id) {
                held += i64::try_from(n).unwrap_or(0);
            }
        }
        let mut running = 0i64;
        let now = Instant::now();
        {
            let g = self.svc.hosts.lock();
            for k in g.values() {
                if now.checked_duration_since(k.seen).unwrap_or_default() > self.svc.cfg.host_ttl {
                    continue;
                }
                for r in &k.running {
                    if r.tenant_id == tenant && wanted(&r.function_id) {
                        running += i64::from(r.count);
                    }
                }
            }
        }
        Ok(TonicResponse::new(GetQueueResponse {
            queued: (held - running).max(0),
            running,
        }))
    }
}

/// UI runtime configuration and SPA asset serving (`ui/config.go` & `ui/spa.go`).
pub mod ui {
    use super::*;

    pub const RUNTIME_CONFIG_ELEMENT_ID: &str = "alchemy-runtime-config";
    pub const PRODUCTS: &[&str] = &["alchemy", "filament"];
    pub const SPA_INDEX_FILE: &str = "index.html";
    pub const SPA_ASSETS_DIR: &str = "assets/";
    pub const SPA_ASSETS_CACHE_CONTROL: &str = "public, max-age=31536000, immutable";
    pub const SPA_INDEX_CACHE_CONTROL: &str = "no-cache";

    #[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
    pub struct Config {
        #[serde(
            rename = "products",
            skip_serializing_if = "BTreeMap::is_empty",
            default
        )]
        pub product_urls: BTreeMap<String, String>,
    }

    pub fn product_urls_from_env<F>(
        getenv: F,
    ) -> std::result::Result<BTreeMap<String, String>, String>
    where
        F: Fn(&str) -> String,
    {
        let mut urls = BTreeMap::new();
        for product in PRODUCTS {
            let name = format!("GALAXY_{}_URL", product.to_uppercase());
            let raw = getenv(&name);
            if raw.is_empty() {
                continue;
            }
            let u = parse_product_url(&raw).map_err(|e| format!("{name}: {e}"))?;
            urls.insert((*product).to_string(), u);
        }
        Ok(urls)
    }

    pub fn parse_product_url(s: &str) -> std::result::Result<String, String> {
        let u = Url::parse(s).map_err(|e| e.to_string())?;
        let is_base = (u.scheme() == "http" || u.scheme() == "https")
            && u.host_str().is_some_and(|h| !h.is_empty())
            && u.username().is_empty()
            && u.password().is_none()
            && u.query().is_none()
            && !s.contains('?')
            && u.fragment().is_none()
            && !s.contains('#');
        if !is_base {
            return Err(format!(
                "{s:?} is not an absolute http or https URL without query or fragment"
            ));
        }
        Ok(u.as_str().trim_end_matches('/').to_string())
    }

    pub fn render_index(index: &[u8], cfg: &Config) -> std::result::Result<Vec<u8>, String> {
        let index_str = std::str::from_utf8(index).map_err(|e| e.to_string())?;
        let Some(pos) = index_str.find("</head>") else {
            return Err("index.html has no </head> to write the runtime config before".to_string());
        };
        let raw_json = serde_json::to_string(cfg).map_err(|e| e.to_string())?;
        let escaped_json = raw_json
            .replace('&', "\\u0026")
            .replace('<', "\\u003c")
            .replace('>', "\\u003e");
        let script = format!(
            "<script type=\"application/json\" id=\"{RUNTIME_CONFIG_ELEMENT_ID}\">{escaped_json}</script>"
        );
        let mut out = String::with_capacity(index_str.len() + script.len());
        out.push_str(&index_str[..pos]);
        out.push_str(&script);
        out.push_str(&index_str[pos..]);
        Ok(out.into_bytes())
    }

    #[derive(Clone)]
    pub struct SpaHandler {
        files: Arc<HashMap<String, Vec<u8>>>,
        rendered_index: Bytes,
    }

    impl SpaHandler {
        pub fn new(
            files: HashMap<String, Vec<u8>>,
            cfg: &Config,
        ) -> std::result::Result<Self, String> {
            let index = files
                .get(SPA_INDEX_FILE)
                .ok_or_else(|| "missing index.html".to_string())?;
            let rendered = render_index(index, cfg)?;
            Ok(Self {
                files: Arc::new(files),
                rendered_index: Bytes::from(rendered),
            })
        }

        #[must_use]
        pub fn serve_path(&self, req_path: &str) -> Response {
            let cleaned = clean_url_path(req_path);
            let name = cleaned.trim_start_matches('/');
            let is_asset = name.starts_with(SPA_ASSETS_DIR);
            if !name.is_empty()
                && name != SPA_INDEX_FILE
                && let Some(content) = self.files.get(name)
            {
                let mut resp = Response::new(axum::body::Body::from(content.clone()));
                if is_asset {
                    resp.headers_mut().insert(
                        header::CACHE_CONTROL,
                        header::HeaderValue::from_static(SPA_ASSETS_CACHE_CONTROL),
                    );
                }
                return resp;
            }
            if is_asset && std::path::Path::new(name).extension().is_some() {
                return StatusCode::NOT_FOUND.into_response();
            }
            let mut resp = Response::new(axum::body::Body::from(self.rendered_index.clone()));
            resp.headers_mut().insert(
                header::CACHE_CONTROL,
                header::HeaderValue::from_static(SPA_INDEX_CACHE_CONTROL),
            );
            resp
        }
    }
}

fn clean_url_path(p: &str) -> String {
    let mut parts = Vec::new();
    for seg in p.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            s => parts.push(s),
        }
    }
    format!("/{}", parts.join("/"))
}

#[derive(Clone)]
pub struct AppState {
    pub svc: Arc<Service>,
    pub auth: Option<Arc<dyn Authenticator>>,
    pub spa: ui::SpaHandler,
    pub tenants_cache: Arc<DashMap<String, String>>,
    pub users_cache: Arc<DashMap<(String, String), String>>,
}

#[derive(Deserialize, Default)]
struct InvokeQueryParams {
    version: Option<String>,
}

/// Builds the full HTTP/ConnectRPC router for `alchemy-server`.
pub fn router(
    svc: Arc<Service>,
    auth: Option<Arc<dyn Authenticator>>,
    ui_cfg: &ui::Config,
) -> anyhow::Result<Router> {
    let mut default_files = HashMap::new();
    default_files.insert(
        "index.html".to_string(),
        b"<!doctype html><html><head><title>Alchemy</title></head><body><div id=\"root\"></div></body></html>".to_vec(),
    );
    let spa = ui::SpaHandler::new(default_files, ui_cfg).map_err(|e| anyhow::anyhow!(e))?;
    router_with_spa(svc, auth, spa)
}

pub fn router_with_spa(
    svc: Arc<Service>,
    auth: Option<Arc<dyn Authenticator>>,
    spa: ui::SpaHandler,
) -> anyhow::Result<Router> {
    let state = AppState {
        svc,
        auth,
        spa,
        tenants_cache: Arc::new(DashMap::new()),
        users_cache: Arc::new(DashMap::new()),
    };

    Ok(Router::new()
        .route("/healthz", get(|| async { StatusCode::NO_CONTENT }))
        .route("/version", get(http_version))
        .route("/scaling", get(http_scaling))
        .route("/functions/{function}/invoke", post(http_invoke))
        .route("/invocations/{id}", get(http_get_invocation))
        .route(
            "/functions.v1.FunctionsService/{method}",
            post(connect_functions_service),
        )
        .route(
            "/metrics.v1.MetricsService/{method}",
            post(connect_metrics_service),
        )
        .route("/auth.v1.AuthService/{method}", post(connect_auth_service))
        .fallback(get(http_spa))
        .with_state(state))
}

async fn http_version() -> impl IntoResponse {
    axum::Json(serde_json::json!({
        "version": VERSION,
        "commit": COMMIT,
        "date": BUILD_DATE,
    }))
}

async fn http_scaling(AxumState(state): AxumState<AppState>) -> Response {
    match state.svc.scaling().await {
        Ok(s) => axum::Json(s).into_response(),
        Err(e) => (StatusCode::SERVICE_UNAVAILABLE, e.to_string()).into_response(),
    }
}

async fn http_spa(AxumState(state): AxumState<AppState>, uri: Uri) -> Response {
    state.spa.serve_path(uri.path())
}

async fn authenticate_headers(
    state: &AppState,
    procedure: &str,
    headers: &HeaderMap,
) -> std::result::Result<String, Status> {
    let Some(provider) = &state.auth else {
        return Ok(DEFAULT_TENANT_ID.to_string());
    };
    if is_public_procedure(procedure) {
        return Ok(DEFAULT_TENANT_ID.to_string());
    }
    let mut caller = provider
        .authenticate(headers)
        .await
        .map_err(|e| Status::unauthenticated(e.to_string()))?;
    if caller.tenant_external_id.is_empty() {
        return Err(Status::unauthenticated("token carries no tenant"));
    }
    let tenant = if let Some(t) = state.tenants_cache.get(&caller.tenant_external_id) {
        t.value().clone()
    } else {
        let resolved = state
            .svc
            .store
            .resolve_tenant(&caller.tenant_external_id, &caller.tenant_name)
            .await
            .map_err(|e| Status::internal(e.to_string()))?;
        state
            .tenants_cache
            .insert(caller.tenant_external_id.clone(), resolved.clone());
        resolved
    };
    caller.tenant.clone_from(&tenant);
    if caller.service.is_empty() {
        let ukey = (tenant.clone(), caller.user_id.clone());
        let uid = if let Some(id) = state.users_cache.get(&ukey) {
            id.value().clone()
        } else {
            let minted = state
                .svc
                .store
                .ensure_user(&tenant, &caller.user_id)
                .await
                .map_err(|e| Status::internal(e.to_string()))?;
            state.users_cache.insert(ukey, minted.clone());
            minted
        };
        caller.id = uid;
    }
    Ok(tenant)
}

fn is_public_procedure(proc_name: &str) -> bool {
    matches!(
        proc_name,
        "/auth.v1.AuthService/GetAuthConfig"
            | "/auth.v1.AuthService/Login"
            | "/auth.v1.AuthService/GetToken"
            | "/auth.v1.AuthService/Logout"
            | "/auth.v1.AuthService/Register"
            | "/auth.v1.AuthService/AcceptInvite"
    )
}

async fn http_invoke(
    AxumState(state): AxumState<AppState>,
    AxumPath(function): AxumPath<String>,
    AxumQuery(query): AxumQuery<InvokeQueryParams>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let tenant =
        match authenticate_headers(&state, "/functions.v1.FunctionsService/Invoke", &headers).await
        {
            Ok(v) => v,
            Err(s) => return write_status_error(&s),
        };
    let version = if let Some(v_str) = &query.version
        && !v_str.is_empty()
    {
        match v_str.parse::<i64>() {
            Ok(n) if n >= 1 => n,
            _ => {
                return write_status_error(&Status::invalid_argument(format!(
                    "version {v_str:?} is not a version number"
                )));
            }
        }
    } else {
        0
    };

    let cv = match state.svc.resolve(&tenant, &function, version).await {
        Ok(cv) => cv,
        Err(s) => return write_status_error(&s),
    };
    let retries = match retries_header(&headers) {
        Ok(r) => r,
        Err(s) => return write_status_error(&s),
    };
    let expected_ct = if cv
        .spec
        .contract
        .as_ref()
        .is_some_and(|c| matches!(c.kind, Some(contract::Kind::Arrow(_))))
    {
        ARROW_CONTENT_TYPE
    } else {
        JSON_CONTENT_TYPE
    };
    let got_ct = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<mime::Mime>().ok())
        .map(|m| m.essence_str().to_string())
        .unwrap_or_default();
    if got_ct != expected_ct {
        return write_custom_status(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "invalid_argument",
            &format!("this function takes {expected_ct}"),
        );
    }
    if body.len() > state.svc.cfg.max_payload_bytes {
        return write_custom_status(
            StatusCode::PAYLOAD_TOO_LARGE,
            "invalid_argument",
            &format!(
                "input is over the {} byte limit",
                state.svc.cfg.max_payload_bytes
            ),
        );
    }
    let idem_key = headers
        .get("Idempotency-Key")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();

    if prefers_async(&headers) {
        match state
            .svc
            .invoke_async_resolved(&cv, &body, &idem_key, retries)
            .await
        {
            Ok(resp) => {
                let json_bytes = serde_json::to_vec(&resp).unwrap_or_default();
                let mut res = Response::new(axum::body::Body::from(json_bytes));
                *res.status_mut() = StatusCode::ACCEPTED;
                let h = res.headers_mut();
                h.insert(
                    "Preference-Applied",
                    header::HeaderValue::from_static("respond-async"),
                );
                if let Ok(loc) =
                    header::HeaderValue::from_str(&format!("/invocations/{}", resp.invocation_id))
                {
                    h.insert(header::LOCATION, loc);
                }
                if let Ok(inv_h) = header::HeaderValue::from_str(&resp.invocation_id) {
                    h.insert("Alchemy-Invocation-Id", inv_h);
                }
                if resp.replayed {
                    h.insert("Alchemy-Replayed", header::HeaderValue::from_static("true"));
                }
                h.insert(
                    header::CONTENT_TYPE,
                    header::HeaderValue::from_static(JSON_CONTENT_TYPE),
                );
                return res;
            }
            Err(s) => return write_status_error(&s),
        }
    }

    match state
        .svc
        .invoke_resolved(
            &cv,
            &InvokeRequest {
                function_id: cv.row.function_id.clone(),
                version,
                input: body.to_vec(),
                idempotency_key: idem_key,
                retries,
            },
        )
        .await
    {
        Ok(out) => {
            let mut res = Response::default();
            let h = res.headers_mut();
            if let Ok(v) = header::HeaderValue::from_str(&out.invocation_id) {
                h.insert("Alchemy-Invocation-Id", v);
            }
            if let Ok(v) = header::HeaderValue::from_str(&out.version.to_string()) {
                h.insert("Alchemy-Version", v);
            }
            if out.attempts > 0
                && let Ok(v) = header::HeaderValue::from_str(&out.attempts.to_string())
            {
                h.insert("Alchemy-Attempts", v);
            }
            if out.replayed {
                h.insert("Alchemy-Replayed", header::HeaderValue::from_static("true"));
            }
            match out.result {
                Some(invoke_response::Result::Error(fe)) => {
                    let status = if fe.kind == FunctionErrorKind::Timeout as i32 {
                        StatusCode::GATEWAY_TIMEOUT
                    } else {
                        StatusCode::INTERNAL_SERVER_ERROR
                    };
                    let body_bytes = serde_json::to_vec(&fe).unwrap_or_default();
                    h.insert(
                        header::CONTENT_TYPE,
                        header::HeaderValue::from_static(JSON_CONTENT_TYPE),
                    );
                    *res.status_mut() = status;
                    *res.body_mut() = axum::body::Body::from(body_bytes);
                }
                Some(invoke_response::Result::Output(bytes)) => {
                    if let Ok(ct) = header::HeaderValue::from_str(expected_ct) {
                        h.insert(header::CONTENT_TYPE, ct);
                    }
                    *res.body_mut() = axum::body::Body::from(bytes);
                }
                None => {}
            }
            res
        }
        Err(s) => write_status_error(&s),
    }
}

async fn http_get_invocation(
    AxumState(state): AxumState<AppState>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
) -> Response {
    let tenant = match authenticate_headers(
        &state,
        "/functions.v1.FunctionsService/GetInvocation",
        &headers,
    )
    .await
    {
        Ok(v) => v,
        Err(s) => return write_status_error(&s),
    };
    match state.svc.lookup_invocation(&tenant, &id).await {
        Ok(inv) => {
            let body = serde_json::to_vec(&inv).unwrap_or_default();
            let mut resp = Response::new(axum::body::Body::from(body));
            resp.headers_mut().insert(
                header::CONTENT_TYPE,
                header::HeaderValue::from_static(JSON_CONTENT_TYPE),
            );
            resp
        }
        Err(s) => write_status_error(&s),
    }
}

async fn connect_functions_service(
    AxumState(state): AxumState<AppState>,
    AxumPath(method): AxumPath<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let proc_path = format!("/functions.v1.FunctionsService/{method}");
    let tenant = match authenticate_headers(&state, &proc_path, &headers).await {
        Ok(v) => v,
        Err(s) => return write_status_error(&s),
    };

    let svc = &state.svc;
    match method.as_str() {
        "CreateFunction" => handle_unary(&tenant, &body, |req| svc.create_function(req)).await,
        "UpdateFunction" => handle_unary(&tenant, &body, |req| svc.update_function(req)).await,
        "GetFunction" => handle_unary(&tenant, &body, |req| svc.get_function(req)).await,
        "ListFunctions" => handle_unary(&tenant, &body, |req| svc.list_functions(req)).await,
        "DeleteFunction" => handle_unary(&tenant, &body, |req| svc.delete_function(req)).await,
        "CreateFunctionVersion" => {
            handle_unary(&tenant, &body, |req| svc.create_function_version(req)).await
        }
        "GetFunctionVersion" => {
            handle_unary(&tenant, &body, |req| svc.get_function_version(req)).await
        }
        "ListFunctionVersions" => {
            handle_unary(&tenant, &body, |req| svc.list_function_versions(req)).await
        }
        "ListRuntimes" => handle_unary(&tenant, &body, |req| svc.list_runtimes(req)).await,
        "ListTemplates" => handle_unary(&tenant, &body, |req| svc.list_templates(req)).await,
        "GetVersion" => handle_unary(&tenant, &body, |req| svc.get_version(req)).await,
        "Invoke" => handle_unary(&tenant, &body, |req| svc.invoke(req)).await,
        "InvokeAsync" => handle_unary(&tenant, &body, |req| svc.invoke_async(req)).await,
        "GetInvocation" => handle_unary(&tenant, &body, |req| svc.get_invocation(req)).await,
        "ListInvocations" => handle_unary(&tenant, &body, |req| svc.list_invocations(req)).await,
        "ListInstances" => handle_unary(&tenant, &body, |req| svc.list_instances(req)).await,
        "ListHosts" => handle_unary(&tenant, &body, |req| svc.list_hosts(req)).await,
        "GetHost" => handle_unary(&tenant, &body, |req| svc.get_host(req)).await,
        _ => write_status_error(&Status::unimplemented(format!("unknown method {method}"))),
    }
}

async fn connect_metrics_service(
    AxumState(state): AxumState<AppState>,
    AxumPath(method): AxumPath<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let proc_path = format!("/metrics.v1.MetricsService/{method}");
    let tenant = match authenticate_headers(&state, &proc_path, &headers).await {
        Ok(v) => v,
        Err(s) => return write_status_error(&s),
    };
    let msvc = MetricsService::new(Arc::clone(&state.svc));
    match method.as_str() {
        "GetQueue" => handle_unary(&tenant, &body, |req| msvc.get_queue(req)).await,
        "QueryTimeseries" => handle_unary(&tenant, &body, |req| msvc.query_timeseries(req)).await,
        "QueryAggregate" => handle_unary(&tenant, &body, |req| msvc.query_aggregate(req)).await,
        _ => write_status_error(&Status::unimplemented(format!("unknown method {method}"))),
    }
}

async fn connect_auth_service(
    AxumState(_state): AxumState<AppState>,
    AxumPath(method): AxumPath<String>,
) -> Response {
    if method == "GetAuthConfig" {
        axum::Json(serde_json::json!({})).into_response()
    } else {
        write_status_error(&Status::unimplemented("auth provider is disabled"))
    }
}

async fn handle_unary<Req, Resp, F, Fut>(tenant: &str, body: &[u8], f: F) -> Response
where
    Req: serde::de::DeserializeOwned,
    Resp: Serialize,
    F: FnOnce(Request<Req>) -> Fut,
    Fut: std::future::Future<Output = std::result::Result<TonicResponse<Resp>, Status>>,
{
    let decoded: Req = match serde_json::from_slice(if body.is_empty() { b"{}" } else { body }) {
        Ok(r) => r,
        Err(e) => return write_status_error(&Status::invalid_argument(e.to_string())),
    };
    let mut tonic_req = Request::new(decoded);
    tonic_req
        .extensions_mut()
        .insert(TenantExtension(tenant.to_string()));
    match f(tonic_req).await {
        Ok(resp) => {
            let bytes = serde_json::to_vec(resp.get_ref()).unwrap_or_default();
            let mut r = Response::new(axum::body::Body::from(bytes));
            r.headers_mut().insert(
                header::CONTENT_TYPE,
                header::HeaderValue::from_static(JSON_CONTENT_TYPE),
            );
            r
        }
        Err(s) => write_status_error(&s),
    }
}

#[derive(Clone, Debug)]
pub struct TenantExtension(pub String);

fn tenant_from_request<T>(req: &Request<T>) -> std::result::Result<String, Status> {
    if let Some(ext) = req.extensions().get::<TenantExtension>() {
        return Ok(ext.0.clone());
    }
    if let Some(caller) = caller_from_current()
        && !caller.tenant.is_empty()
    {
        return Ok(caller.tenant);
    }
    Ok(DEFAULT_TENANT_ID.to_string())
}

fn retries_header(headers: &HeaderMap) -> std::result::Result<Option<i32>, Status> {
    let Some(val) = headers.get("Alchemy-Retries") else {
        return Ok(None);
    };
    let s = val
        .to_str()
        .map_err(|_| Status::invalid_argument("Alchemy-Retries is not valid UTF-8"))?;
    if s.is_empty() {
        return Ok(None);
    }
    let n = s
        .parse::<i32>()
        .map_err(|_| Status::invalid_argument(format!("Alchemy-Retries {s:?} is not a number")))?;
    valid_retries(n)?;
    Ok(Some(n))
}

fn write_status_error(s: &Status) -> Response {
    let (http_code, code_str) = match s.code() {
        Code::Cancelled => (
            StatusCode::from_u16(499).unwrap_or(StatusCode::BAD_REQUEST),
            "canceled",
        ),
        Code::InvalidArgument | Code::FailedPrecondition | Code::OutOfRange => {
            (StatusCode::BAD_REQUEST, code_token(s.code()))
        }
        Code::DeadlineExceeded => (StatusCode::GATEWAY_TIMEOUT, "deadline_exceeded"),
        Code::NotFound => (StatusCode::NOT_FOUND, "not_found"),
        Code::AlreadyExists | Code::Aborted => (StatusCode::CONFLICT, code_token(s.code())),
        Code::PermissionDenied => (StatusCode::FORBIDDEN, "permission_denied"),
        Code::ResourceExhausted => (StatusCode::TOO_MANY_REQUESTS, "resource_exhausted"),
        Code::Unimplemented => (StatusCode::NOT_IMPLEMENTED, "unimplemented"),
        Code::Unavailable => (StatusCode::SERVICE_UNAVAILABLE, "unavailable"),
        Code::Unauthenticated => (StatusCode::UNAUTHORIZED, "unauthenticated"),
        _ => (StatusCode::INTERNAL_SERVER_ERROR, "internal"),
    };
    write_custom_status(http_code, code_str, s.message())
}

const fn code_token(c: Code) -> &'static str {
    match c {
        Code::InvalidArgument => "invalid_argument",
        Code::FailedPrecondition => "failed_precondition",
        Code::OutOfRange => "out_of_range",
        Code::AlreadyExists => "already_exists",
        Code::Aborted => "aborted",
        _ => "internal",
    }
}

fn write_custom_status(status: StatusCode, code: &str, message: &str) -> Response {
    let body = serde_json::to_vec(&serde_json::json!({
        "code": code,
        "message": message,
    }))
    .unwrap_or_default();
    let mut resp = Response::new(axum::body::Body::from(body));
    *resp.status_mut() = status;
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_static(JSON_CONTENT_TYPE),
    );
    resp
}

fn input_violation_status(violations: &[ContractViolation]) -> Status {
    let details = serde_json::to_vec(violations).unwrap_or_default();
    Status::with_details(
        Code::InvalidArgument,
        "input violates the version's input schema",
        Bytes::from(details),
    )
}

fn build_for(cv: &CompiledVersion) -> BuildRequest {
    BuildRequest {
        tenant_id: cv.row.tenant_id.clone(),
        function_id: cv.row.function_id.clone(),
        version: cv.row.version,
        spec: Some(cv.pinned_spec()),
        layers: cv.artifact.layers.clone(),
        resources: Some(Resources {
            vcpus: cv.artifact.vcpus,
            memory_mib: cv.artifact.memory_mib,
        }),
        network: cv.artifact.network,
    }
}

fn decode_spec(raw: &[u8]) -> anyhow::Result<FunctionSpec> {
    if raw.is_empty() {
        return Ok(FunctionSpec::default());
    }
    serde_json::from_slice(raw).map_err(|e| anyhow::anyhow!("stored spec: {e}"))
}

fn function_resources(f: &FunctionRow) -> Resources {
    Resources {
        vcpus: u32::try_from(f.vcpus.max(0)).unwrap_or(1),
        memory_mib: u32::try_from(f.memory_mib.max(0)).unwrap_or(128),
    }
}

fn valid_name(name: &str) -> std::result::Result<String, Status> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return Err(Status::invalid_argument("name is required"));
    }
    if trimmed.len() > MAX_NAME_LEN {
        return Err(Status::invalid_argument(format!(
            "name is longer than {MAX_NAME_LEN} bytes"
        )));
    }
    Ok(trimmed.to_string())
}

fn valid_concurrency(n: i32) -> std::result::Result<i32, Status> {
    if n < 0 {
        return Err(Status::invalid_argument(
            "max_concurrency must not be negative",
        ));
    }
    Ok(n)
}

fn valid_network(n: i32) -> std::result::Result<i32, Status> {
    if n == Network::Unspecified as i32 {
        return Ok(Network::None as i32);
    }
    if Network::try_from(n).is_err() {
        return Err(Status::invalid_argument(format!(
            "network {n} is not a network"
        )));
    }
    Ok(n)
}

fn map_not_found(err: DatastoreError, msg: &str) -> Status {
    match err {
        DatastoreError::NotFound => Status::not_found(msg),
        other => Status::internal(other.to_string()),
    }
}

fn map_store_error(err: DatastoreError, conflict_msg: &str) -> Status {
    match err {
        DatastoreError::AlreadyExists => Status::already_exists(conflict_msg),
        DatastoreError::NotFound => Status::not_found("not found"),
        other => Status::internal(other.to_string()),
    }
}

fn layer_key(tenant: &str, sum: &str) -> String {
    format!("{tenant}/layers/{sum}.tar")
}

fn source_layers(spec: &FunctionSpec) -> Vec<ProtoLayer> {
    let Some(src) = &spec.source else {
        return Vec::new();
    };
    let Some(layer) = &src.layer else {
        return Vec::new();
    };
    vec![ProtoLayer {
        key: layer.key.clone(),
        sha256: layer.sha256.clone(),
    }]
}

fn validate_source_files(files: &[SourceFile]) -> std::result::Result<(), String> {
    if files.is_empty() {
        return Err("files is required".to_string());
    }
    if files.len() > MAX_SOURCE_FILES {
        return Err(format!("files has more than {MAX_SOURCE_FILES} entries"));
    }
    let mut total = 0usize;
    let mut seen = HashSet::with_capacity(files.len());
    for f in files {
        let p = &f.path;
        if p.is_empty() {
            return Err("files: path is required".to_string());
        }
        if p.len() > MAX_SOURCE_PATH_LEN {
            return Err(format!(
                "files: path {p:?} is longer than {MAX_SOURCE_PATH_LEN} bytes"
            ));
        }
        if p.contains('\0') {
            return Err(format!("files: path {p:?} holds a NUL"));
        }
        if p.starts_with('/')
            || p == "."
            || p == ".."
            || p.starts_with("../")
            || p.contains("/../")
            || p.contains("//")
        {
            return Err(format!(
                "files: path {p:?} must be relative and clean, such as handler.py"
            ));
        }
        if !seen.insert(p.clone()) {
            return Err(format!("files: path {p:?} appears twice"));
        }
        total += f.content.len();
    }
    if total > MAX_SOURCE_BYTES {
        return Err(format!("files hold more than {MAX_SOURCE_BYTES} bytes"));
    }
    Ok(())
}

async fn pack_source(files: &[SourceFile]) -> anyhow::Result<(Vec<u8>, String)> {
    let mut sorted = files.to_vec();
    sorted.sort_by(|a, b| a.path.cmp(&b.path));
    let mut builder = tokio_tar::Builder::new(Vec::new());
    {
        let mut hdr = tokio_tar::Header::new_gnu();
        hdr.set_entry_type(tokio_tar::EntryType::Directory);
        hdr.set_mode(0o755);
        hdr.set_mtime(0);
        hdr.set_size(0);
        hdr.set_cksum();
        builder
            .append_data(&mut hdr, SOURCE_ROOT, tokio::io::empty())
            .await?;
    }
    let mut dirs = HashSet::new();
    for f in &sorted {
        if let Some(parent) = std::path::Path::new(&f.path).parent() {
            let parent_str = parent.to_string_lossy();
            if !parent_str.is_empty() && parent_str != "." && dirs.insert(parent_str.to_string()) {
                let mut hdr = tokio_tar::Header::new_gnu();
                hdr.set_entry_type(tokio_tar::EntryType::Directory);
                hdr.set_mode(0o755);
                hdr.set_mtime(0);
                hdr.set_size(0);
                hdr.set_cksum();
                builder
                    .append_data(
                        &mut hdr,
                        format!("{SOURCE_ROOT}{parent_str}/"),
                        tokio::io::empty(),
                    )
                    .await?;
            }
        }
        let mut hdr = tokio_tar::Header::new_gnu();
        hdr.set_entry_type(tokio_tar::EntryType::Regular);
        hdr.set_mode(0o644);
        hdr.set_mtime(0);
        hdr.set_size(u64::try_from(f.content.len()).unwrap_or(0));
        hdr.set_cksum();
        builder
            .append_data(
                &mut hdr,
                format!("{SOURCE_ROOT}{}", f.path),
                f.content.as_slice(),
            )
            .await?;
    }
    let archive = builder.into_inner().await?;
    let mut hasher = Sha256::new();
    hasher.update(&archive);
    let sum = hex::encode(hasher.finalize());
    Ok((archive, sum))
}

fn last_by_id(invs: Vec<Invocation>) -> Vec<Invocation> {
    let mut last = HashMap::with_capacity(invs.len());
    for (idx, inv) in invs.iter().enumerate() {
        last.insert(inv.id.clone(), idx);
    }
    if last.len() == invs.len() {
        return invs;
    }
    invs.into_iter()
        .enumerate()
        .filter(|(idx, inv)| last.get(&inv.id) == Some(idx))
        .map(|(_, inv)| inv)
        .collect()
}

fn proto_to_invocation_row(inv: &Invocation) -> Option<InvocationRow> {
    let status_proto = InvocationStatus::try_from(inv.status).ok()?;
    let status = invocation_status_row(status_proto)?;
    let start_kind = StartKind::try_from(inv.start_kind)
        .ok()
        .and_then(start_kind_row);
    let stats = inv.stats.unwrap_or_default();
    let error = inv
        .error
        .as_ref()
        .and_then(|fe| serde_json::to_vec(fe).ok());
    let created_at = Utc
        .timestamp_millis_opt(inv.created_at)
        .single()
        .unwrap_or_else(Utc::now);
    let started_at = null_millis(inv.started_at);
    let ended_at = null_millis(inv.ended_at);
    let created_by_user_id = if inv.created_by_user_id.is_empty() {
        None
    } else {
        Some(inv.created_by_user_id.clone())
    };
    Some(InvocationRow {
        id: inv.id.clone(),
        tenant_id: inv.tenant_id.clone(),
        function_id: inv.function_id.clone(),
        version: inv.version,
        status,
        start_kind,
        acquire_us: stats.acquire_us,
        run_us: stats.run_us,
        total_us: stats.total_us,
        error,
        platform_error: inv.platform_error.clone(),
        input_bytes: inv.input_bytes,
        output_bytes: inv.output_bytes,
        instance_id: inv.instance_id.clone(),
        idempotency_key: inv.idempotency_key.clone(),
        host: inv.host.clone(),
        attempts: inv.attempts,
        r#async: inv.r#async,
        created_by_user_id,
        created_at,
        started_at,
        ended_at,
    })
}

fn function_proto(
    f: &FunctionRow,
    current: Option<&FunctionVersionRow>,
    versions: &[FunctionVersionRow],
) -> Function {
    Function {
        tenant_id: f.tenant_id.clone(),
        id: f.id.clone(),
        name: f.name.clone(),
        description: f.description.clone(),
        created_at: f.created_at.timestamp_millis(),
        updated_at: f.updated_at.timestamp_millis(),
        created_by_user_id: f.created_by_user_id.clone().unwrap_or_default(),
        updated_by_user_id: f.updated_by_user_id.clone().unwrap_or_default(),
        timeout_ms: f.timeout_ms,
        max_concurrency: f.max_concurrency,
        resources: Some(function_resources(f)),
        retries: f.retries,
        network: f.network,
        current_version: current.map(version_proto),
        versions: versions.iter().map(version_proto).collect(),
    }
}

fn version_proto(v: &FunctionVersionRow) -> FunctionVersion {
    let spec = decode_spec(&v.spec).ok();
    let status = match v.status {
        FunctionVersionStatus::Building => ProtoVersionStatus::Building as i32,
        FunctionVersionStatus::Ready => ProtoVersionStatus::Ready as i32,
        FunctionVersionStatus::Failed => ProtoVersionStatus::Failed as i32,
    };
    FunctionVersion {
        id: v.id.clone(),
        version: v.version,
        created_at: v.created_at.timestamp_millis(),
        spec,
        status,
        status_message: v.status_message.clone(),
        image_digest: v.image_digest.clone(),
        build_started_at: v.build_started_at.map_or(0, |t| t.timestamp_millis()),
        build_ended_at: v.build_ended_at.map_or(0, |t| t.timestamp_millis()),
        rootfs_bytes: v.rootfs_bytes,
        build_log: v.build_log.clone(),
        created_by_user_id: v.created_by_user_id.clone().unwrap_or_default(),
    }
}

fn invocation_proto(i: &InvocationRow) -> Invocation {
    let status = match i.status {
        InvocationStatusRow::Pending => InvocationStatus::Pending as i32,
        InvocationStatusRow::Starting => InvocationStatus::Starting as i32,
        InvocationStatusRow::Running => InvocationStatus::Running as i32,
        InvocationStatusRow::Succeeded => InvocationStatus::Succeeded as i32,
        InvocationStatusRow::Failed => InvocationStatus::Failed as i32,
        InvocationStatusRow::Errored => InvocationStatus::Errored as i32,
        InvocationStatusRow::Canceled => InvocationStatus::Canceled as i32,
        InvocationStatusRow::Rejected => InvocationStatus::Rejected as i32,
    };
    let start_kind = match i.start_kind {
        Some(StartKindRow::ColdBoot) => StartKind::ColdBoot as i32,
        Some(StartKindRow::SnapshotRestore) => StartKind::SnapshotRestore as i32,
        Some(StartKindRow::Warm) => StartKind::Warm as i32,
        None => StartKind::Unspecified as i32,
    };
    let stats = if i.acquire_us != 0 || i.run_us != 0 || i.total_us != 0 {
        Some(InvocationStats {
            start_kind,
            acquire_us: i.acquire_us,
            run_us: i.run_us,
            total_us: i.total_us,
        })
    } else {
        None
    };
    let error = i
        .error
        .as_deref()
        .and_then(|raw| serde_json::from_slice::<FunctionError>(raw).ok());
    Invocation {
        tenant_id: i.tenant_id.clone(),
        id: i.id.clone(),
        function_id: i.function_id.clone(),
        version: i.version,
        status,
        start_kind,
        created_at: i.created_at.timestamp_millis(),
        started_at: i.started_at.map_or(0, |t| t.timestamp_millis()),
        ended_at: i.ended_at.map_or(0, |t| t.timestamp_millis()),
        stats,
        error,
        platform_error: i.platform_error.clone(),
        input_bytes: i.input_bytes,
        output_bytes: i.output_bytes,
        instance_id: i.instance_id.clone(),
        idempotency_key: i.idempotency_key.clone(),
        host: i.host.clone(),
        created_by_user_id: i.created_by_user_id.clone().unwrap_or_default(),
        attempts: i.attempts,
        r#async: i.r#async,
    }
}

const fn invocation_status_row(s: InvocationStatus) -> Option<InvocationStatusRow> {
    match s {
        InvocationStatus::Pending => Some(InvocationStatusRow::Pending),
        InvocationStatus::Starting => Some(InvocationStatusRow::Starting),
        InvocationStatus::Running => Some(InvocationStatusRow::Running),
        InvocationStatus::Succeeded => Some(InvocationStatusRow::Succeeded),
        InvocationStatus::Failed => Some(InvocationStatusRow::Failed),
        InvocationStatus::Errored => Some(InvocationStatusRow::Errored),
        InvocationStatus::Canceled => Some(InvocationStatusRow::Canceled),
        InvocationStatus::Rejected => Some(InvocationStatusRow::Rejected),
        InvocationStatus::Unspecified => None,
    }
}

const fn start_kind_row(k: StartKind) -> Option<StartKindRow> {
    match k {
        StartKind::ColdBoot => Some(StartKindRow::ColdBoot),
        StartKind::SnapshotRestore => Some(StartKindRow::SnapshotRestore),
        StartKind::Warm => Some(StartKindRow::Warm),
        StartKind::Unspecified => None,
    }
}

fn null_millis(ms: i64) -> Option<DateTime<Utc>> {
    if ms <= 0 {
        None
    } else {
        Utc.timestamp_millis_opt(ms).single()
    }
}

fn event_type(status: i32) -> String {
    match InvocationStatus::try_from(status).unwrap_or(InvocationStatus::Unspecified) {
        InvocationStatus::Pending => "pending".to_string(),
        InvocationStatus::Starting => "starting".to_string(),
        InvocationStatus::Running => "running".to_string(),
        InvocationStatus::Succeeded => "succeeded".to_string(),
        InvocationStatus::Failed => "failed".to_string(),
        InvocationStatus::Errored => "errored".to_string(),
        InvocationStatus::Canceled => "canceled".to_string(),
        InvocationStatus::Rejected => "rejected".to_string(),
        InvocationStatus::Unspecified => "unspecified".to_string(),
    }
}

struct Page {
    limit: i32,
    offset: i32,
}

impl Page {
    fn response(&self, returned: usize, total: i64) -> PaginationResponse {
        let total_i32 = i32::try_from(total.clamp(0, i64::from(i32::MAX))).unwrap_or(i32::MAX);
        let previous_cursor = if self.offset > 0 {
            Some(encode_cursor((self.offset - self.limit).max(0)))
        } else {
            None
        };
        let end = i64::from(self.offset) + i64::try_from(returned).unwrap_or(0);
        let next_cursor = if end < total && self.limit != ALL_ROWS {
            Some(encode_cursor(i32::try_from(end).unwrap_or(i32::MAX)))
        } else {
            None
        };
        PaginationResponse {
            total: total_i32,
            next_cursor,
            previous_cursor,
        }
    }
}

fn page_for(req: Option<&PaginationRequest>) -> std::result::Result<Page, Status> {
    let Some(req) = req else {
        return Ok(Page {
            limit: ALL_ROWS,
            offset: 0,
        });
    };
    let mut size = req.page_size;
    if size <= 0 {
        size = DEFAULT_PAGE_SIZE;
    }
    size = size.min(MAX_PAGE_SIZE);
    let offset = if let Some(cur) = &req.cursor {
        decode_cursor(cur)
            .map_err(|()| Status::invalid_argument("pagination.cursor is not valid"))?
    } else {
        0
    };
    Ok(Page {
        limit: size,
        offset,
    })
}

fn encode_cursor(offset: i32) -> String {
    URL_SAFE_NO_PAD.encode(offset.to_string().as_bytes())
}

fn decode_cursor(cursor: &str) -> std::result::Result<i32, ()> {
    let raw = URL_SAFE_NO_PAD.decode(cursor).map_err(|_| ())?;
    let s = std::str::from_utf8(&raw).map_err(|_| ())?;
    let n = s.parse::<i32>().map_err(|_| ())?;
    if n < 0 {
        return Err(());
    }
    Ok(n)
}

fn metrics_window(
    since_ms: i64,
    until_ms: i64,
) -> std::result::Result<(DateTime<Utc>, DateTime<Utc>), Status> {
    if since_ms <= 0 {
        return Err(Status::invalid_argument("since_ms is required"));
    }
    let since = Utc
        .timestamp_millis_opt(since_ms)
        .single()
        .ok_or_else(|| Status::invalid_argument("invalid since_ms"))?;
    let until = if until_ms > 0 {
        Utc.timestamp_millis_opt(until_ms)
            .single()
            .ok_or_else(|| Status::invalid_argument("invalid until_ms"))?
    } else {
        Utc::now()
    };
    if until <= since {
        return Err(Status::invalid_argument("until_ms must be after since_ms"));
    }
    if (until - since) > chrono::Duration::days(90) {
        return Err(Status::invalid_argument("window exceeds 90 days"));
    }
    Ok((since, until))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use alchemy_driver::mock::MockDriver;
    use alchemy_host::{Config as HostConfig, Host as HostDaemon};
    use alchemy_proto::functions::v1::{Contract, CreateFunctionRequest, JsonSchemaContract};

    #[test]
    fn test_config_validate() {
        let cases = [
            (Duration::from_secs(1), Duration::from_secs(300), true),
            (Duration::from_secs(60), Duration::from_secs(60), true),
            (Duration::from_secs(3600), Duration::from_secs(3600), true),
            (Duration::ZERO, Duration::from_secs(60), false),
            (Duration::from_secs(60), Duration::from_secs(1), false),
            (Duration::from_secs(1), Duration::from_secs(7200), false),
            (Duration::from_secs(7200), Duration::from_secs(7200), false),
        ];
        for (base, max, want_ok) in cases {
            let cfg = Config {
                retry_backoff: base,
                retry_backoff_max: max,
                ..Config::default()
            };
            assert_eq!(cfg.validate().is_ok(), want_ok);
        }
    }

    #[test]
    fn test_prefers_async() {
        let cases: &[(&[&str], bool)] = &[
            (&[], false),
            (&["respond-async"], true),
            (&["Respond-Async"], true),
            (&["return=minimal, respond-async"], true),
            (&["respond-async; foo=bar, wait=10"], true),
            (&["return=minimal", "respond-async"], true),
            (&["wait=10"], false),
            (&["respond-asynchronously"], false),
        ];
        for (values, want) in cases {
            let mut h = HeaderMap::new();
            for v in *values {
                h.append("Prefer", header::HeaderValue::from_str(v).unwrap());
            }
            assert_eq!(prefers_async(&h), *want);
        }
    }

    #[test]
    fn test_valid_retries() {
        for n in [0, 3, MAX_RETRIES] {
            assert_eq!(valid_retries(n).unwrap(), n);
        }
        for n in [-1, MAX_RETRIES + 1] {
            assert_eq!(valid_retries(n).unwrap_err().code(), Code::InvalidArgument);
        }
    }

    #[test]
    fn test_queue_max_age_outlasts_every_call() {
        for (inv_max, async_max) in [
            (Duration::from_secs(3600), Duration::from_secs(86400)),
            (Duration::from_secs(172_800), Duration::from_secs(3600)),
        ] {
            let cfg = Config {
                invoke_max_deadline: inv_max,
                async_max_age: async_max,
                ..Config::default()
            };
            let got = queue_max_age(&cfg);
            assert!(got > inv_max && got > async_max);
        }
    }

    #[test]
    fn test_attempt_ended_and_never_ran() {
        let inv = |status: InvocationStatus, attempts: i32, ended_at: i64, host: &str| Invocation {
            status: status as i32,
            attempts,
            ended_at,
            host: host.to_string(),
            ..Default::default()
        };
        assert!(!attempt_ended(&inv(InvocationStatus::Running, 1, 0, ""), 1));
        assert!(attempt_ended(
            &inv(InvocationStatus::Succeeded, 1, 1, ""),
            1
        ));
        assert!(attempt_ended(&inv(InvocationStatus::Running, 3, 0, ""), 2));
        assert!(!attempt_ended(&inv(InvocationStatus::Running, 3, 0, ""), 3));
        assert!(attempt_ended(&inv(InvocationStatus::Pending, 3, 0, ""), 3));
        assert!(!attempt_ended(&inv(InvocationStatus::Pending, 0, 0, ""), 1));

        assert!(never_ran(&inv(InvocationStatus::Errored, 0, 0, "")));
        assert!(never_ran(&inv(InvocationStatus::Canceled, 0, 0, "")));
        assert!(!never_ran(&inv(InvocationStatus::Errored, 0, 0, "host-a")));
        assert!(!never_ran(&inv(
            InvocationStatus::Errored,
            0,
            0,
            QUEUED_HOST
        )));
        assert!(!never_ran(&inv(InvocationStatus::Pending, 0, 0, "")));
        assert!(!never_ran(&inv(InvocationStatus::Failed, 0, 0, "host-a")));
    }

    #[test]
    fn test_host_code_and_platform_error() {
        assert_eq!(host_code("resource_exhausted"), Code::ResourceExhausted);
        assert_eq!(host_code("invalid_argument"), Code::InvalidArgument);
        assert_eq!(host_code("unavailable"), Code::Unavailable);
        assert_eq!(host_code("not_found"), Code::NotFound);
        assert_eq!(host_code("failed_precondition"), Code::FailedPrecondition);
        assert_eq!(host_code("aborted"), Code::Aborted);
        assert_eq!(host_code("internal"), Code::Internal);
        assert_eq!(host_code("something new"), Code::Internal);

        assert_eq!(
            platform_error(false, true, "no result").code(),
            Code::DeadlineExceeded
        );
        assert_eq!(
            platform_error(true, false, "no result").code(),
            Code::Cancelled
        );
        assert_eq!(
            platform_error(false, false, "no result").code(),
            Code::Unavailable
        );
    }

    #[test]
    fn test_tracker_lifecycle_and_settle() {
        let tr = InvocationTracker::new();
        tr.put(Invocation {
            id: "a".to_string(),
            status: InvocationStatus::Pending as i32,
            ..Default::default()
        });
        let mut got = tr
            .update("a", |inv| inv.status = InvocationStatus::Running as i32)
            .unwrap();
        assert_eq!(got.status, InvocationStatus::Running as i32);
        got.status = InvocationStatus::Failed as i32;
        assert_eq!(
            tr.get("a").unwrap().status,
            InvocationStatus::Running as i32
        );

        tr.update("a", |inv| inv.status = InvocationStatus::Succeeded as i32)
            .unwrap();
        assert!(!tr.is_active("a"));
        assert!(tr.get("a").is_some());
        assert!(tr.update("a", |_| panic!("updated ended")).is_none());

        tr.forget(Instant::now());
        assert!(tr.get("a").is_some());
        tr.forget(Instant::now() + RECENT_FOR + Duration::from_secs(1));
        assert!(tr.get("a").is_none());

        tr.put(Invocation {
            id: "b".to_string(),
            status: InvocationStatus::Pending as i32,
            ..Default::default()
        });
        let settled = tr.settle("b").unwrap();
        assert_eq!(settled.status, InvocationStatus::Pending as i32);
        assert!(!tr.is_active("b"));
        assert!(tr.get("b").is_some());
        assert!(tr.settle("b").is_none());
    }

    #[test]
    fn test_ui_config_and_spa_handler() {
        let mut env_map = HashMap::new();
        env_map.insert(
            "GALAXY_ALCHEMY_URL".to_string(),
            "https://alchemy.example.com/".to_string(),
        );
        env_map.insert(
            "GALAXY_FILAMENT_URL".to_string(),
            "https://galaxy.example.com/ingest".to_string(),
        );
        let urls =
            ui::product_urls_from_env(|k| env_map.get(k).cloned().unwrap_or_default()).unwrap();
        assert_eq!(urls.get("alchemy").unwrap(), "https://alchemy.example.com");
        assert_eq!(
            urls.get("filament").unwrap(),
            "https://galaxy.example.com/ingest"
        );

        for invalid in [
            "alchemy.example.com",
            "/functions",
            "ftp://alchemy.example.com",
            "javascript:alert(1)",
            "https://alchemy.example.com?x=1",
            "https://alchemy.example.com#x",
            "https://user@alchemy.example.com",
            "https://",
        ] {
            let err = ui::product_urls_from_env(|k| {
                if k == "GALAXY_ALCHEMY_URL" {
                    invalid.to_string()
                } else {
                    String::new()
                }
            })
            .unwrap_err();
            assert!(err.starts_with("GALAXY_ALCHEMY_URL: "));
        }

        let mut files = HashMap::new();
        files.insert(
            "index.html".to_string(),
            b"<!doctype html><head></head>app".to_vec(),
        );
        files.insert("favicon.svg".to_string(), b"<svg/>".to_vec());
        files.insert(
            "assets/index-abc.js".to_string(),
            b"console.log(1)".to_vec(),
        );
        let spa = ui::SpaHandler::new(files, &ui::Config { product_urls: urls }).unwrap();

        let root_resp = spa.serve_path("/");
        assert_eq!(root_resp.status(), StatusCode::OK);
        assert_eq!(
            root_resp.headers().get(header::CACHE_CONTROL).unwrap(),
            "no-cache"
        );

        let asset_resp = spa.serve_path("/assets/index-abc.js");
        assert_eq!(asset_resp.status(), StatusCode::OK);
        assert_eq!(
            asset_resp.headers().get(header::CACHE_CONTROL).unwrap(),
            "public, max-age=31536000, immutable"
        );

        let missing_asset = spa.serve_path("/assets/index-old.js");
        assert_eq!(missing_asset.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn test_end_to_end_server_and_host_invocation() {
        let store = Store::in_memory();
        let bus = Bus::in_memory();
        let logs = Bucket::in_memory();
        let artifacts = Bucket::in_memory();

        let driver = Arc::new(MockDriver::new());
        let host_cfg = HostConfig {
            name: "host-1".to_string(),
            ..HostConfig::default()
        };
        let host = HostDaemon::new(
            host_cfg,
            driver,
            bus.clone(),
            Some(logs.clone()),
            Some(artifacts.clone()),
        );
        let (host_stop_tx, host_stop_rx) = watch::channel(false);
        let host_clone = host.clone();
        tokio::spawn(async move {
            let _ = host_clone.run(host_stop_rx).await;
        });

        let srv_cfg = Config {
            name: "server-1".to_string(),
            ..Config::default()
        };
        let svc = Service::new(
            srv_cfg,
            store,
            bus,
            Some(Arc::new(logs)),
            Some(Arc::new(artifacts)),
            None,
        )
        .await
        .unwrap();

        // Wait briefly for initial heartbeat from host-1 to reach server-1
        tokio::time::sleep(Duration::from_millis(50)).await;

        let create_resp = svc
            .create_function(Request::new(CreateFunctionRequest {
                name: "echo-fn".to_string(),
                description: "echo test".to_string(),
                spec: Some(FunctionSpec {
                    image: "ghcr.io/galaxy-io/alchemy/runtime/python:3.13".to_string(),
                    protocol: InvocationProtocol::Exec as i32,
                    contract: Some(Contract {
                        kind: Some(contract::Kind::JsonSchema(
                            serde_json::from_str::<JsonSchemaContract>(
                                "{\"input\":{\"type\":\"object\"},\"output\":{\"type\":\"object\"}}",
                            )
                            .unwrap(),
                        )),
                    }),
                    ..Default::default()
                }),
                timeout_ms: 5000,
                max_concurrency: 4,
                resources: None,
                retries: Some(1),
                secret_values: HashMap::new(),
                network: Network::None as i32,
            }))
            .await
            .unwrap()
            .into_inner();

        let fn_id = create_resp.function.unwrap().id;

        // Wait for background build to complete on host-1
        for _ in 0..40 {
            let ver = svc
                .get_function_version(Request::new(GetFunctionVersionRequest {
                    function_id: fn_id.clone(),
                    version: 1,
                }))
                .await
                .unwrap()
                .into_inner()
                .version
                .unwrap();
            if ver.status == ProtoVersionStatus::Ready as i32 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }

        let inv_resp = svc
            .invoke(Request::new(InvokeRequest {
                function_id: fn_id.clone(),
                version: 1,
                input: b"{\"hello\":\"alchemy\"}".to_vec(),
                idempotency_key: "key-1".to_string(),
                retries: None,
            }))
            .await
            .unwrap()
            .into_inner();

        assert_eq!(inv_resp.version, 1);
        assert_eq!(
            inv_resp.result,
            Some(invoke_response::Result::Output(
                b"{\"hello\":\"alchemy\"}".to_vec()
            ))
        );

        svc.close().await;
        let _ = host_stop_tx.send(true);
    }
}
