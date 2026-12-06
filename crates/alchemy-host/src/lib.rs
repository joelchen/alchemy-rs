//! Package `alchemy-host` is the per-machine host process: it builds artifacts, manages the
//! warm and prewarmed microVM pool, enforces memory budgets and version eviction, and serves
//! invocations over the NATS bus.
#![allow(clippy::result_large_err)]

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use alchemy_artifact::{Bucket, LAYER_DIGEST_METADATA, compiled_key};
use alchemy_bus::{
    Bus, DESCRIBE_SUBJECT, HOST_SECRETS_INVALIDATE_SUBJECT, INSTANCES_SUBJECT,
    INVOCATIONS_HOST_SUBJECT, InvokeQueue, Pulled, SERVER_SECRETS_SUBJECT, attempt_log_subject,
    heartbeat_subject, host_build_subject, host_compile_subject, invocation_subject,
};
use alchemy_contract::{Contract, Input as CheckedInput};
use alchemy_driver::{
    Artifact as DriverArtifact, Driver, Instance as DriverInstance, Layer as DriverLayer,
};
use alchemy_logs::{Writer as LogWriter, attempt_key, write_output};
use alchemy_proto::functions::v1::{
    Contract as ProtoContract, ContractViolation, FunctionError, FunctionErrorKind,
    Host as ProtoHost, Instance as ProtoInstance, InstanceStatus, Invocation, InvocationProtocol,
    InvocationStats, InvocationStatus, Network, Resources, StartKind,
};
use alchemy_proto::host::v1::{
    Artifact as ProtoArtifact, ArtifactState, BuildRequest, BuildResponse, CompileRequest,
    CompileResponse, DescribeResponse, Error as HostError, FunctionConfig, FunctionRunning,
    Heartbeat, InvocationEvent, InvocationRecords, InvokeRequest, InvokeResponse, InvokeResult,
    Layer as ProtoLayer, ListInstancesResponse, SecretsInvalidate, SecretsRequest, SecretsResponse,
    build_response, compile_response, invoke_response,
};
use alchemy_proto::supervisor::v1::{
    Failure, FailureKind, InvokeRequest as SupInvokeRequest, Protocol as SupProtocol, invoke_result,
};
use chrono::{TimeZone, Utc};
use parking_lot::Mutex;
use prost::Message;
use rand::Rng;
use sha2::{Digest, Sha256};
use tokio::sync::{RwLock, Semaphore, watch};

pub const SUPERVISOR_GRACE: Duration = Duration::from_secs(5);
pub const RELEASE_TIMEOUT: Duration = Duration::from_secs(30);
pub const COMPILE_LOG_BYTES: usize = 64 << 10;
pub const RECORD_FLUSH_INTERVAL: Duration = Duration::from_millis(100);
pub const RECORD_BATCH_SIZE: usize = 500;
pub const RECORD_BACKLOG: usize = 100_000;
pub const RETRY_BACKOFF_FACTOR: i64 = 5;

#[derive(Clone, Debug)]
pub struct Config {
    pub name: String,
    pub max_concurrency: usize,
    pub memory_mib: i64,
    pub warm_ttl: Duration,
    pub prewarm: usize,
    pub kept_versions: usize,
    pub version_idle_ttl: Duration,
    pub secrets_refresh: Duration,
    pub build_timeout: Duration,
    pub heartbeat_interval: Duration,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            name: "localhost".to_string(),
            max_concurrency: 8,
            memory_mib: 0,
            warm_ttl: Duration::from_secs(5 * 60),
            prewarm: 0,
            kept_versions: 2,
            version_idle_ttl: Duration::from_secs(24 * 3600),
            secrets_refresh: Duration::from_secs(5 * 60),
            build_timeout: Duration::from_secs(5 * 60),
            heartbeat_interval: Duration::from_secs(2),
        }
    }
}

/// Converts a built `DriverArtifact` into its wire `ProtoArtifact` and assigns its content-addressed ID.
#[must_use]
pub fn to_proto(req: &BuildRequest, a: &DriverArtifact) -> ProtoArtifact {
    let spec = req.spec.as_ref();
    let mut p = ProtoArtifact {
        id: String::new(),
        tenant_id: req.tenant_id.clone(),
        function_id: req.function_id.clone(),
        version: req.version,
        image: a.image.clone(),
        digest: a.digest.clone(),
        rootfs_bytes: a.rootfs_bytes,
        argv: a.argv.clone(),
        env: a.env.clone(),
        working_dir: a.working_dir.clone(),
        protocol: protocol_proto(a.protocol) as i32,
        vcpus: a.vcpus,
        memory_mib: a.memory_mib,
        layers: req.layers.clone(),
        contract: spec.and_then(|s| s.contract.clone()),
        secrets: spec.map(|s| s.secrets.clone()).unwrap_or_default(),
        network: req.network,
    };
    p.id = alchemy_artifact::id(&p);
    p
}

/// Converts a wire `ProtoArtifact` into a `DriverArtifact`.
#[must_use]
pub fn from_proto(p: &ProtoArtifact) -> DriverArtifact {
    let proto_enum =
        InvocationProtocol::try_from(p.protocol).unwrap_or(InvocationProtocol::Unspecified);
    DriverArtifact {
        id: p.id.clone(),
        image: p.image.clone(),
        digest: p.digest.clone(),
        layers: p.layers.iter().map(|l| l.sha256.clone()).collect(),
        rootfs_bytes: p.rootfs_bytes,
        argv: p.argv.clone(),
        env: p.env.clone(),
        working_dir: p.working_dir.clone(),
        protocol: alchemy_driver::supervisor_protocol(proto_enum),
        vcpus: p.vcpus,
        memory_mib: p.memory_mib,
        egress: p.network == Network::Egress as i32,
    }
}

const fn protocol_proto(p: SupProtocol) -> InvocationProtocol {
    match p {
        SupProtocol::Exec => InvocationProtocol::Exec,
        SupProtocol::RuntimeApi => InvocationProtocol::RuntimeApi,
        SupProtocol::Unspecified => InvocationProtocol::Unspecified,
    }
}

/// Caches compiled contracts keyed by SHA-256 of their deterministic protobuf encoding.
#[derive(Default)]
struct ContractCache {
    compiled: Mutex<HashMap<[u8; 32], Arc<dyn Contract>>>,
}

impl ContractCache {
    fn get(&self, c: Option<&ProtoContract>) -> alchemy_contract::Result<Arc<dyn Contract>> {
        let Some(c) = c else {
            return alchemy_contract::compile(None);
        };
        let key: [u8; 32] = Sha256::digest(c.encode_to_vec()).into();
        if let Some(existing) = self.compiled.lock().get(&key).cloned() {
            return Ok(existing);
        }
        let compiled = alchemy_contract::compile(Some(c))?;
        self.compiled.lock().insert(key, Arc::clone(&compiled));
        Ok(compiled)
    }
}

#[derive(Clone)]
struct CachedSecret {
    value: String,
    at: Instant,
}

#[derive(Default)]
struct SecretCache {
    values: Mutex<HashMap<String, CachedSecret>>,
}

struct LiveInstance {
    key: String,
    id: Mutex<String>,
    artifact: ProtoArtifact,
    status: Mutex<InstanceStatus>,
    start_kind: Mutex<StartKind>,
    started_at_ms: i64,
    inv_id: Mutex<String>,
    used_at: Mutex<Instant>,
    instance: Mutex<Option<Arc<dyn DriverInstance>>>,
}

impl LiveInstance {
    fn new_booting(artifact: ProtoArtifact) -> Arc<Self> {
        let rand_id: u32 = rand::thread_rng().r#gen();
        let key = format!("booting-{rand_id:08x}");
        Arc::new(Self {
            key: key.clone(),
            id: Mutex::new(key),
            artifact,
            status: Mutex::new(InstanceStatus::Booting),
            start_kind: Mutex::new(StartKind::Unspecified),
            started_at_ms: Utc::now().timestamp_millis(),
            inv_id: Mutex::new(String::new()),
            used_at: Mutex::new(Instant::now()),
            instance: Mutex::new(None),
        })
    }

    fn ready(&self, inst: Arc<dyn DriverInstance>, kind: StartKind, invocation_id: &str) {
        *self.id.lock() = inst.id().to_string();
        *self.instance.lock() = Some(inst);
        *self.start_kind.lock() = kind;
        *self.inv_id.lock() = invocation_id.to_string();
        *self.status.lock() = InstanceStatus::Busy;
    }

    fn idle(&self, now: Instant) {
        *self.status.lock() = InstanceStatus::Ready;
        self.inv_id.lock().clear();
        *self.used_at.lock() = now;
    }

    fn releasing(&self) {
        *self.status.lock() = InstanceStatus::Releasing;
    }

    fn to_proto(&self, host_name: &str) -> ProtoInstance {
        ProtoInstance {
            id: self.id.lock().clone(),
            tenant_id: self.artifact.tenant_id.clone(),
            function_id: self.artifact.function_id.clone(),
            version: self.artifact.version,
            artifact_id: self.artifact.id.clone(),
            status: *self.status.lock() as i32,
            start_kind: *self.start_kind.lock() as i32,
            started_at: self.started_at_ms,
            invocation_id: self.inv_id.lock().clone(),
            vcpus: self.artifact.vcpus,
            memory_mib: self.artifact.memory_mib,
            host: host_name.to_string(),
        }
    }
}

#[derive(Default)]
struct HostState {
    artifacts: HashMap<String, ProtoArtifact>,
    used: HashMap<String, Instant>,
    instances: HashMap<String, Arc<LiveInstance>>,
    warm: HashMap<String, Vec<Arc<LiveInstance>>>,
    draining: bool,
}

#[derive(Clone)]
pub struct Host {
    pub cfg: Config,
    pub driver: Arc<dyn Driver>,
    pub bus: Bus,
    pub logs: Option<Bucket>,
    pub layers: Option<Bucket>,
    started_at_ms: i64,
    slots: Arc<Semaphore>,
    contracts: Arc<ContractCache>,
    secrets: Arc<SecretCache>,
    compiling: Arc<Mutex<HashMap<String, usize>>>,
    running: Arc<Mutex<HashMap<(String, String), i32>>>,
    records: Arc<Mutex<Vec<Invocation>>>,
    state: Arc<Mutex<HostState>>,
    drives_lock: Arc<RwLock<()>>,
}

impl Host {
    #[must_use]
    pub fn new(
        cfg: Config,
        driver: Arc<dyn Driver>,
        bus: Bus,
        logs: Option<Bucket>,
        layers: Option<Bucket>,
    ) -> Self {
        let max_c = cfg.max_concurrency.max(1);
        Self {
            cfg,
            driver,
            bus,
            logs,
            layers,
            started_at_ms: Utc::now().timestamp_millis(),
            slots: Arc::new(Semaphore::new(max_c)),
            contracts: Arc::new(ContractCache::default()),
            secrets: Arc::new(SecretCache::default()),
            compiling: Arc::new(Mutex::new(HashMap::new())),
            running: Arc::new(Mutex::new(HashMap::new())),
            records: Arc::new(Mutex::new(Vec::new())),
            state: Arc::new(Mutex::new(HostState::default())),
            drives_lock: Arc::new(RwLock::new(())),
        }
    }

    /// Starts the host subscriptions, queue pullers, record flusher, and heartbeat loop until `shutdown` fires.
    pub async fn run(&self, mut shutdown: watch::Receiver<bool>) -> Result<(), String> {
        let mut subs = Vec::new();

        {
            let h = self.clone();
            subs.push(
                self.bus
                    .serve(
                        &host_build_subject(&self.cfg.name),
                        Arc::new(move |data| {
                            let h = h.clone();
                            Box::pin(async move {
                                let reply = match BuildRequest::decode(data.as_slice()) {
                                    Ok(req) => h.build(&req).await,
                                    Err(e) => build_error("invalid_argument", &e.to_string()),
                                };
                                Some(reply.encode_to_vec())
                            })
                        }),
                    )
                    .await
                    .map_err(|e| e.to_string())?,
            );
        }

        {
            let h = self.clone();
            subs.push(
                self.bus
                    .serve(
                        &host_compile_subject(&self.cfg.name),
                        Arc::new(move |data| {
                            let h = h.clone();
                            Box::pin(async move {
                                let reply = match CompileRequest::decode(data.as_slice()) {
                                    Ok(req) => h.handle_compile(&req).await,
                                    Err(e) => compile_error("invalid_argument", &e.to_string()),
                                };
                                Some(reply.encode_to_vec())
                            })
                        }),
                    )
                    .await
                    .map_err(|e| e.to_string())?,
            );
        }

        {
            let h = self.clone();
            subs.push(
                self.bus
                    .serve(
                        DESCRIBE_SUBJECT,
                        Arc::new(move |_| {
                            let h = h.clone();
                            Box::pin(async move {
                                let desc = DescribeResponse {
                                    host: Some(h.describe().await),
                                };
                                Some(desc.encode_to_vec())
                            })
                        }),
                    )
                    .await
                    .map_err(|e| e.to_string())?,
            );
        }

        {
            let h = self.clone();
            subs.push(
                self.bus
                    .serve(
                        INSTANCES_SUBJECT,
                        Arc::new(move |_| {
                            let h = h.clone();
                            Box::pin(async move {
                                let resp = h.list_instances();
                                Some(resp.encode_to_vec())
                            })
                        }),
                    )
                    .await
                    .map_err(|e| e.to_string())?,
            );
        }

        {
            let h = self.clone();
            subs.push(
                self.bus
                    .serve(
                        HOST_SECRETS_INVALIDATE_SUBJECT,
                        Arc::new(move |data| {
                            let h = h.clone();
                            Box::pin(async move {
                                if let Ok(msg) = SecretsInvalidate::decode(data.as_slice()) {
                                    h.invalidate_secrets(&msg);
                                }
                                None
                            })
                        }),
                    )
                    .await
                    .map_err(|e| e.to_string())?,
            );
        }

        let queue = self.bus.invoke_queue().await.map_err(|e| e.to_string())?;
        let mut pull_handles = Vec::new();
        for _ in 0..self.cfg.max_concurrency.max(1) {
            let h = self.clone();
            let q = queue.clone();
            let sd = shutdown.clone();
            pull_handles.push(tokio::spawn(async move {
                h.pull_loop(q, sd).await;
            }));
        }

        self.heartbeat().await;
        let mut ticker = tokio::time::interval(self.cfg.heartbeat_interval);
        let mut flush_ticker = tokio::time::interval(RECORD_FLUSH_INTERVAL);

        loop {
            tokio::select! {
                _ = ticker.tick() => {
                    self.expire_warm(Instant::now()).await;
                    self.evict_versions(Instant::now()).await;
                    self.heartbeat().await;
                }
                _ = flush_ticker.tick() => {
                    self.flush_records().await;
                }
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        break;
                    }
                }
            }
        }

        for s in subs {
            s.unsubscribe();
        }
        for handle in pull_handles {
            handle.abort();
        }
        self.drain_warm().await;
        self.flush_records().await;
        Ok(())
    }

    async fn pull_loop(&self, q: InvokeQueue, mut shutdown: watch::Receiver<bool>) {
        while !*shutdown.borrow() {
            tokio::select! {
                res = q.next(Duration::from_millis(200)) => {
                    if let Ok(Some(pulled)) = res {
                        self.take_pulled(&q, pulled).await;
                    }
                }
                _ = shutdown.changed() => break,
            }
        }
    }

    pub async fn take_pulled(&self, q: &InvokeQueue, mut pulled: Pulled) {
        let inv_id = pulled
            .request
            .invocation
            .as_ref()
            .map(|i| i.id.clone())
            .unwrap_or_default();
        let failures = if pulled.redelivered() {
            q.failures(&inv_id).await.unwrap_or(0)
        } else {
            0
        };

        let now_ms = Utc::now().timestamp_millis();
        if pulled.request.deadline_ms > 0 && now_ms > pulled.request.deadline_ms {
            if let Some(inv) = pulled.request.invocation.as_mut() {
                inv.attempts = failures;
            }
            if pulled.request.r#async {
                if let Some(inv) = pulled.request.invocation.as_ref() {
                    let rec = ended(
                        "",
                        inv,
                        InvocationStatus::Canceled,
                        "expired in the queue before it could run",
                    );
                    self.end_invocation(q, &pulled, rec, None, failures > 0)
                        .await;
                }
            } else {
                let _ = pulled.done().await;
            }
            return;
        }

        if let Some(inv) = pulled.request.invocation.as_mut() {
            inv.attempts = failures + 1;
        }

        let (tenant_id, function_id) = pulled
            .request
            .invocation
            .as_ref()
            .map(|i| (i.tenant_id.clone(), i.function_id.clone()))
            .unwrap_or_default();
        let cfg = q
            .function_config(&tenant_id, &function_id)
            .await
            .ok()
            .flatten();
        resize(&mut pulled.request, cfg.as_ref());

        let Ok(_permit) = self.slots.acquire().await else {
            let _ = pulled.retry(Duration::ZERO).await;
            return;
        };

        let (resp, rec) = if let Err(e) = self.ensure_built(&pulled.request).await {
            (invoke_error("failed_precondition", &e), None)
        } else {
            let max_c = cfg.as_ref().map_or(0, |c| {
                usize::try_from(c.max_concurrency.max(0)).unwrap_or(0)
            });
            let lease = if max_c > 0 {
                match q.lease(&function_id, max_c, Duration::from_secs(30)).await {
                    Ok(Some(l)) => Some(l),
                    _ => {
                        let _ = pulled.retry(Duration::from_millis(250)).await;
                        return;
                    }
                }
            } else {
                None
            };

            let done_running = self.running_one(&tenant_id, &function_id);
            let (resp, rec, retry) = self.invoke(&pulled.request).await;
            done_running();
            if let Some(l) = lease {
                let _ = l.release().await;
            }

            if retry && resp_error(&resp).is_some_and(|e| e.code == "resource_exhausted") {
                let _ = pulled.retry(Duration::from_millis(100)).await;
                return;
            }
            (resp, rec)
        };

        self.settle(q, &pulled, cfg.as_ref(), resp, rec).await;
    }

    async fn settle(
        &self,
        q: &InvokeQueue,
        pulled: &Pulled,
        cfg: Option<&FunctionConfig>,
        resp: InvokeResponse,
        rec: Option<Invocation>,
    ) {
        let req = &pulled.request;
        let Some(inv) = req.invocation.as_ref() else {
            let _ = pulled.done().await;
            return;
        };
        let rec = rec.unwrap_or_else(|| {
            let ran = if resp_error(&resp).is_some_and(|e| e.code == "aborted") {
                self.cfg.name.as_str()
            } else {
                ""
            };
            let msg = resp_error(&resp)
                .map(|e| e.message.as_str())
                .unwrap_or("error");
            ended(ran, inv, InvocationStatus::Errored, msg)
        });

        if !retryable(&resp) {
            self.end_invocation(q, pulled, rec, Some(resp), inv.attempts > 1)
                .await;
            return;
        }

        let failed = q.failed(&inv.id).await.unwrap_or(inv.attempts).max(1);
        let retries = req.retries.unwrap_or_else(|| cfg.map_or(0, |c| c.retries));
        let delay = retry_backoff(req, usize::try_from(failed).unwrap_or(1));
        let next_ms = Utc::now().timestamp_millis()
            + i64::try_from(delay.as_millis()).unwrap_or(0)
            + req.timeout_ms;
        if failed > retries || (req.deadline_ms > 0 && next_ms >= req.deadline_ms) {
            self.end_invocation(q, pulled, rec, Some(resp), true).await;
            return;
        }

        let mut waiting = rec;
        waiting.status = InvocationStatus::Pending as i32;
        waiting.ended_at = 0;
        self.follow(req, &waiting).await;
        let _ = pulled.retry(delay).await;
    }

    async fn end_invocation(
        &self,
        q: &InvokeQueue,
        pulled: &Pulled,
        rec: Invocation,
        resp: Option<InvokeResponse>,
        counted: bool,
    ) {
        let req = &pulled.request;
        self.add_record(rec.clone());
        if req.r#async {
            let _ = self
                .bus
                .publish(&invocation_subject(&rec.function_id), &rec)
                .await;
        }
        if !req.reply_subject.is_empty() {
            let res = InvokeResult {
                invocation_id: rec.id.clone(),
                response: resp,
                output_object: String::new(),
                attempts: rec.attempts,
            };
            let _ = q.publish_result(&req.reply_subject, &res).await;
        }
        let _ = pulled.done().await;
        if counted {
            let _ = q.forget_failures(&rec.id).await;
        }
        self.flush_records().await;
    }

    async fn ensure_built(&self, req: &InvokeRequest) -> Result<(), String> {
        let Some(art) = req.artifact.as_ref() else {
            return Err("invoke request missing artifact".to_string());
        };
        if self.serving(&art.id) {
            return Ok(());
        }
        let Some(build_req) = req.build.as_ref() else {
            self.serve(art.clone());
            return Ok(());
        };
        let resp = self.build(build_req).await;
        if let Some(build_response::Result::Error(e)) = resp.result {
            return Err(format!(
                "version {} can no longer be built: {}; create a new version",
                art.version, e.message
            ));
        }
        Ok(())
    }

    pub async fn build(&self, req: &BuildRequest) -> BuildResponse {
        let Some(spec) = req.spec.as_ref() else {
            return build_error("invalid_argument", "spec is required");
        };
        let layers = match self.driver_layers(&req.layers) {
            Ok(l) => l,
            Err(e) => return build_error("failed_precondition", &e),
        };
        let resources = req.resources.unwrap_or(Resources {
            vcpus: 1,
            memory_mib: 128,
        });
        let _guard = self.drives_lock.read().await;
        let built = match self.driver.build(spec, &resources, layers).await {
            Ok(b) => b,
            Err(e) => {
                return BuildResponse {
                    result: Some(build_response::Result::Error(HostError {
                        code: "internal".to_string(),
                        message: e.to_string(),
                    })),
                    build_log: e.to_string(),
                };
            }
        };
        let artifact = to_proto(req, &built);
        if let Err(e) = self.driver.snapshot(&from_proto(&artifact)).await {
            return BuildResponse {
                result: Some(build_response::Result::Error(HostError {
                    code: "internal".to_string(),
                    message: format!("snapshot: {e}"),
                })),
                build_log: e.to_string(),
            };
        }
        self.serve(artifact.clone());
        BuildResponse {
            result: Some(build_response::Result::Artifact(artifact)),
            build_log: String::new(),
        }
    }

    pub async fn handle_compile(&self, req: &CompileRequest) -> CompileResponse {
        let Some(layers_bucket) = self.layers.as_ref() else {
            return compile_error("failed_precondition", "this host has no artifact bucket");
        };
        let Ok(_permit) = self.slots.try_acquire() else {
            return compile_error("resource_exhausted", "host is at capacity");
        };
        let Some(source_layer) = req.source.clone() else {
            return compile_error("invalid_argument", "source layer is required");
        };
        let driver_layers = match self.driver_layers(std::slice::from_ref(&source_layer)) {
            Ok(l) => l,
            Err(e) => return compile_error("failed_precondition", &e),
        };

        let memory = if self.cfg.memory_mib > 0 {
            req.memory_mib
                .min(u32::try_from(self.cfg.memory_mib).unwrap_or(u32::MAX))
        } else {
            req.memory_mib
        };
        let spec = alchemy_proto::functions::v1::FunctionSpec {
            image: req.image.clone(),
            protocol: InvocationProtocol::Exec as i32,
            ..Default::default()
        };
        let resources = Resources {
            vcpus: req.vcpus.max(1),
            memory_mib: memory.max(64),
        };

        let source_sha = source_layer.sha256.clone();
        self.begin_compile(&source_sha);
        let built = match self.driver.build(&spec, &resources, driver_layers).await {
            Ok(b) => b,
            Err(e) => {
                self.end_compile(&source_sha, None).await;
                return compile_error("internal", &format!("build {}: {e}", req.image));
            }
        };

        let key = compiled_key(
            &req.tenant_id,
            &built.digest,
            std::env::consts::ARCH,
            &source_sha,
        );
        if let Ok(Some(attrs)) = layers_bucket.attributes(&key)
            && let Some(sha) = attrs.metadata.get(LAYER_DIGEST_METADATA)
            && !sha.is_empty()
        {
            self.end_compile(&source_sha, Some(&built)).await;
            return CompileResponse {
                result: Some(compile_response::Result::Layer(ProtoLayer {
                    key,
                    sha256: sha.clone(),
                })),
                build_log: String::new(),
            };
        }

        let (inst, _) = match self.driver.acquire(&built).await {
            Ok(pair) => pair,
            Err(e) => {
                self.end_compile(&source_sha, Some(&built)).await;
                return compile_error("unavailable", &format!("acquire instance: {e}"));
            }
        };

        let mut log_tail = alchemy_supervisor::TailBuffer::new(COMPILE_LOG_BYTES);
        let invoke_res = inst
            .invoke(
                SupInvokeRequest {
                    invocation_id: String::new(),
                    input: Vec::new(),
                    timeout_ms: req.timeout_ms,
                    host_time_ms: Utc::now().timestamp_millis(),
                    env: HashMap::new(),
                },
                &mut |chunk| log_tail.write_slice(chunk),
            )
            .await;
        inst.release().await;
        self.end_compile(&source_sha, Some(&built)).await;

        let out_bytes = match invoke_res {
            Err(e) => {
                return CompileResponse {
                    result: Some(compile_response::Result::Error(HostError {
                        code: "aborted".to_string(),
                        message: format!("compile: {e}"),
                    })),
                    build_log: log_tail.as_trimmed_string(),
                };
            }
            Ok(res) => match res.result {
                Some(invoke_result::Result::Failure(f)) => {
                    let msg = if f.kind == FailureKind::Timeout as i32 {
                        format!("compile exceeded {}ms", req.timeout_ms)
                    } else {
                        f.message
                    };
                    return CompileResponse {
                        result: Some(compile_response::Result::Error(HostError {
                            code: "failed_precondition".to_string(),
                            message: format!("compile failed: {msg}"),
                        })),
                        build_log: log_tail.as_trimmed_string(),
                    };
                }
                Some(invoke_result::Result::Output(out)) if !out.is_empty() => out,
                _ => {
                    return CompileResponse {
                        result: Some(compile_response::Result::Error(HostError {
                            code: "internal".to_string(),
                            message: "compile wrote no output".to_string(),
                        })),
                        build_log: log_tail.as_trimmed_string(),
                    };
                }
            },
        };

        let sum = hex::encode(Sha256::digest(&out_bytes));
        let mut meta = HashMap::new();
        meta.insert(LAYER_DIGEST_METADATA.to_string(), sum.clone());
        if let Err(e) = layers_bucket.write_all(&key, &out_bytes, "application/x-tar", meta) {
            return compile_error("internal", &format!("keep compiled layer: {e}"));
        }

        CompileResponse {
            result: Some(compile_response::Result::Layer(ProtoLayer {
                key,
                sha256: sum,
            })),
            build_log: log_tail.as_trimmed_string(),
        }
    }

    pub fn begin_compile(&self, source: &str) {
        *self.compiling.lock().entry(source.to_string()).or_insert(0) += 1;
    }

    pub async fn end_compile(&self, source: &str, a: Option<&DriverArtifact>) {
        let others = {
            let mut compiling = self.compiling.lock();
            let count = compiling.entry(source.to_string()).or_insert(1);
            *count = count.saturating_sub(1);
            let remaining = *count > 0;
            if !remaining {
                compiling.remove(source);
            }
            remaining
        };
        let Some(a) = a else {
            return;
        };
        let mut keep = vec![DriverArtifact {
            digest: a.digest.clone(),
            ..DriverArtifact::default()
        }];
        if others {
            keep.push(DriverArtifact {
                layers: a.layers.clone(),
                ..DriverArtifact::default()
            });
        }
        {
            let st = self.state.lock();
            for served in st.artifacts.values() {
                keep.push(from_proto(served));
            }
        }
        let _ = self.driver.forget(a, &keep).await;
    }

    fn driver_layers(&self, layers: &[ProtoLayer]) -> Result<Vec<DriverLayer>, String> {
        if layers.is_empty() {
            return Ok(Vec::new());
        }
        let Some(bucket) = self.layers.as_ref() else {
            return Err("the build has layers and this host has no artifact bucket".to_string());
        };
        let mut out = Vec::with_capacity(layers.len());
        for l in layers {
            let b = bucket.clone();
            let key = l.key.clone();
            let sha = l.sha256.clone();
            out.push(DriverLayer {
                sha256: sha,
                open: Arc::new(move || {
                    b.read_all(&key)
                        .map_err(|e| alchemy_driver::DriverError::Runtime(e.to_string()))?
                        .ok_or_else(|| {
                            alchemy_driver::DriverError::Runtime(format!(
                                "layer {key:?} not found in bucket"
                            ))
                        })
                }),
            });
        }
        Ok(out)
    }

    pub fn serve(&self, a: ProtoArtifact) {
        let mut st = self.state.lock();
        let id = a.id.clone();
        st.artifacts.insert(id.clone(), a);
        st.used.insert(id, Instant::now());
    }

    #[must_use]
    pub fn serving(&self, id: &str) -> bool {
        let mut st = self.state.lock();
        if st.artifacts.contains_key(id) {
            st.used.insert(id.to_string(), Instant::now());
            true
        } else {
            false
        }
    }

    /// Runs one invocation against an instance of `req.artifact`.
    pub async fn invoke(&self, req: &InvokeRequest) -> (InvokeResponse, Option<Invocation>, bool) {
        let start = Instant::now();
        let Some(accepted) = req.invocation.as_ref() else {
            return (
                invoke_error("invalid_argument", "missing invocation"),
                None,
                false,
            );
        };
        let Some(artifact) = req.artifact.as_ref() else {
            return (
                invoke_error("invalid_argument", "missing artifact"),
                None,
                false,
            );
        };

        let (contract, checked_input) = match self.check_input(req) {
            Ok(pair) => pair,
            Err(rejected) => {
                let rec = if matches!(
                    rejected.result,
                    Some(invoke_response::Result::FunctionError(_))
                ) {
                    Some(record(&self.cfg.name, accepted, &rejected, start, None))
                } else {
                    None
                };
                return (rejected, rec, false);
            }
        };

        let live = match self.admit(artifact).await {
            Ok(l) => l,
            Err((code, msg, retry)) => {
                return (invoke_error(code, &msg), None, retry);
            }
        };

        self.publish_state(
            req,
            InvocationStatus::Starting,
            "",
            StartKind::Unspecified,
            0,
        )
        .await;

        let existing_inst = live.instance.lock().clone();
        let (instance, start_kind) = if let Some(inst) = existing_inst {
            (inst, StartKind::Warm)
        } else {
            match self.driver.acquire(&from_proto(artifact)).await {
                Ok(pair) => pair,
                Err(e) => {
                    self.untrack(&live);
                    return (
                        invoke_error("unavailable", &format!("acquire instance: {e}")),
                        None,
                        true,
                    );
                }
            }
        };

        live.ready(Arc::clone(&instance), start_kind, &accepted.id);
        let acquired = Instant::now();
        let acquire_us = i64::try_from(acquired.duration_since(start).as_micros()).unwrap_or(0);
        self.publish_state(
            req,
            InvocationStatus::Running,
            instance.id(),
            start_kind,
            acquire_us,
        )
        .await;

        let secrets_env = match self.secret_env(artifact).await {
            Ok(env) => env,
            Err(e) => {
                if !self.park(&live) {
                    self.release_live(live).await;
                }
                return (
                    invoke_error("unavailable", &format!("secrets: {e}")),
                    None,
                    false,
                );
            }
        };

        let log_subject = attempt_log_subject(&artifact.tenant_id, &accepted.id, accepted.attempts);
        let log_key = attempt_key(&req.log_key, accepted.attempts);
        let bus_clone = self.bus.clone();
        let sub_clone = log_subject.clone();
        let log_writer = LogWriter::new(self.logs.clone(), log_key, move |chunk| {
            let b = bus_clone.clone();
            let s = sub_clone.clone();
            let data = chunk.to_vec();
            tokio::spawn(async move {
                let _ = b.publish_log(&s, &data).await;
            });
        });

        let sup_res = instance
            .invoke(
                SupInvokeRequest {
                    invocation_id: accepted.id.clone(),
                    input: checked_input.wire.clone(),
                    timeout_ms: req.timeout_ms,
                    host_time_ms: Utc::now().timestamp_millis(),
                    env: secrets_env,
                },
                &mut |chunk| log_writer.write_chunk(chunk),
            )
            .await;

        let _ = self.bus.end_log(&log_subject).await;
        let _ = log_writer.close();

        let mut resp = InvokeResponse {
            instance_id: instance.id().to_string(),
            start_kind: start_kind as i32,
            acquire_us,
            run_us: 0,
            result: None,
        };

        match sup_res {
            Ok(out) => {
                if !self.park(&live) {
                    self.release_live(live).await;
                }
                match out.result {
                    Some(invoke_result::Result::Failure(f)) => {
                        resp.result =
                            Some(invoke_response::Result::FunctionError(function_error(&f)));
                    }
                    Some(invoke_result::Result::Output(raw_out)) => {
                        check_output(
                            &mut resp,
                            contract.as_ref(),
                            &checked_input,
                            &raw_out,
                            req.max_output_bytes,
                        );
                        if let Some(invoke_response::Result::Output(ref valid_out)) = resp.result
                            && !req.output_key.is_empty()
                        {
                            let _ = write_output(self.logs.as_ref(), &req.output_key, valid_out);
                        }
                    }
                    None => {}
                }
                let elapsed_us = i64::try_from(acquired.elapsed().as_micros()).unwrap_or(1);
                resp.run_us = if out.run_us != 0 {
                    out.run_us
                } else {
                    elapsed_us
                };
            }
            Err(e) => {
                self.release_live(live).await;
                return (
                    invoke_error("aborted", &format!("invoke instance: {e}")),
                    None,
                    false,
                );
            }
        }

        let rec = record(&self.cfg.name, accepted, &resp, start, Some(acquired));
        (resp, Some(rec), false)
    }

    fn check_input(
        &self,
        req: &InvokeRequest,
    ) -> std::result::Result<(Arc<dyn Contract>, CheckedInput), InvokeResponse> {
        let contract_proto = req.artifact.as_ref().and_then(|a| a.contract.as_ref());
        let contract = self
            .contracts
            .get(contract_proto)
            .map_err(|e| invoke_error("failed_precondition", &format!("compile contract: {e}")))?;
        let (input_opt, violations) = contract
            .encode_input(&req.input)
            .map_err(|e| invoke_error("internal", &format!("encode input: {e}")))?;
        if let Some(checked) = input_opt
            && violations.is_empty()
        {
            return Ok((contract, checked));
        }
        Err(InvokeResponse {
            result: Some(invoke_response::Result::FunctionError(FunctionError {
                kind: FunctionErrorKind::InputInvalid as i32,
                message: "input violates the version's input schema".to_string(),
                r#type: String::new(),
                violations,
            })),
            ..InvokeResponse::default()
        })
    }

    async fn admit(
        &self,
        a: &ProtoArtifact,
    ) -> std::result::Result<Arc<LiveInstance>, (&'static str, String, bool)> {
        let mut victims = Vec::new();
        let res = {
            let mut st = self.state.lock();
            if let Some(idle) = st.warm.get_mut(&a.id)
                && let Some(live) = idle.pop()
            {
                return Ok(live);
            }
            let need = i64::from(a.memory_mib);
            if self.cfg.memory_mib > 0 && need > self.cfg.memory_mib {
                return Err((
                    "failed_precondition",
                    format!(
                        "function needs more memory than the host budget ({need} of {} MiB)",
                        self.cfg.memory_mib
                    ),
                    false,
                ));
            }
            while self.cfg.memory_mib > 0
                && Self::committed_locked(&st) + need > self.cfg.memory_mib
            {
                let Some(victim) = Self::pop_oldest_warm_locked(&mut st) else {
                    return Err((
                        "resource_exhausted",
                        format!(
                            "host memory is committed ({} of {} MiB)",
                            Self::committed_locked(&st),
                            self.cfg.memory_mib
                        ),
                        true,
                    ));
                };
                st.instances.remove(&victim.key);
                victims.push(victim);
            }
            let live = LiveInstance::new_booting(a.clone());
            st.instances.insert(live.key.clone(), Arc::clone(&live));
            Ok(live)
        };
        for v in victims {
            self.release_live(v).await;
        }
        res
    }

    fn committed_locked(st: &HostState) -> i64 {
        st.instances
            .values()
            .map(|live| i64::from(live.artifact.memory_mib))
            .sum()
    }

    fn pop_oldest_warm_locked(st: &mut HostState) -> Option<Arc<LiveInstance>> {
        let mut oldest_id: Option<String> = None;
        let mut oldest_time: Option<Instant> = None;
        for (id, idle) in &st.warm {
            if let Some(first) = idle.first() {
                let t = *first.used_at.lock();
                if oldest_time.is_none_or(|ot| t < ot) {
                    oldest_time = Some(t);
                    oldest_id = Some(id.clone());
                }
            }
        }
        let id = oldest_id?;
        let idle = st.warm.get_mut(&id)?;
        let victim = idle.remove(0);
        if idle.is_empty() {
            st.warm.remove(&id);
        }
        Some(victim)
    }

    fn park(&self, live: &Arc<LiveInstance>) -> bool {
        if self.cfg.warm_ttl.is_zero() {
            return false;
        }
        let mut st = self.state.lock();
        if st.draining || !st.artifacts.contains_key(&live.artifact.id) {
            return false;
        }
        live.idle(Instant::now());
        st.warm
            .entry(live.artifact.id.clone())
            .or_default()
            .push(Arc::clone(live));
        true
    }

    fn untrack(&self, live: &LiveInstance) {
        self.state.lock().instances.remove(&live.key);
    }

    async fn release_live(&self, live: Arc<LiveInstance>) {
        live.releasing();
        let inst = live.instance.lock().clone();
        if let Some(inst) = inst {
            inst.release().await;
        }
        self.untrack(&live);
    }

    async fn drain_warm(&self) {
        let all: Vec<Arc<LiveInstance>> = {
            let mut st = self.state.lock();
            st.draining = true;
            let mut out = Vec::new();
            for (_, idle) in st.warm.drain() {
                out.extend(idle);
            }
            out
        };
        for live in all {
            self.release_live(live).await;
        }
    }

    pub async fn expire_warm(&self, now: Instant) {
        let cutoff = now.checked_sub(self.cfg.warm_ttl).unwrap_or(now);
        let mut expired = Vec::new();
        {
            let mut st = self.state.lock();
            let prewarm = self.cfg.prewarm;
            st.warm.retain(|_, idle| {
                let keep_from = idle.len().saturating_sub(prewarm);
                let mut kept = Vec::new();
                for (i, live) in idle.drain(..).enumerate() {
                    if i < keep_from && *live.used_at.lock() < cutoff {
                        expired.push(live);
                    } else {
                        kept.push(live);
                    }
                }
                *idle = kept;
                !idle.is_empty()
            });
        }
        for live in expired {
            self.release_live(live).await;
        }
    }

    pub async fn evict_versions(&self, now: Instant) {
        if self.cfg.version_idle_ttl.is_zero() {
            return;
        }
        let Ok(_guard) = self.drives_lock.try_write() else {
            return;
        };
        let cutoff = now.checked_sub(self.cfg.version_idle_ttl).unwrap_or(now);
        let mut evicted = Vec::new();
        let mut idle_to_release = Vec::new();
        let keep: Vec<DriverArtifact>;
        {
            let mut st = self.state.lock();
            let mut by_fn: HashMap<String, Vec<ProtoArtifact>> = HashMap::new();
            for a in st.artifacts.values() {
                let key = format!("{}/{}", a.tenant_id, a.function_id);
                by_fn.entry(key).or_default().push(a.clone());
            }
            for mut versions in by_fn.into_values() {
                versions.sort_by_key(|a| std::cmp::Reverse(a.version));
                for (i, a) in versions.into_iter().enumerate() {
                    let is_old = st.used.get(&a.id).is_some_and(|&u| u < cutoff);
                    if i < self.cfg.kept_versions || !is_old {
                        continue;
                    }
                    st.artifacts.remove(&a.id);
                    st.used.remove(&a.id);
                    if let Some(idle) = st.warm.remove(&a.id) {
                        idle_to_release.extend(idle);
                    }
                    evicted.push(a);
                }
            }
            keep = st.artifacts.values().map(from_proto).collect();
        }
        for live in idle_to_release {
            self.release_live(live).await;
        }
        for a in evicted {
            let _ = self.driver.forget(&from_proto(&a), &keep).await;
        }
    }

    async fn secret_env(&self, a: &ProtoArtifact) -> Result<HashMap<String, String>, String> {
        if a.secrets.is_empty() {
            return Ok(HashMap::new());
        }
        let now = Instant::now();
        let mut missing: Vec<String> = {
            let cache = self.secrets.values.lock();
            a.secrets
                .values()
                .filter(|name| {
                    let k = format!("{}/{name}", a.tenant_id);
                    match cache.get(&k) {
                        None => true,
                        Some(c) => now.duration_since(c.at) > self.cfg.secrets_refresh,
                    }
                })
                .cloned()
                .collect()
        };

        if !missing.is_empty() {
            missing.sort();
            missing.dedup();
            let req = SecretsRequest {
                host: self.cfg.name.clone(),
                tenant_id: a.tenant_id.clone(),
                function_id: a.function_id.clone(),
                version: a.version,
                names: missing,
            };
            if let Ok(resp) = self
                .bus
                .request::<_, SecretsResponse>(SERVER_SECRETS_SUBJECT, &req, Duration::from_secs(5))
                .await
            {
                let mut cache = self.secrets.values.lock();
                for (name, val) in resp.values {
                    cache.insert(
                        format!("{}/{name}", a.tenant_id),
                        CachedSecret {
                            value: val,
                            at: now,
                        },
                    );
                }
            }
        }

        let cache = self.secrets.values.lock();
        let mut env = HashMap::with_capacity(a.secrets.len());
        for (var_name, sec_name) in &a.secrets {
            let k = format!("{}/{sec_name}", a.tenant_id);
            let Some(c) = cache.get(&k) else {
                return Err(format!("secret {sec_name:?} is not available"));
            };
            env.insert(var_name.clone(), c.value.clone());
        }
        Ok(env)
    }

    fn invalidate_secrets(&self, msg: &SecretsInvalidate) {
        let mut cache = self.secrets.values.lock();
        for name in &msg.names {
            cache.remove(&format!("{}/{name}", msg.tenant_id));
        }
    }

    async fn publish_state(
        &self,
        req: &InvokeRequest,
        status: InvocationStatus,
        instance_id: &str,
        kind: StartKind,
        acquire_us: i64,
    ) {
        let Some(mut inv) = req.invocation.clone() else {
            return;
        };
        inv.status = status as i32;
        inv.host.clone_from(&self.cfg.name);
        inv.instance_id = instance_id.to_string();
        inv.start_kind = kind as i32;
        if status == InvocationStatus::Running {
            inv.started_at = Utc::now().timestamp_millis();
            inv.stats = Some(InvocationStats {
                start_kind: kind as i32,
                acquire_us,
                run_us: 0,
                total_us: 0,
            });
        }
        self.follow(req, &inv).await;
    }

    async fn follow(&self, req: &InvokeRequest, inv: &Invocation) {
        if req.r#async {
            if inv.status != InvocationStatus::Starting as i32 {
                self.add_record(inv.clone());
            }
            let _ = self
                .bus
                .publish(&invocation_subject(&inv.function_id), inv)
                .await;
            return;
        }
        if req.state_subject.is_empty() {
            return;
        }
        let ev = InvocationEvent {
            invocation_id: inv.id.clone(),
            status: inv.status,
            instance_id: inv.instance_id.clone(),
            start_kind: inv.start_kind,
            acquire_us: inv.stats.as_ref().map_or(0, |s| s.acquire_us),
            host: self.cfg.name.clone(),
            attempts: inv.attempts,
            error: inv.error.clone(),
            platform_error: inv.platform_error.clone(),
        };
        let _ = self.bus.publish(&req.state_subject, &ev).await;
    }

    fn add_record(&self, inv: Invocation) {
        let mut recs = self.records.lock();
        if recs.len() < RECORD_BACKLOG {
            recs.push(inv);
        }
    }

    pub async fn flush_records(&self) {
        loop {
            let batch: Vec<Invocation> = {
                let mut recs = self.records.lock();
                if recs.is_empty() {
                    return;
                }
                let n = recs.len().min(RECORD_BATCH_SIZE);
                recs.drain(..n).collect()
            };
            let count = batch.len();
            let _ = self
                .bus
                .publish_invocations(
                    INVOCATIONS_HOST_SUBJECT,
                    &InvocationRecords { invocations: batch },
                )
                .await;
            if count < RECORD_BATCH_SIZE {
                return;
            }
        }
    }

    pub fn running_one(&self, tenant: &str, function: &str) -> impl FnOnce() + '_ {
        let key = (tenant.to_string(), function.to_string());
        *self.running.lock().entry(key.clone()).or_insert(0) += 1;
        move || {
            let mut r = self.running.lock();
            if let Some(c) = r.get_mut(&key) {
                *c -= 1;
                if *c <= 0 {
                    r.remove(&key);
                }
            }
        }
    }

    #[must_use]
    pub fn running_by_function(&self) -> Vec<FunctionRunning> {
        self.running
            .lock()
            .iter()
            .map(|((t, f), &count)| FunctionRunning {
                tenant_id: t.clone(),
                function_id: f.clone(),
                count,
            })
            .collect()
    }

    pub async fn heartbeat(&self) {
        let host = self.describe().await;
        let artifacts = self.artifact_states();
        let running = self.running_by_function();
        let _ = self
            .bus
            .publish(
                &heartbeat_subject(&self.cfg.name),
                &Heartbeat {
                    host: Some(host),
                    artifacts,
                    running,
                },
            )
            .await;
    }

    pub async fn describe(&self) -> ProtoHost {
        let info = self.driver.info().await;
        let committed = {
            let st = self.state.lock();
            Self::committed_locked(&st)
        };
        let total_slots = i32::try_from(self.cfg.max_concurrency.max(1)).unwrap_or(8);
        let avail = i32::try_from(self.slots.available_permits()).unwrap_or(0);
        ProtoHost {
            hostname: self.cfg.name.clone(),
            started_at: self.started_at_ms,
            slots: total_slots,
            slots_in_use: (total_slots - avail).max(0),
            memory_mib_committed: committed,
            firecracker_version: info.firecracker_version,
            kernel: info.kernel,
            rootfs_cache_bytes: info.rootfs_cache_bytes,
            rootfs_cache_images: info.rootfs_cache_images,
        }
    }

    fn artifact_states(&self) -> Vec<ArtifactState> {
        let st = self.state.lock();
        let mut states: HashMap<String, ArtifactState> = st
            .artifacts
            .keys()
            .map(|id| {
                (
                    id.clone(),
                    ArtifactState {
                        id: id.clone(),
                        idle: 0,
                        busy: 0,
                    },
                )
            })
            .collect();
        for live in st.instances.values() {
            if let Some(a_state) = states.get_mut(&live.artifact.id) {
                match *live.status.lock() {
                    InstanceStatus::Ready => a_state.idle += 1,
                    InstanceStatus::Booting | InstanceStatus::Busy => a_state.busy += 1,
                    _ => {}
                }
            }
        }
        states.into_values().collect()
    }

    fn list_instances(&self) -> ListInstancesResponse {
        let all: Vec<Arc<LiveInstance>> = {
            let st = self.state.lock();
            st.instances.values().cloned().collect()
        };
        let mut instances: Vec<ProtoInstance> =
            all.iter().map(|l| l.to_proto(&self.cfg.name)).collect();
        instances.sort_by_key(|i| i.started_at);
        ListInstancesResponse { instances }
    }
}

fn check_output(
    resp: &mut InvokeResponse,
    contract: &dyn Contract,
    input: &CheckedInput,
    raw: &[u8],
    max_bytes: i64,
) {
    let fail = |message: String, violations: Vec<ContractViolation>| {
        Some(invoke_response::Result::FunctionError(FunctionError {
            kind: FunctionErrorKind::OutputInvalid as i32,
            message,
            r#type: String::new(),
            violations,
        }))
    };
    if max_bytes > 0 && i64::try_from(raw.len()).unwrap_or(i64::MAX) > max_bytes {
        resp.result = fail(
            format!("output is {} bytes; the limit is {max_bytes}", raw.len()),
            Vec::new(),
        );
        return;
    }
    match contract.decode_output(input, raw) {
        Err(e) => {
            resp.result = fail(format!("output could not be decoded: {e}"), Vec::new());
        }
        Ok((_, violations)) if !violations.is_empty() => {
            resp.result = fail(
                "output violates the version's contract".to_string(),
                violations,
            );
        }
        Ok((Some(checked), _)) => {
            resp.result = Some(invoke_response::Result::Output(checked));
        }
        Ok((None, _)) => {
            resp.result = fail(
                "output violates the version's contract".to_string(),
                Vec::new(),
            );
        }
    }
}

/// Maps a supervisor `Failure` onto a `functions::v1::FunctionError`.
#[must_use]
pub fn function_error(f: &Failure) -> FunctionError {
    let kind = match FailureKind::try_from(f.kind) {
        Ok(FailureKind::Raised) => FunctionErrorKind::Raised,
        Ok(FailureKind::Timeout) => FunctionErrorKind::Timeout,
        _ => FunctionErrorKind::Crashed,
    };
    FunctionError {
        kind: kind as i32,
        message: f.message.clone(),
        r#type: f.r#type.clone(),
        violations: Vec::new(),
    }
}

/// Updates `req` to run at its function's current resources and network from `cfg`.
pub fn resize(req: &mut InvokeRequest, cfg: Option<&FunctionConfig>) {
    let Some(cfg) = cfg else {
        return;
    };
    let Some(current_art) = req.artifact.as_ref() else {
        return;
    };
    let net = Network::try_from(cfg.network).unwrap_or(Network::Unspecified);
    let configured = alchemy_artifact::configure(current_art, cfg.resources.as_ref(), net);
    if configured == *current_art {
        return;
    }
    if let Some(b) = req.build.as_mut() {
        b.resources = Some(Resources {
            vcpus: configured.vcpus,
            memory_mib: configured.memory_mib,
        });
        b.network = configured.network;
    }
    req.artifact = Some(configured);
}

/// Reports whether an attempt that ended with `resp` should be retried.
#[must_use]
pub fn retryable(resp: &InvokeResponse) -> bool {
    match &resp.result {
        Some(invoke_response::Result::Error(_)) => true,
        Some(invoke_response::Result::FunctionError(fe)) => matches!(
            FunctionErrorKind::try_from(fe.kind),
            Ok(FunctionErrorKind::Raised | FunctionErrorKind::Crashed | FunctionErrorKind::Timeout)
        ),
        _ => false,
    }
}

/// Computes the exponential backoff with +/-20% jitter for the `failed`-th failed attempt.
#[must_use]
pub fn retry_backoff(req: &InvokeRequest, failed: usize) -> Duration {
    if req.retry_backoff_ms <= 0 {
        return Duration::ZERO;
    }
    let ceiling_ms = req.retry_backoff_max_ms;
    let mut d_ms = req.retry_backoff_ms;
    for _ in 1..failed {
        if ceiling_ms > 0 && d_ms >= ceiling_ms {
            break;
        }
        d_ms = d_ms.saturating_mul(RETRY_BACKOFF_FACTOR);
    }
    if ceiling_ms > 0 {
        d_ms = d_ms.min(ceiling_ms);
    }
    let fifth = d_ms / 5;
    if fifth > 0 {
        let jitter = rand::thread_rng().gen_range(-fifth..=fifth);
        d_ms += jitter;
        if ceiling_ms > 0 {
            d_ms = d_ms.min(ceiling_ms);
        }
    }
    Duration::from_millis(u64::try_from(d_ms.max(0)).unwrap_or(0))
}

/// Completes `accepted` with the host's execution result.
#[must_use]
pub fn record(
    host: &str,
    accepted: &Invocation,
    resp: &InvokeResponse,
    start: Instant,
    acquired: Option<Instant>,
) -> Invocation {
    let mut inv = accepted.clone();
    let now_ms = Utc::now().timestamp_millis();
    inv.instance_id.clone_from(&resp.instance_id);
    inv.start_kind = resp.start_kind;
    inv.host = host.to_string();
    if acquired.is_some() {
        inv.started_at = now_ms;
    }
    inv.ended_at = now_ms;
    inv.stats = Some(InvocationStats {
        start_kind: resp.start_kind,
        acquire_us: resp.acquire_us,
        run_us: resp.run_us,
        total_us: i64::try_from(start.elapsed().as_micros()).unwrap_or(1),
    });
    match &resp.result {
        Some(invoke_response::Result::Output(out)) => {
            inv.status = InvocationStatus::Succeeded as i32;
            inv.output_bytes = i64::try_from(out.len()).unwrap_or(0);
        }
        Some(invoke_response::Result::FunctionError(fe)) => {
            if fe.kind == FunctionErrorKind::InputInvalid as i32 {
                inv.status = InvocationStatus::Rejected as i32;
            } else {
                inv.status = InvocationStatus::Failed as i32;
            }
            inv.error = Some(fe.clone());
        }
        _ => {}
    }
    let _ = Utc.timestamp_millis_opt(0);
    inv
}

/// Completes `accepted` as an invocation that ended without a function result.
#[must_use]
pub fn ended(host: &str, accepted: &Invocation, status: InvocationStatus, why: &str) -> Invocation {
    let mut inv = accepted.clone();
    inv.host = host.to_string();
    inv.status = status as i32;
    inv.platform_error = why.to_string();
    inv.ended_at = Utc::now().timestamp_millis();
    inv
}

fn build_error(code: &str, msg: &str) -> BuildResponse {
    BuildResponse {
        result: Some(build_response::Result::Error(HostError {
            code: code.to_string(),
            message: msg.to_string(),
        })),
        build_log: String::new(),
    }
}

fn compile_error(code: &str, msg: &str) -> CompileResponse {
    CompileResponse {
        result: Some(compile_response::Result::Error(HostError {
            code: code.to_string(),
            message: msg.to_string(),
        })),
        build_log: String::new(),
    }
}

#[must_use]
pub fn invoke_error(code: &str, msg: &str) -> InvokeResponse {
    InvokeResponse {
        result: Some(invoke_response::Result::Error(HostError {
            code: code.to_string(),
            message: msg.to_string(),
        })),
        ..InvokeResponse::default()
    }
}

fn resp_error(resp: &InvokeResponse) -> Option<&HostError> {
    if let Some(invoke_response::Result::Error(e)) = &resp.result {
        Some(e)
    } else {
        None
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use alchemy_driver::mock::MockDriver;

    fn keeps_layers(keep: &[DriverArtifact], layers: &[String]) -> bool {
        keep.iter().any(|k| k.layers == layers)
    }

    #[tokio::test]
    async fn test_end_compile_keeps_layers_and_forgets_appropriately() {
        let d = Arc::new(MockDriver::new_echo());
        let h = Host::new(Config::default(), d.clone(), Bus::in_memory(), None, None);
        let built = DriverArtifact {
            digest: "sha256:build".to_string(),
            layers: vec!["source".to_string()],
            ..DriverArtifact::default()
        };

        h.begin_compile("source");
        h.begin_compile("source");
        h.end_compile("source", Some(&built)).await;
        let keeps = d.recorded_keeps();
        assert_eq!(keeps.len(), 1);
        assert!(keeps_layers(&keeps[0], &built.layers));

        h.end_compile("source", Some(&built)).await;
        let keeps = d.recorded_keeps();
        assert_eq!(keeps.len(), 2);
        assert!(!keeps_layers(&keeps[1], &built.layers));

        // Served artifact sharing layers keeps them
        h.serve(ProtoArtifact {
            id: "served".to_string(),
            digest: "sha256:runtime".to_string(),
            layers: vec![ProtoLayer {
                key: String::new(),
                sha256: "source".to_string(),
            }],
            ..ProtoArtifact::default()
        });
        h.begin_compile("source");
        h.end_compile("source", Some(&built)).await;
        let keeps = d.recorded_keeps();
        assert_eq!(keeps.len(), 3);
        assert!(keeps_layers(&keeps[2], &built.layers));

        // Without build forgets nothing
        h.begin_compile("source");
        h.end_compile("source", None).await;
        assert_eq!(d.recorded_keeps().len(), 3);
    }

    fn queued_request() -> InvokeRequest {
        let mut a = ProtoArtifact {
            tenant_id: "t1".to_string(),
            function_id: "f1".to_string(),
            version: 3,
            digest: "sha256:abc".to_string(),
            vcpus: 1,
            memory_mib: 128,
            ..ProtoArtifact::default()
        };
        a.id = alchemy_artifact::id(&a);
        InvokeRequest {
            invocation: Some(Invocation {
                tenant_id: "t1".to_string(),
                function_id: "f1".to_string(),
                id: "inv-1".to_string(),
                version: 3,
                ..Invocation::default()
            }),
            artifact: Some(a),
            build: Some(BuildRequest {
                resources: Some(Resources {
                    vcpus: 1,
                    memory_mib: 128,
                }),
                ..BuildRequest::default()
            }),
            ..InvokeRequest::default()
        }
    }

    #[test]
    fn test_resize_and_running_by_function() {
        let mut req = queued_request();
        let before = req.artifact.clone().unwrap();
        resize(
            &mut req,
            Some(&FunctionConfig {
                resources: Some(Resources {
                    vcpus: 4,
                    memory_mib: 512,
                }),
                network: Network::Egress as i32,
                ..FunctionConfig::default()
            }),
        );
        let got = req.artifact.as_ref().unwrap();
        assert_eq!(got.vcpus, 4);
        assert_eq!(got.memory_mib, 512);
        assert_eq!(got.network, Network::Egress as i32);
        assert_ne!(got.id, before.id);
        assert_eq!(got.id, alchemy_artifact::id(got));

        let d = Arc::new(MockDriver::new_echo());
        let h = Host::new(Config::default(), d, Bus::in_memory(), None, None);
        let done_a1 = h.running_one("t1", "a");
        let done_a2 = h.running_one("t1", "a");
        let done_b = h.running_one("t1", "b");
        assert_eq!(h.running_by_function().len(), 2);
        done_a1();
        done_b();
        assert_eq!(h.running_by_function().len(), 1);
        done_a2();
        assert!(h.running_by_function().is_empty());
    }

    #[test]
    fn test_function_error_retry_backoff_retryable_and_ended() {
        let fe = function_error(&Failure {
            kind: FailureKind::Raised as i32,
            message: "boom".to_string(),
            r#type: "ValueError".to_string(),
            exit_code: 0,
        });
        assert_eq!(fe.kind, FunctionErrorKind::Raised as i32);
        assert_eq!(fe.message, "boom");
        assert_eq!(fe.r#type, "ValueError");

        let req = InvokeRequest {
            retry_backoff_ms: 1000,
            retry_backoff_max_ms: 300_000,
            ..InvokeRequest::default()
        };
        let b1 = retry_backoff(&req, 1);
        assert!(b1 >= Duration::from_millis(800) && b1 <= Duration::from_millis(1200));
        let b2 = retry_backoff(&req, 2);
        assert!(b2 >= Duration::from_secs(4) && b2 <= Duration::from_secs(6));
        assert_eq!(retry_backoff(&InvokeRequest::default(), 3), Duration::ZERO);

        assert!(retryable(&invoke_error("unavailable", "boot failed")));
        assert!(!retryable(&InvokeResponse {
            result: Some(invoke_response::Result::Output(b"{}".to_vec())),
            ..InvokeResponse::default()
        }));

        let accepted = Invocation {
            id: "inv-1".to_string(),
            attempts: 2,
            r#async: true,
            ..Invocation::default()
        };
        let got = ended("h1", &accepted, InvocationStatus::Canceled, "expired");
        assert_eq!(got.host, "h1");
        assert_eq!(got.status, InvocationStatus::Canceled as i32);
        assert_eq!(got.platform_error, "expired");
        assert!(got.ended_at > 0);
    }
}
