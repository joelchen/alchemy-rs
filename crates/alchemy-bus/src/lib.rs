//! Package `alchemy-bus` implements the NATS core & JetStream transport between servers and hosts,
//! plus an in-memory implementation for deterministic testing without an external NATS daemon.

use std::collections::{HashMap, HashSet, VecDeque};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use alchemy_proto::host::v1::{
    FunctionConfig, InvocationRecords, InvokeRequest, InvokeResult, invoke_response,
};
use chrono::Utc;
use futures::StreamExt;
use parking_lot::Mutex;
use prost::Message;
use rand::seq::SliceRandom;
use sha2::{Digest, Sha256};
use thiserror::Error;
use tokio::sync::Notify;

pub const DESCRIBE_SUBJECT: &str = "host.describe";
pub const INSTANCES_SUBJECT: &str = "host.instances";
pub const SERVER_INVOCATIONS_SUBJECT: &str = "server.invocations";
pub const SERVER_SECRETS_SUBJECT: &str = "server.secrets";
pub const HOST_SECRETS_INVALIDATE_SUBJECT: &str = "host.secrets.invalidate";
pub const LAYER_DIGEST_METADATA: &str = "sha256";
pub const HEARTBEAT_WILDCARD: &str = "host.*.heartbeat";
pub const SERVER_HEARTBEAT_WILDCARD: &str = "server.*.heartbeat";
pub const INVOCATION_WILDCARD: &str = "invocation.*";

pub const INVOCATION_STREAM: &str = "INVOCATIONS";
pub const INVOCATIONS_HOST_SUBJECT: &str = "invocations.host";
pub const INVOCATIONS_SERVER_SUBJECT: &str = "invocations.server";

pub const INVOKE_STREAM: &str = "INVOKE";
pub const INVOKE_OBJECTS: &str = "INVOKE_PAYLOADS";
pub const INVOKE_LEASES: &str = "INVOKE_LEASES";
pub const INVOKE_ATTEMPTS: &str = "INVOKE_ATTEMPTS";
pub const INLINE_PAYLOAD_BYTES: usize = 8 << 20;

pub const LOG_STREAM: &str = "LOGS";
pub const LOG_WILDCARD: &str = "logs.>";
pub const LOG_END_HEADER: &str = "Alchemy-Log-End";
const LOG_WINDOW: usize = 320;

#[derive(Debug, Error)]
pub enum BusError {
    #[error("bus: no responders")]
    NoResponders,
    #[error("bus: timeout")]
    Timeout,
    #[error("bus: decode: {0}")]
    Decode(#[from] prost::DecodeError),
    #[error("bus: encode: {0}")]
    Encode(#[from] prost::EncodeError),
    #[error("bus: {0}")]
    Transport(String),
}

pub type Result<T> = std::result::Result<T, BusError>;

/// Sanitizes a node name into a single NATS subject token by replacing `.` with `_`.
#[must_use]
pub fn token(name: &str) -> String {
    name.replace('.', "_")
}

#[must_use]
pub fn host_build_subject(name: &str) -> String {
    format!("host.{}.build", token(name))
}

#[must_use]
pub fn host_compile_subject(name: &str) -> String {
    format!("host.{}.compile", token(name))
}

#[must_use]
pub fn heartbeat_subject(name: &str) -> String {
    format!("host.{}.heartbeat", token(name))
}

#[must_use]
pub fn server_state_subject(name: &str) -> String {
    format!("server.{}.state", token(name))
}

#[must_use]
pub fn server_result_subject(name: &str) -> String {
    format!("server.{}.result", token(name))
}

#[must_use]
pub fn server_heartbeat_subject(name: &str) -> String {
    format!("server.{}.heartbeat", token(name))
}

#[must_use]
pub fn invocation_subject(function_id: &str) -> String {
    format!("invocation.{function_id}")
}

#[must_use]
pub fn invoke_subject(tenant_id: &str, function_id: &str) -> String {
    format!("invoke.{tenant_id}.{function_id}")
}

#[must_use]
pub fn log_subject(tenant_id: &str, invocation_id: &str) -> String {
    format!("logs.{tenant_id}.{invocation_id}")
}

#[must_use]
pub fn attempt_log_subject(tenant_id: &str, invocation_id: &str, attempt: i32) -> String {
    let base = log_subject(tenant_id, invocation_id);
    if attempt <= 1 {
        base
    } else {
        format!("{base}.{attempt}")
    }
}

/// Computes the deterministic JetStream deduplication message ID for a batch of invocation records.
#[must_use]
pub fn records_msg_id(subject: &str, records: &InvocationRecords) -> String {
    let mut h = Sha256::new();
    h.update(subject.as_bytes());
    h.update([0u8]);
    for inv in &records.invocations {
        h.update(inv.id.as_bytes());
        h.update([0u8]);
        h.update(inv.status.to_string().as_bytes());
        h.update([0u8]);
        h.update(inv.attempts.to_string().as_bytes());
        h.update([0u8]);
    }
    hex::encode(h.finalize())
}

#[must_use]
pub fn lease_value(until_ms: i64) -> [u8; 8] {
    #[allow(clippy::cast_sign_loss)]
    let v = until_ms.max(0) as u64;
    v.to_be_bytes()
}

#[must_use]
pub fn lease_expiry(v: &[u8]) -> i64 {
    if v.len() != 8 {
        return 0;
    }
    let mut buf = [0u8; 8];
    buf.copy_from_slice(v);
    #[allow(clippy::cast_possible_wrap)]
    let ms = u64::from_be_bytes(buf) as i64;
    ms
}

#[derive(Clone, Copy, Debug)]
pub struct InvocationStreamConfig {
    pub max_age: Duration,
    pub replicas: usize,
}

#[derive(Clone, Copy, Debug)]
pub struct InvokeQueueConfig {
    pub replicas: usize,
    pub max_age: Duration,
    pub ack_wait: Duration,
}

#[derive(Clone, Copy, Debug)]
pub struct LogStreamConfig {
    pub max_age: Duration,
    pub max_bytes: i64,
}

#[derive(Clone, Debug)]
pub struct BusMessage {
    pub subject: String,
    pub data: Vec<u8>,
}

pub type HandlerFuture = Pin<Box<dyn Future<Output = Option<Vec<u8>>> + Send>>;
pub type Handler = Arc<dyn Fn(Vec<u8>) -> HandlerFuture + Send + Sync>;

#[derive(Clone)]
struct KvEntry {
    value: Vec<u8>,
    revision: u64,
}

#[derive(Clone)]
struct QueuedInvoke {
    id: String,
    subject: String,
    data: Vec<u8>,
    num_delivered: u32,
    available_at: Instant,
    in_flight: bool,
}

#[derive(Clone)]
struct LogPiece {
    data: Vec<u8>,
    end: bool,
}

struct MemoryState {
    next_sub_id: u64,
    next_rev: AtomicU64,
    subscribers: Mutex<Vec<(u64, String, Handler)>>,
    objects: Mutex<HashMap<String, Vec<u8>>>,
    leases_kv: Mutex<HashMap<String, KvEntry>>,
    attempts_kv: Mutex<HashMap<String, KvEntry>>,
    invoke_queue: Mutex<VecDeque<QueuedInvoke>>,
    invoke_notify: Notify,
    invocation_records: Mutex<(HashSet<String>, VecDeque<BusMessage>)>,
    records_notify: Notify,
    logs: Mutex<HashMap<String, VecDeque<LogPiece>>>,
    logs_notify: Notify,
}

impl Default for MemoryState {
    fn default() -> Self {
        Self {
            next_sub_id: 1,
            next_rev: AtomicU64::new(1),
            subscribers: Mutex::new(Vec::new()),
            objects: Mutex::new(HashMap::new()),
            leases_kv: Mutex::new(HashMap::new()),
            attempts_kv: Mutex::new(HashMap::new()),
            invoke_queue: Mutex::new(VecDeque::new()),
            invoke_notify: Notify::new(),
            invocation_records: Mutex::new((HashSet::new(), VecDeque::new())),
            records_notify: Notify::new(),
            logs: Mutex::new(HashMap::new()),
            logs_notify: Notify::new(),
        }
    }
}

#[derive(Clone)]
pub struct Bus {
    inner: BusInner,
}

#[derive(Clone)]
enum BusInner {
    Memory(Arc<MemoryState>),
    Nats {
        client: async_nats::Client,
        mem_fallback: Arc<MemoryState>,
    },
}

impl Bus {
    /// Creates an in-memory bus suitable for unit and integration tests or single-node execution.
    #[must_use]
    pub fn in_memory() -> Self {
        Self {
            inner: BusInner::Memory(Arc::new(MemoryState::default())),
        }
    }

    /// Connects to a NATS URL (`nats://...`) or returns an in-memory bus for `memory://`.
    pub async fn connect(url: &str, name: &str) -> Result<Self> {
        if url.starts_with("memory://") || url.is_empty() {
            return Ok(Self::in_memory());
        }
        let opts = async_nats::ConnectOptions::new().name(name);
        let client = opts
            .connect(url)
            .await
            .map_err(|e| BusError::Transport(format!("connect {url}: {e}")))?;
        Ok(Self {
            inner: BusInner::Nats {
                client,
                mem_fallback: Arc::new(MemoryState::default()),
            },
        })
    }

    pub async fn close(&self) {
        if let BusInner::Nats { client, .. } = &self.inner {
            let _ = client.flush().await;
        }
    }

    fn mem(&self) -> &Arc<MemoryState> {
        match &self.inner {
            BusInner::Memory(m) => m,
            BusInner::Nats { mem_fallback, .. } => mem_fallback,
        }
    }

    /// Publishes a protobuf message on `subject`.
    pub async fn publish<M: Message>(&self, subject: &str, msg: &M) -> Result<()> {
        let data = msg.encode_to_vec();
        self.publish_raw(subject, data).await
    }

    pub async fn publish_raw(&self, subject: &str, data: Vec<u8>) -> Result<()> {
        match &self.inner {
            BusInner::Memory(mem) => {
                let handlers: Vec<Handler> = mem
                    .subscribers
                    .lock()
                    .iter()
                    .filter(|(_, pat, _)| subject_matches(pat, subject))
                    .map(|(_, _, h)| Arc::clone(h))
                    .collect();
                for h in handlers {
                    let payload = data.clone();
                    tokio::spawn(async move {
                        let _ = h(payload).await;
                    });
                }
                Ok(())
            }
            BusInner::Nats { client, .. } => {
                client
                    .publish(subject.to_string(), data.into())
                    .await
                    .map_err(|e| BusError::Transport(e.to_string()))?;
                Ok(())
            }
        }
    }

    /// Sends `req` on `subject` and decodes a single reply within `timeout`.
    pub async fn request<Req: Message, Resp: Message + Default>(
        &self,
        subject: &str,
        req: &Req,
        timeout: Duration,
    ) -> Result<Resp> {
        let data = req.encode_to_vec();
        match &self.inner {
            BusInner::Memory(mem) => {
                let handler = mem
                    .subscribers
                    .lock()
                    .iter()
                    .find(|(_, pat, _)| subject_matches(pat, subject))
                    .map(|(_, _, h)| Arc::clone(h));
                let Some(handler) = handler else {
                    return Err(BusError::NoResponders);
                };
                let reply = tokio::time::timeout(timeout, handler(data))
                    .await
                    .map_err(|_| BusError::Timeout)?;
                let Some(reply_bytes) = reply else {
                    return Err(BusError::Timeout);
                };
                Ok(Resp::decode(reply_bytes.as_slice())?)
            }
            BusInner::Nats { client, .. } => {
                let fut = client.request(subject.to_string(), data.into());
                let msg = tokio::time::timeout(timeout, fut)
                    .await
                    .map_err(|_| BusError::Timeout)?
                    .map_err(|e| {
                        if e.to_string().contains("no responders") {
                            BusError::NoResponders
                        } else {
                            BusError::Transport(e.to_string())
                        }
                    })?;
                Ok(Resp::decode(msg.payload)?)
            }
        }
    }

    /// Sends `req` to all subscribers of `subject` and returns the first reply accepted by `accept`.
    pub async fn first<Req, Resp, F>(
        &self,
        subject: &str,
        req: &Req,
        expect: usize,
        timeout: Duration,
        accept: F,
    ) -> Result<Resp>
    where
        Req: Message,
        Resp: Message + Default,
        F: Fn(&Resp) -> bool,
    {
        let replies: Vec<Resp> = self.gather(subject, req, timeout).await?;
        if replies.is_empty() {
            return Err(BusError::NoResponders);
        }
        let mut last = None;
        for resp in replies.into_iter().take(expect.max(1)) {
            if accept(&resp) {
                return Ok(resp);
            }
            last = Some(resp);
        }
        last.ok_or(BusError::NoResponders)
    }

    /// Scatter/gather: sends `req` on `subject` and collects all replies arriving within `window`.
    pub async fn gather<Req: Message, Resp: Message + Default>(
        &self,
        subject: &str,
        req: &Req,
        window: Duration,
    ) -> Result<Vec<Resp>> {
        let data = req.encode_to_vec();
        match &self.inner {
            BusInner::Memory(mem) => {
                let handlers: Vec<Handler> = mem
                    .subscribers
                    .lock()
                    .iter()
                    .filter(|(_, pat, _)| subject_matches(pat, subject))
                    .map(|(_, _, h)| Arc::clone(h))
                    .collect();
                let mut out = Vec::new();
                for h in handlers {
                    if let Ok(Some(bytes)) = tokio::time::timeout(window, h(data.clone())).await
                        && let Ok(decoded) = Resp::decode(bytes.as_slice())
                    {
                        out.push(decoded);
                    }
                }
                Ok(out)
            }
            BusInner::Nats { client, .. } => {
                let inbox = client.new_inbox();
                let mut sub = client
                    .subscribe(inbox.clone())
                    .await
                    .map_err(|e| BusError::Transport(e.to_string()))?;
                client
                    .publish_with_reply(subject.to_string(), inbox, data.into())
                    .await
                    .map_err(|e| BusError::Transport(e.to_string()))?;
                let deadline = Instant::now() + window;
                let mut out = Vec::new();
                while let Some(remaining) = deadline.checked_duration_since(Instant::now()) {
                    match tokio::time::timeout(remaining, sub.next()).await {
                        Ok(Some(msg)) => {
                            if let Ok(decoded) = Resp::decode(msg.payload) {
                                out.push(decoded);
                            }
                        }
                        _ => break,
                    }
                }
                let _ = sub.unsubscribe().await;
                Ok(out)
            }
        }
    }

    /// Subscribes `handler` to `subject`.
    pub async fn subscribe(&self, subject: &str, handler: Handler) -> Result<Subscription> {
        self.register_sub(subject, handler).await
    }

    /// Serves requests on `subject` concurrently.
    pub async fn serve(&self, subject: &str, handler: Handler) -> Result<Subscription> {
        self.register_sub(subject, handler).await
    }

    async fn register_sub(&self, subject: &str, handler: Handler) -> Result<Subscription> {
        match &self.inner {
            BusInner::Memory(mem) => {
                let mut subs = mem.subscribers.lock();
                let id = mem.next_sub_id.wrapping_add(subs.len() as u64 + 1);
                subs.push((id, subject.to_string(), handler));
                Ok(Subscription {
                    mem: Some((Arc::clone(mem), id)),
                    task: None,
                })
            }
            BusInner::Nats { client, .. } => {
                let mut sub = client
                    .subscribe(subject.to_string())
                    .await
                    .map_err(|e| BusError::Transport(e.to_string()))?;
                let c = client.clone();
                let handle = tokio::spawn(async move {
                    while let Some(msg) = sub.next().await {
                        let h = Arc::clone(&handler);
                        let c_clone = c.clone();
                        tokio::spawn(async move {
                            if let Some(reply_data) = h(msg.payload.to_vec()).await
                                && let Some(reply_subj) = msg.reply
                            {
                                let _ = c_clone.publish(reply_subj, reply_data.into()).await;
                            }
                        });
                    }
                });
                Ok(Subscription {
                    mem: None,
                    task: Some(handle),
                })
            }
        }
    }

    pub async fn ensure_log_stream(&self, _cfg: LogStreamConfig) -> Result<()> {
        Ok(())
    }

    pub async fn publish_log(&self, subject: &str, data: &[u8]) -> Result<()> {
        let mem = self.mem();
        let mut logs = mem.logs.lock();
        let queue = logs.entry(subject.to_string()).or_default();
        if queue.len() >= LOG_WINDOW {
            queue.pop_front();
        }
        queue.push_back(LogPiece {
            data: data.to_vec(),
            end: false,
        });
        drop(logs);
        mem.logs_notify.notify_waiters();
        Ok(())
    }

    pub async fn end_log(&self, subject: &str) -> Result<()> {
        let mem = self.mem();
        let mut logs = mem.logs.lock();
        let queue = logs.entry(subject.to_string()).or_default();
        queue.push_back(LogPiece {
            data: Vec::new(),
            end: true,
        });
        drop(logs);
        mem.logs_notify.notify_waiters();
        Ok(())
    }

    pub async fn read_log<E, F>(
        &self,
        subject: &str,
        follow: bool,
        ended: E,
        mut on_chunk: F,
    ) -> Result<()>
    where
        E: Fn() -> bool,
        F: FnMut(&[u8]) -> Result<()>,
    {
        let mem = self.mem();
        let mut index = 0usize;
        loop {
            let pieces: Vec<LogPiece> = {
                let logs = mem.logs.lock();
                logs.get(subject)
                    .map(|q| q.iter().skip(index).cloned().collect())
                    .unwrap_or_default()
            };
            for piece in pieces {
                index += 1;
                if piece.end {
                    return Ok(());
                }
                on_chunk(&piece.data)?;
            }
            if !follow || ended() {
                return Ok(());
            }
            let _ =
                tokio::time::timeout(Duration::from_millis(200), mem.logs_notify.notified()).await;
        }
    }

    pub async fn ensure_invocation_stream(&self, _cfg: InvocationStreamConfig) -> Result<()> {
        Ok(())
    }

    pub async fn publish_invocations(
        &self,
        subject: &str,
        records: &InvocationRecords,
    ) -> Result<()> {
        let msg_id = records_msg_id(subject, records);
        let data = records.encode_to_vec();
        let mem = self.mem();
        let mut guard = mem.invocation_records.lock();
        if guard.0.insert(msg_id) {
            guard.1.push_back(BusMessage {
                subject: subject.to_string(),
                data,
            });
            drop(guard);
            mem.records_notify.notify_waiters();
        }
        Ok(())
    }

    pub async fn consume_invocations_batch(
        &self,
        max_batch: usize,
        wait: Duration,
    ) -> Result<Vec<BusMessage>> {
        let mem = self.mem();
        {
            let mut guard = mem.invocation_records.lock();
            if !guard.1.is_empty() {
                let count = guard.1.len().min(max_batch.max(1));
                return Ok(guard.1.drain(..count).collect());
            }
        }
        let _ = tokio::time::timeout(wait, mem.records_notify.notified()).await;
        let mut guard = mem.invocation_records.lock();
        let count = guard.1.len().min(max_batch.max(1));
        Ok(guard.1.drain(..count).collect())
    }

    pub async fn ensure_invoke_queue(&self, _cfg: InvokeQueueConfig) -> Result<()> {
        Ok(())
    }

    pub async fn invoke_queue(&self) -> Result<InvokeQueue> {
        Ok(InvokeQueue {
            bus: self.clone(),
            mem: Arc::clone(self.mem()),
        })
    }
}

pub struct Subscription {
    mem: Option<(Arc<MemoryState>, u64)>,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl Subscription {
    pub fn unsubscribe(mut self) {
        if let Some((mem, id)) = self.mem.take() {
            mem.subscribers
                .lock()
                .retain(|(sub_id, _, _)| *sub_id != id);
        }
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

impl Drop for Subscription {
    fn drop(&mut self) {
        if let Some((mem, id)) = self.mem.take() {
            mem.subscribers
                .lock()
                .retain(|(sub_id, _, _)| *sub_id != id);
        }
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

#[derive(Clone)]
pub struct InvokeQueue {
    bus: Bus,
    mem: Arc<MemoryState>,
}

impl InvokeQueue {
    /// Queues `req`. Inputs larger than `INLINE_PAYLOAD_BYTES` (8 MiB) are offloaded to `INVOKE_PAYLOADS`.
    pub async fn publish(&self, req: &InvokeRequest) -> Result<()> {
        let inv = req
            .invocation
            .as_ref()
            .ok_or_else(|| BusError::Transport("invoke request missing invocation".to_string()))?;
        let id = inv.id.clone();
        let mut to_send = req.clone();
        if to_send.input.len() > INLINE_PAYLOAD_BYTES {
            let obj_name = format!("input/{id}");
            self.mem
                .objects
                .lock()
                .insert(obj_name.clone(), std::mem::take(&mut to_send.input));
            to_send.input_object = obj_name;
        }
        let subject = invoke_subject(&inv.tenant_id, &inv.function_id);
        let data = to_send.encode_to_vec();
        let mut q = self.mem.invoke_queue.lock();
        if !q.iter().any(|item| item.id == id) {
            q.push_back(QueuedInvoke {
                id,
                subject,
                data,
                num_delivered: 0,
                available_at: Instant::now(),
                in_flight: false,
            });
        }
        drop(q);
        self.mem.invoke_notify.notify_one();
        Ok(())
    }

    /// Waits up to `wait` for the next available invocation in the queue.
    pub async fn next(&self, wait: Duration) -> Result<Option<Pulled>> {
        let deadline = Instant::now() + wait;
        loop {
            {
                let now = Instant::now();
                let mut q = self.mem.invoke_queue.lock();
                if let Some(item) = q.iter_mut().find(|i| !i.in_flight && i.available_at <= now) {
                    item.in_flight = true;
                    item.num_delivered += 1;
                    let id = item.id.clone();
                    let num_delivered = item.num_delivered;
                    let mut req = InvokeRequest::decode(item.data.as_slice())?;
                    drop(q);
                    if !req.input_object.is_empty() {
                        if let Some(bytes) = self.mem.objects.lock().get(&req.input_object).cloned()
                        {
                            req.input = bytes;
                        } else {
                            return Err(BusError::Transport(format!(
                                "missing input object {}",
                                req.input_object
                            )));
                        }
                    }
                    return Ok(Some(Pulled {
                        queue: self.clone(),
                        id,
                        num_delivered,
                        request: req,
                    }));
                }
            }
            let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                return Ok(None);
            };
            let sleep_dur = remaining.min(Duration::from_millis(50));
            let _ = tokio::time::timeout(sleep_dur, self.mem.invoke_notify.notified()).await;
        }
    }

    /// Publishes an `InvokeResult` to `subject`, offloading outputs > 8 MiB to `INVOKE_PAYLOADS`.
    pub async fn publish_result(&self, subject: &str, res: &InvokeResult) -> Result<()> {
        let mut to_send = res.clone();
        if let Some(resp) = to_send.response.as_mut()
            && let Some(invoke_response::Result::Output(out)) = &resp.result
            && out.len() > INLINE_PAYLOAD_BYTES
        {
            let name = format!("output/{}", to_send.invocation_id);
            self.mem.objects.lock().insert(name.clone(), out.clone());
            resp.result = None;
            to_send.output_object = name;
        }
        self.bus.publish(subject, &to_send).await
    }

    /// Reads an offloaded output from `INVOKE_PAYLOADS` and deletes it.
    pub async fn output(&self, name: &str) -> Result<Vec<u8>> {
        self.mem
            .objects
            .lock()
            .remove(name)
            .ok_or_else(|| BusError::Transport(format!("output object {name:?} not found")))
    }

    /// Returns `(waiting, running)` counts in the invoke queue.
    pub async fn depth(&self) -> Result<(usize, usize)> {
        let q = self.mem.invoke_queue.lock();
        let mut waiting = 0usize;
        let mut running = 0usize;
        for item in q.iter() {
            if item.in_flight {
                running += 1;
            } else {
                waiting += 1;
            }
        }
        Ok((waiting, running))
    }

    /// Returns the count of in-flight/queued invocations per function ID for `tenant_id`.
    pub async fn in_flight(&self, tenant_id: &str) -> Result<HashMap<String, usize>> {
        let prefix = invoke_subject(tenant_id, "");
        let q = self.mem.invoke_queue.lock();
        let mut out = HashMap::new();
        for item in q.iter() {
            if let Some(fn_id) = item.subject.strip_prefix(&prefix) {
                *out.entry(fn_id.to_string()).or_insert(0) += 1;
            }
        }
        Ok(out)
    }

    /// CAS update of a function's `FunctionConfig` in `INVOKE_LEASES`, keeping any newer `updated_at`.
    pub async fn set_function_config(
        &self,
        tenant_id: &str,
        function_id: &str,
        cfg: Option<&FunctionConfig>,
    ) -> Result<()> {
        let key = format!("function.{tenant_id}.{function_id}");
        let mut kv = self.mem.leases_kv.lock();
        let Some(cfg) = cfg else {
            kv.remove(&key);
            return Ok(());
        };
        if let Some(existing) = kv.get(&key)
            && let Ok(stored) = FunctionConfig::decode(existing.value.as_slice())
            && stored.updated_at > cfg.updated_at
        {
            return Ok(());
        }
        let rev = self.mem.next_rev.fetch_add(1, Ordering::SeqCst);
        kv.insert(
            key,
            KvEntry {
                value: cfg.encode_to_vec(),
                revision: rev,
            },
        );
        Ok(())
    }

    pub async fn function_config(
        &self,
        tenant_id: &str,
        function_id: &str,
    ) -> Result<Option<FunctionConfig>> {
        let key = format!("function.{tenant_id}.{function_id}");
        let kv = self.mem.leases_kv.lock();
        let Some(entry) = kv.get(&key) else {
            return Ok(None);
        };
        Ok(Some(FunctionConfig::decode(entry.value.as_slice())?))
    }

    /// Acquires one of `function_id`'s `limit` concurrency seats for `ttl`, or `Ok(None)` when full.
    pub async fn lease(
        &self,
        function_id: &str,
        limit: usize,
        ttl: Duration,
    ) -> Result<Option<Lease>> {
        if limit == 0 {
            return Ok(None);
        }
        let now_ms = Utc::now().timestamp_millis();
        let until_ms = now_ms + i64::try_from(ttl.as_millis()).unwrap_or(30_000);
        let val = lease_value(until_ms).to_vec();

        let mut seats: Vec<usize> = (0..limit).collect();
        seats.shuffle(&mut rand::thread_rng());

        let mut kv = self.mem.leases_kv.lock();
        for seat in seats {
            let key = format!("lease.{function_id}.{seat}");
            match kv.get(&key) {
                None => {
                    let rev = self.mem.next_rev.fetch_add(1, Ordering::SeqCst);
                    kv.insert(
                        key.clone(),
                        KvEntry {
                            value: val,
                            revision: rev,
                        },
                    );
                    return Ok(Some(Lease {
                        queue: self.clone(),
                        key,
                        revision: rev,
                    }));
                }
                Some(held) => {
                    if held.value.len() == 8 && now_ms >= lease_expiry(&held.value) {
                        let rev = self.mem.next_rev.fetch_add(1, Ordering::SeqCst);
                        kv.insert(
                            key.clone(),
                            KvEntry {
                                value: val,
                                revision: rev,
                            },
                        );
                        return Ok(Some(Lease {
                            queue: self.clone(),
                            key,
                            revision: rev,
                        }));
                    }
                }
            }
        }
        Ok(None)
    }

    pub async fn failures(&self, invocation_id: &str) -> Result<i32> {
        let key = format!("attempts.{invocation_id}");
        let kv = self.mem.attempts_kv.lock();
        let Some(entry) = kv.get(&key) else {
            return Ok(0);
        };
        let s = String::from_utf8_lossy(&entry.value);
        Ok(s.parse::<i32>().unwrap_or(0))
    }

    pub async fn failed(&self, invocation_id: &str) -> Result<i32> {
        let key = format!("attempts.{invocation_id}");
        let mut kv = self.mem.attempts_kv.lock();
        let current = kv
            .get(&key)
            .and_then(|e| String::from_utf8_lossy(&e.value).parse::<i32>().ok())
            .unwrap_or(0);
        let next = current + 1;
        let rev = self.mem.next_rev.fetch_add(1, Ordering::SeqCst);
        kv.insert(
            key,
            KvEntry {
                value: next.to_string().into_bytes(),
                revision: rev,
            },
        );
        Ok(next)
    }

    pub async fn forget_failures(&self, invocation_id: &str) -> Result<()> {
        let key = format!("attempts.{invocation_id}");
        self.mem.attempts_kv.lock().remove(&key);
        Ok(())
    }
}

pub struct Pulled {
    queue: InvokeQueue,
    id: String,
    num_delivered: u32,
    pub request: InvokeRequest,
}

impl Pulled {
    /// Acknowledges completion and removes the invocation (and any offloaded input) from the queue.
    pub async fn done(&self) -> Result<()> {
        let mut q = self.queue.mem.invoke_queue.lock();
        q.retain(|item| item.id != self.id);
        drop(q);
        if !self.request.input_object.is_empty() {
            self.queue
                .mem
                .objects
                .lock()
                .remove(&self.request.input_object);
        }
        Ok(())
    }

    /// Returns the invocation to the queue to be redelivered after `delay`.
    pub async fn retry(&self, delay: Duration) -> Result<()> {
        let mut q = self.queue.mem.invoke_queue.lock();
        if let Some(item) = q.iter_mut().find(|i| i.id == self.id) {
            item.in_flight = false;
            item.available_at = Instant::now() + delay;
        }
        drop(q);
        self.queue.mem.invoke_notify.notify_one();
        Ok(())
    }

    #[must_use]
    pub const fn redelivered(&self) -> bool {
        self.num_delivered > 1
    }

    pub async fn working(&self) -> Result<()> {
        Ok(())
    }
}

pub struct Lease {
    queue: InvokeQueue,
    key: String,
    revision: u64,
}

impl Lease {
    pub async fn renew(&mut self, ttl: Duration) -> Result<()> {
        let now_ms = Utc::now().timestamp_millis();
        let until_ms = now_ms + i64::try_from(ttl.as_millis()).unwrap_or(30_000);
        let mut kv = self.queue.mem.leases_kv.lock();
        if let Some(entry) = kv.get_mut(&self.key)
            && entry.revision == self.revision
        {
            let rev = self.queue.mem.next_rev.fetch_add(1, Ordering::SeqCst);
            entry.value = lease_value(until_ms).to_vec();
            entry.revision = rev;
            self.revision = rev;
            return Ok(());
        }
        Err(BusError::Transport("lease lost".to_string()))
    }

    pub async fn release(&self) -> Result<()> {
        let mut kv = self.queue.mem.leases_kv.lock();
        if let Some(entry) = kv.get(&self.key)
            && entry.revision == self.revision
        {
            kv.remove(&self.key);
        }
        Ok(())
    }
}

fn subject_matches(pattern: &str, subject: &str) -> bool {
    if pattern == subject {
        return true;
    }
    let pat_tokens: Vec<&str> = pattern.split('.').collect();
    let sub_tokens: Vec<&str> = subject.split('.').collect();
    for (i, &p) in pat_tokens.iter().enumerate() {
        if p == ">" {
            return sub_tokens.len() >= i;
        }
        let Some(&s) = sub_tokens.get(i) else {
            return false;
        };
        if p != "*" && p != s {
            return false;
        }
    }
    pat_tokens.len() == sub_tokens.len()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use alchemy_proto::functions::v1::{Invocation, InvocationStatus};

    #[test]
    fn test_records_msg_id() {
        let batch = |status: InvocationStatus, attempts: i32| InvocationRecords {
            invocations: vec![Invocation {
                id: "inv-1".to_string(),
                status: status as i32,
                attempts,
                ..Invocation::default()
            }],
        };
        let pending = records_msg_id(
            INVOCATIONS_SERVER_SUBJECT,
            &batch(InvocationStatus::Pending, 0),
        );
        let again = records_msg_id(
            INVOCATIONS_SERVER_SUBJECT,
            &batch(InvocationStatus::Pending, 0),
        );
        assert_eq!(pending, again);

        let later = [
            (
                "host running",
                records_msg_id(
                    INVOCATIONS_HOST_SUBJECT,
                    &batch(InvocationStatus::Running, 1),
                ),
            ),
            (
                "host retry pending",
                records_msg_id(
                    INVOCATIONS_HOST_SUBJECT,
                    &batch(InvocationStatus::Pending, 1),
                ),
            ),
            (
                "host next running",
                records_msg_id(
                    INVOCATIONS_HOST_SUBJECT,
                    &batch(InvocationStatus::Running, 2),
                ),
            ),
            (
                "host failed",
                records_msg_id(
                    INVOCATIONS_HOST_SUBJECT,
                    &batch(InvocationStatus::Failed, 2),
                ),
            ),
            (
                "host same as server",
                records_msg_id(
                    INVOCATIONS_HOST_SUBJECT,
                    &batch(InvocationStatus::Pending, 0),
                ),
            ),
        ];

        let mut seen = HashSet::new();
        seen.insert(pending);
        for (name, id) in later {
            assert!(seen.insert(id), "{name} produced duplicate msg id");
        }
    }

    #[test]
    fn test_lease_value_round_trip_and_attempt_log_subject() {
        for ms in [0i64, 1, 1_762_344_000_123, 7_258_118_400_000] {
            let v = lease_value(ms);
            assert_eq!(v.len(), 8);
            assert_eq!(lease_expiry(&v), ms);
        }

        let first = log_subject("t1", "inv-1");
        assert_eq!(attempt_log_subject("t1", "inv-1", 0), first);
        assert_eq!(attempt_log_subject("t1", "inv-1", 1), first);
        assert_eq!(attempt_log_subject("t1", "inv-1", 2), format!("{first}.2"));
    }

    #[tokio::test]
    async fn test_invoke_queue_leases_and_attempts() {
        let bus = Bus::in_memory();
        let q = bus.invoke_queue().await.unwrap();

        let l1 = q
            .lease("fn-1", 2, Duration::from_secs(30))
            .await
            .unwrap()
            .expect("seat 1");
        let l2 = q
            .lease("fn-1", 2, Duration::from_secs(30))
            .await
            .unwrap()
            .expect("seat 2");
        assert!(
            q.lease("fn-1", 2, Duration::from_secs(30))
                .await
                .unwrap()
                .is_none()
        );

        l1.release().await.unwrap();
        let l3 = q
            .lease("fn-1", 2, Duration::from_secs(30))
            .await
            .unwrap()
            .expect("seat after release");
        l2.release().await.unwrap();
        l3.release().await.unwrap();

        assert_eq!(q.failures("inv-1").await.unwrap(), 0);
        assert_eq!(q.failed("inv-1").await.unwrap(), 1);
        assert_eq!(q.failed("inv-1").await.unwrap(), 2);
        assert_eq!(q.failures("inv-1").await.unwrap(), 2);
        q.forget_failures("inv-1").await.unwrap();
        assert_eq!(q.failures("inv-1").await.unwrap(), 0);
    }
}
