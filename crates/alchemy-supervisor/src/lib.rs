//! Package `alchemy-supervisor` implements `SupervisorService`: the guest PID 1 init and
//! function process supervisor inside a Firecracker microVM (or local process sandbox).
#![allow(clippy::result_large_err)]

use std::collections::BTreeMap;
use std::path::Path;
use std::pin::Pin;
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, Instant};

use alchemy_proto::supervisor::v1::supervisor_service_server::SupervisorService;
use alchemy_proto::supervisor::v1::{
    Failure, FailureKind, InvokeRequest, InvokeResponse, InvokeResult, Protocol, StartRequest,
    StartResponse, invoke_response, invoke_result,
};
use parking_lot::Mutex;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Request, Response, Status};

pub const VSOCK_PORT: u32 = 1024;
pub const LAYERS_DEVICE: &str = "/dev/vdb";
pub const MAX_OUTPUT_BYTES: usize = 64 << 20;
pub const STDERR_TAIL_BYTES: usize = 4 << 10;

/// Keeps the first `max` bytes written to it and records whether additional bytes overflowed.
#[derive(Debug, Default)]
pub struct CappedBuffer {
    buf: Vec<u8>,
    max: usize,
    pub overflow: bool,
}

impl CappedBuffer {
    #[must_use]
    pub fn new(max: usize) -> Self {
        Self {
            buf: Vec::new(),
            max,
            overflow: false,
        }
    }

    pub fn write_slice(&mut self, data: &[u8]) {
        let room = self.max.saturating_sub(self.buf.len());
        if data.len() > room {
            self.overflow = true;
            if room > 0 {
                self.buf.extend_from_slice(&data[..room]);
            }
        } else {
            self.buf.extend_from_slice(data);
        }
    }

    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        self.buf
    }
}

/// Keeps the last `max` bytes written to it.
#[derive(Debug, Default, Clone)]
pub struct TailBuffer {
    buf: Vec<u8>,
    max: usize,
}

impl TailBuffer {
    #[must_use]
    pub fn new(max: usize) -> Self {
        Self {
            buf: Vec::new(),
            max,
        }
    }

    pub fn write_slice(&mut self, data: &[u8]) {
        self.buf.extend_from_slice(data);
        if self.buf.len() > self.max {
            let over = self.buf.len() - self.max;
            self.buf.drain(..over);
        }
    }

    #[must_use]
    pub fn as_trimmed_string(&self) -> String {
        String::from_utf8_lossy(&self.buf).trim().to_string()
    }
}

#[derive(Default)]
struct SupervisorState {
    started: bool,
    busy: bool,
    argv: Vec<String>,
    env: Vec<(String, String)>,
    dir: String,
}

#[derive(Clone, Default)]
pub struct Service {
    state: Arc<Mutex<SupervisorState>>,
}

impl Service {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn start_direct(&self, req: &StartRequest) -> std::result::Result<StartResponse, Status> {
        if req.argv.is_empty() {
            return Err(Status::invalid_argument("argv is required"));
        }
        let protocol = Protocol::try_from(req.protocol).unwrap_or(Protocol::Unspecified);
        if protocol != Protocol::Exec {
            return Err(Status::unimplemented(format!(
                "protocol {:?} is not implemented",
                protocol.as_str_name()
            )));
        }

        let mut st = self.state.lock();
        if st.started {
            return Err(Status::failed_precondition("already started"));
        }
        st.started = true;
        st.argv.clone_from(&req.argv);
        st.dir.clone_from(&req.working_dir);
        let sorted: BTreeMap<String, String> = req
            .env
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        st.env = sorted.into_iter().collect();
        Ok(StartResponse { init_us: 0 })
    }

    /// Runs one invocation directly, streaming stderr chunks to `on_log` and returning `InvokeResult`.
    pub async fn invoke_direct<F>(
        &self,
        req: InvokeRequest,
        mut on_log: F,
    ) -> std::result::Result<InvokeResult, Status>
    where
        F: FnMut(Vec<u8>) + Send,
    {
        let (argv, base_env, dir) = {
            let mut st = self.state.lock();
            if !st.started {
                return Err(Status::failed_precondition("not started"));
            }
            if st.busy {
                return Err(Status::failed_precondition(
                    "an invocation is already in flight",
                ));
            }
            st.busy = true;
            (st.argv.clone(), st.env.clone(), st.dir.clone())
        };

        resume(req.host_time_ms);
        let res = exec_process(&argv, &base_env, &dir, &req, &mut on_log).await;
        self.state.lock().busy = false;
        res
    }
}

#[tonic::async_trait]
impl SupervisorService for Service {
    async fn start(
        &self,
        request: Request<StartRequest>,
    ) -> std::result::Result<Response<StartResponse>, Status> {
        let resp = self.start_direct(request.get_ref())?;
        Ok(Response::new(resp))
    }

    type InvokeStream =
        Pin<Box<dyn futures::Stream<Item = std::result::Result<InvokeResponse, Status>> + Send>>;

    async fn invoke(
        &self,
        request: Request<InvokeRequest>,
    ) -> std::result::Result<Response<Self::InvokeStream>, Status> {
        let req = request.into_inner();
        {
            let st = self.state.lock();
            if !st.started {
                return Err(Status::failed_precondition("not started"));
            }
            if st.busy {
                return Err(Status::failed_precondition(
                    "an invocation is already in flight",
                ));
            }
        }

        let svc = self.clone();
        let (tx, rx) = mpsc::channel(64);
        tokio::spawn(async move {
            let log_tx = tx.clone();
            let outcome = svc
                .invoke_direct(req, move |chunk| {
                    let _ = log_tx.try_send(Ok(InvokeResponse {
                        event: Some(invoke_response::Event::Log(chunk)),
                    }));
                })
                .await;
            match outcome {
                Ok(result) => {
                    let _ = tx
                        .send(Ok(InvokeResponse {
                            event: Some(invoke_response::Event::Result(result)),
                        }))
                        .await;
                }
                Err(status) => {
                    let _ = tx.send(Err(status)).await;
                }
            }
        });

        Ok(Response::new(Box::pin(ReceiverStream::new(rx))))
    }
}

async fn exec_process<F>(
    argv: &[String],
    base_env: &[(String, String)],
    dir: &str,
    req: &InvokeRequest,
    on_log: &mut F,
) -> std::result::Result<InvokeResult, Status>
where
    F: FnMut(Vec<u8>) + Send,
{
    let program = look_path(&argv[0], base_env);
    let mut cmd = Command::new(&program);
    if argv.len() > 1 {
        cmd.args(&argv[1..]);
    }
    cmd.env_clear();
    for (k, v) in base_env {
        cmd.env(k, v);
    }
    for (k, v) in &req.env {
        cmd.env(k, v);
    }
    if !dir.is_empty() {
        cmd.current_dir(dir);
    }
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    #[cfg(unix)]
    cmd.process_group(0);

    let start = Instant::now();
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            return Ok(InvokeResult {
                run_us: i64::try_from(start.elapsed().as_micros()).unwrap_or(0),
                result: Some(failure(
                    FailureKind::Crashed,
                    format!("function could not be run: {e}"),
                    -1,
                )),
            });
        }
    };

    if let Some(mut stdin) = child.stdin.take() {
        let input_data = req.input.clone();
        tokio::spawn(async move {
            let _ = stdin.write_all(&input_data).await;
            let _ = stdin.shutdown().await;
        });
    }

    let mut stdout_pipe = child.stdout.take();
    let mut stderr_pipe = child.stderr.take();

    let stdout_task = tokio::spawn(async move {
        let mut capped = CappedBuffer::new(MAX_OUTPUT_BYTES);
        if let Some(ref mut out) = stdout_pipe {
            let mut buf = [0u8; 16 * 1024];
            while let Ok(n) = out.read(&mut buf).await {
                if n == 0 {
                    break;
                }
                capped.write_slice(&buf[..n]);
            }
        }
        capped
    });

    let (stderr_tx, mut stderr_rx) = mpsc::unbounded_channel::<Vec<u8>>();
    let stderr_task = tokio::spawn(async move {
        let mut tail = TailBuffer::new(STDERR_TAIL_BYTES);
        if let Some(ref mut err_pipe) = stderr_pipe {
            let mut buf = [0u8; 16 * 1024];
            while let Ok(n) = err_pipe.read(&mut buf).await {
                if n == 0 {
                    break;
                }
                tail.write_slice(&buf[..n]);
                let _ = stderr_tx.send(buf[..n].to_vec());
            }
        }
        tail
    });

    let timeout_dur = if req.timeout_ms > 0 {
        Some(Duration::from_millis(
            u64::try_from(req.timeout_ms).unwrap_or(30_000),
        ))
    } else {
        None
    };

    let wait_res = if let Some(dur) = timeout_dur {
        tokio::time::timeout(dur, child.wait()).await
    } else {
        Ok(child.wait().await)
    };

    if wait_res.is_err() {
        let _ = child.kill().await;
    }

    let capped_stdout = stdout_task
        .await
        .unwrap_or_else(|_| CappedBuffer::new(MAX_OUTPUT_BYTES));
    let tail_stderr = stderr_task
        .await
        .unwrap_or_else(|_| TailBuffer::new(STDERR_TAIL_BYTES));
    while let Ok(chunk) = stderr_rx.try_recv() {
        on_log(chunk);
    }

    let run_us = i64::try_from(start.elapsed().as_micros())
        .unwrap_or(1)
        .max(1);
    sweep();

    let result = match wait_res {
        Err(_) => Some(failure(
            FailureKind::Timeout,
            format!("function exceeded its {}ms timeout", req.timeout_ms),
            0,
        )),
        Ok(Err(e)) => Some(failure(
            FailureKind::Crashed,
            format!("function could not be run: {e}"),
            -1,
        )),
        Ok(Ok(status)) if !status.success() => {
            let code = status.code().unwrap_or(1);
            Some(failure(
                FailureKind::Crashed,
                format!(
                    "function exited with status {code}: {}",
                    tail_stderr.as_trimmed_string()
                ),
                code,
            ))
        }
        Ok(Ok(_)) if capped_stdout.overflow => Some(failure(
            FailureKind::Crashed,
            format!("function output exceeds {MAX_OUTPUT_BYTES} bytes"),
            0,
        )),
        Ok(Ok(_)) => Some(invoke_result::Result::Output(capped_stdout.into_bytes())),
    };

    Ok(InvokeResult { run_us, result })
}

fn failure(kind: FailureKind, message: String, exit_code: i32) -> invoke_result::Result {
    invoke_result::Result::Failure(Failure {
        kind: kind as i32,
        message,
        r#type: String::new(),
        exit_code,
    })
}

/// Resolves `name` in the `PATH` entry of `env`, returning `name` unchanged if it contains `/` or is not found.
#[must_use]
pub fn look_path(name: &str, env: &[(String, String)]) -> String {
    if name.contains('/') {
        return name.to_string();
    }
    for (k, v) in env {
        if k == "PATH" {
            for dir in v.split(':') {
                let candidate = Path::new(dir).join(name);
                if let Ok(meta) = std::fs::metadata(&candidate)
                    && meta.is_file()
                {
                    return candidate.to_string_lossy().to_string();
                }
            }
        }
    }
    name.to_string()
}

/// Initializes the guest filesystem when running as PID 1 inside a Firecracker microVM.
pub fn init_guest() -> std::io::Result<()> {
    if std::process::id() != 1 {
        return Ok(());
    }
    for dir in ["/proc", "/sys", "/tmp", "/run"] {
        let _ = std::fs::create_dir_all(dir);
    }
    use_kernel_dns();
    Ok(())
}

fn use_kernel_dns() {
    if let Ok(pnp) = std::fs::read("/proc/net/pnp")
        && pnp.windows(b"nameserver".len()).any(|w| w == b"nameserver")
    {
        let _ = std::fs::write("/etc/resolv.conf", pnp);
    }
}

fn resume(_host_time_ms: i64) {
    if std::process::id() != 1 {
        return;
    }
    if let Ok(mut hwrng) = std::fs::File::open("/dev/hwrng") {
        use std::io::{Read, Write};
        let mut seed = [0u8; 64];
        if let Ok(n) = hwrng.read(&mut seed)
            && n > 0
            && let Ok(mut urandom) = std::fs::OpenOptions::new().write(true).open("/dev/urandom")
        {
            let _ = urandom.write_all(&seed[..n]);
        }
    }
}

fn sweep() {
    let _ = std::process::id();
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_supervisor_start_and_invoke_exec() {
        let svc = Service::new();
        let mut env = std::collections::HashMap::new();
        env.insert(
            "PATH".to_string(),
            "/usr/bin:/bin:/usr/local/bin".to_string(),
        );
        svc.start_direct(&StartRequest {
            argv: vec![
                "sh".to_string(),
                "-c".to_string(),
                "echo 'log line' >&2; cat".to_string(),
            ],
            env,
            working_dir: String::new(),
            protocol: Protocol::Exec as i32,
        })
        .unwrap();

        let mut logs = Vec::new();
        let res = svc
            .invoke_direct(
                InvokeRequest {
                    invocation_id: "inv-1".to_string(),
                    input: b"{\"ok\":true}".to_vec(),
                    timeout_ms: 5000,
                    host_time_ms: 0,
                    env: std::collections::HashMap::new(),
                },
                |chunk| logs.extend_from_slice(&chunk),
            )
            .await
            .unwrap();

        assert_eq!(String::from_utf8_lossy(&logs).trim(), "log line");
        match res.result {
            Some(invoke_result::Result::Output(out)) => assert_eq!(out, b"{\"ok\":true}"),
            other => panic!("unexpected result: {other:?}"),
        }
    }
}
