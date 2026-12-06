//! Mock and in-process/subprocess fallback drivers for non-KVM CI and integration testing.

use std::collections::HashSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use alchemy_proto::functions::v1::{FunctionSpec, InvocationProtocol, Resources, StartKind};
use alchemy_proto::supervisor::v1::{
    Failure, FailureKind, InvokeRequest, InvokeResult, invoke_result,
};
use alchemy_supervisor::Service as SupervisorServiceImpl;
use async_trait::async_trait;
use parking_lot::Mutex;
use sha2::{Digest, Sha256};

use crate::{Artifact, Driver, HostInfo, Instance, Layer, Result, supervisor_protocol};

pub type HandlerFn = Arc<
    dyn Fn(&InvokeRequest, &mut (dyn for<'a> FnMut(&'a [u8]) + Send)) -> Result<InvokeResult>
        + Send
        + Sync,
>;

/// Configurable mock/process driver for testing `alchemy-host` and `alchemy-server` without `/dev/kvm`.
#[derive(Clone)]
pub struct MockDriver {
    next_id: Arc<AtomicU64>,
    snapshots: Arc<Mutex<HashSet<String>>>,
    keeps: Arc<Mutex<Vec<Vec<Artifact>>>>,
    handler: HandlerFn,
    use_supervisor_exec: bool,
}

impl Default for MockDriver {
    fn default() -> Self {
        Self::new_echo()
    }
}

impl MockDriver {
    /// Creates a `MockDriver` whose instances echo the request input back as output.
    #[must_use]
    pub fn new() -> Self {
        Self::new_echo()
    }

    /// Creates a `MockDriver` whose instances echo the request input back as output.
    #[must_use]
    pub fn new_echo() -> Self {
        Self::with_handler(Arc::new(|req, on_log| {
            on_log(b"mock stderr log\n");
            Ok(InvokeResult {
                run_us: 100,
                result: Some(invoke_result::Result::Output(req.input.clone())),
            })
        }))
    }

    /// Creates a `MockDriver` that delegates `Start` and `Invoke` to `alchemy_supervisor::Service`,
    /// executing real local processes without requiring KVM.
    #[must_use]
    pub fn new_process_driver() -> Self {
        let mut d = Self::new_echo();
        d.use_supervisor_exec = true;
        d
    }

    #[must_use]
    pub fn with_handler(handler: HandlerFn) -> Self {
        Self {
            next_id: Arc::new(AtomicU64::new(1)),
            snapshots: Arc::new(Mutex::new(HashSet::new())),
            keeps: Arc::new(Mutex::new(Vec::new())),
            handler,
            use_supervisor_exec: false,
        }
    }

    #[must_use]
    pub fn recorded_keeps(&self) -> Vec<Vec<Artifact>> {
        self.keeps.lock().clone()
    }
}

struct MockInstance {
    id: String,
    handler: HandlerFn,
    supervisor: Option<SupervisorServiceImpl>,
}

#[async_trait]
impl Instance for MockInstance {
    fn id(&self) -> &str {
        &self.id
    }

    async fn invoke(
        &self,
        req: InvokeRequest,
        on_log: &mut (dyn for<'a> FnMut(&'a [u8]) + Send),
    ) -> Result<InvokeResult> {
        if let Some(sup) = &self.supervisor {
            return sup
                .invoke_direct(req, |chunk| on_log(&chunk))
                .await
                .map_err(|e| crate::DriverError::Runtime(e.to_string()));
        }
        (self.handler)(&req, on_log)
    }

    async fn release(&self) {}
}

#[async_trait]
impl Driver for MockDriver {
    async fn build(
        &self,
        spec: &FunctionSpec,
        resources: &Resources,
        layers: Vec<Layer>,
    ) -> Result<Artifact> {
        let digest = format!(
            "sha256:{}",
            hex::encode(Sha256::digest(spec.image.as_bytes()))
        );
        let mut layer_digests = Vec::with_capacity(layers.len());
        for l in layers {
            let _ = (l.open)()?;
            layer_digests.push(l.sha256);
        }
        let argv = if spec.command.is_empty() {
            vec!["sh".to_string(), "-c".to_string(), "cat".to_string()]
        } else {
            spec.command.clone()
        };
        let proto = InvocationProtocol::try_from(spec.protocol).unwrap_or(InvocationProtocol::Exec);
        Ok(Artifact {
            id: String::new(),
            image: spec.image.clone(),
            digest,
            layers: layer_digests,
            rootfs_bytes: 1024 * 1024,
            argv,
            env: spec.env.clone(),
            working_dir: String::new(),
            protocol: supervisor_protocol(proto),
            vcpus: resources.vcpus.max(1),
            memory_mib: resources.memory_mib.max(64),
            egress: false,
        })
    }

    async fn snapshot(&self, artifact: &Artifact) -> Result<()> {
        if !artifact.id.is_empty() {
            self.snapshots.lock().insert(artifact.id.clone());
        }
        Ok(())
    }

    async fn acquire(&self, artifact: &Artifact) -> Result<(Arc<dyn Instance>, StartKind)> {
        let n = self.next_id.fetch_add(1, Ordering::SeqCst);
        let id = format!("mock-{n:04x}");
        let start_kind = if self.snapshots.lock().contains(&artifact.id) {
            StartKind::SnapshotRestore
        } else {
            StartKind::ColdBoot
        };
        let supervisor = if self.use_supervisor_exec {
            let sup = SupervisorServiceImpl::new();
            sup.start_direct(&artifact.start_request())
                .map_err(|e| crate::DriverError::Runtime(e.to_string()))?;
            Some(sup)
        } else {
            None
        };
        let inst = Arc::new(MockInstance {
            id,
            handler: Arc::clone(&self.handler),
            supervisor,
        });
        Ok((inst, start_kind))
    }

    async fn forget(&self, artifact: &Artifact, keep: &[Artifact]) -> Result<()> {
        self.snapshots.lock().remove(&artifact.id);
        self.keeps.lock().push(keep.to_vec());
        Ok(())
    }

    async fn info(&self) -> HostInfo {
        HostInfo {
            firecracker_version: "Firecracker v1.10.0-mock".to_string(),
            kernel: "vmlinux-mock".to_string(),
            rootfs_cache_bytes: 1024 * 1024,
            rootfs_cache_images: 1,
        }
    }
}

/// Helper to construct a raised `Failure` result in tests.
#[must_use]
pub fn raised_failure(message: impl Into<String>, error_type: impl Into<String>) -> InvokeResult {
    InvokeResult {
        run_us: 50,
        result: Some(invoke_result::Result::Failure(Failure {
            kind: FailureKind::Raised as i32,
            message: message.into(),
            r#type: error_type.into(),
            exit_code: 0,
        })),
    }
}
