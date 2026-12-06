//! Package `alchemy-driver` is the seam between the host daemon and whatever actually
//! runs function code: `firecracker::Driver` for KVM microVMs, and `mock::MockDriver` /
//! `mock::ProcessDriver` for non-KVM CI and integration testing.

pub mod firecracker;
pub mod mock;

use std::collections::HashMap;
use std::sync::Arc;

use alchemy_proto::functions::v1::{FunctionSpec, InvocationProtocol, Resources, StartKind};
use alchemy_proto::supervisor::v1::{InvokeRequest, InvokeResult, Protocol, StartRequest};
use async_trait::async_trait;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum DriverError {
    #[error("{0}")]
    Config(String),
    #[error("process exited")]
    ProcessExited,
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("{0}")]
    Runtime(String),
}

pub type Result<T> = std::result::Result<T, DriverError>;

/// Built function version ready to boot or restore on a host.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Artifact {
    pub id: String,
    pub image: String,
    pub digest: String,
    pub layers: Vec<String>,
    pub rootfs_bytes: i64,
    pub argv: Vec<String>,
    pub env: HashMap<String, String>,
    pub working_dir: String,
    pub protocol: Protocol,
    pub vcpus: u32,
    pub memory_mib: u32,
    pub egress: bool,
}

impl Artifact {
    #[must_use]
    pub fn start_request(&self) -> StartRequest {
        StartRequest {
            argv: self.argv.clone(),
            env: self.env.clone(),
            working_dir: self.working_dir.clone(),
            protocol: self.protocol as i32,
        }
    }
}

/// Maps public `InvocationProtocol` onto `supervisor::v1::Protocol`.
#[must_use]
pub const fn supervisor_protocol(p: InvocationProtocol) -> Protocol {
    match p {
        InvocationProtocol::Exec => Protocol::Exec,
        InvocationProtocol::RuntimeApi => Protocol::RuntimeApi,
        InvocationProtocol::Unspecified => Protocol::Unspecified,
    }
}

/// A tar archive, plain or gzipped, extracted over an image.
#[derive(Clone)]
pub struct Layer {
    pub sha256: String,
    pub open: Arc<dyn Fn() -> Result<Vec<u8>> + Send + Sync>,
}

/// Host-side metadata reported by the driver in heartbeats.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HostInfo {
    pub firecracker_version: String,
    pub kernel: String,
    pub rootfs_cache_bytes: i64,
    pub rootfs_cache_images: i32,
}

#[async_trait]
pub trait Instance: Send + Sync {
    fn id(&self) -> &str;

    async fn invoke(
        &self,
        req: InvokeRequest,
        on_log: &mut (dyn for<'a> FnMut(&'a [u8]) + Send),
    ) -> Result<InvokeResult>;

    async fn release(&self);
}

#[async_trait]
pub trait Driver: Send + Sync {
    async fn build(
        &self,
        spec: &FunctionSpec,
        resources: &Resources,
        layers: Vec<Layer>,
    ) -> Result<Artifact>;

    async fn snapshot(&self, artifact: &Artifact) -> Result<()>;

    async fn acquire(&self, artifact: &Artifact) -> Result<(Arc<dyn Instance>, StartKind)>;

    async fn forget(&self, artifact: &Artifact, keep: &[Artifact]) -> Result<()>;

    async fn info(&self) -> HostInfo;
}
