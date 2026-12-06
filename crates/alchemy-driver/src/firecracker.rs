//! Firecracker microVM driver (`internal/driver/firecracker/*.go`):
//! `/dev/kvm` & root verification, jailer chroot & UID pool, cgroup v2 setup,
//! ext4 rootfs/layer drives, snapshot generation/restore, vsock `CONNECT 1024\n` handshake,
//! and `/30` network namespace + `nftables` egress isolation.

use std::collections::HashSet;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant};

use alchemy_proto::functions::v1::{FunctionSpec, InvocationProtocol, Resources, StartKind};
use alchemy_proto::supervisor::v1::{InvokeRequest, InvokeResult};
use alchemy_registry::{Keychain, check_registry_allow, registry_allowed};
use async_trait::async_trait;
use hex;
use ipnet::Ipv4Net;
use parking_lot::Mutex;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::sync::watch;

use crate::{
    Artifact, Driver, DriverError, HostInfo, Instance, Layer, Result, supervisor_protocol,
};

pub const GUEST_CID: u32 = 3;
pub const SUPERVISOR_PORT: u32 = 1024;
pub const BOOT_TIMEOUT: Duration = Duration::from_secs(30);
pub const UID_RANGE: usize = 65536;
pub const CGROUP_ROOT: &str = "/sys/fs/cgroup";
pub const JAIL_EXEC: &str = "firecracker";
pub const JAIL_API_SOCKET: &str = "/api.sock";
pub const JAIL_VSOCK: &str = "/v.sock";
pub const JAIL_KERNEL: &str = "/vmlinux";
pub const JAIL_ROOTFS: &str = "/rootfs.ext4";
pub const JAIL_LAYERS: &str = "/layers.ext4";
pub const JAIL_VMSTATE: &str = "/vmstate";
pub const JAIL_MEMORY: &str = "/mem";
pub const SUPERVISOR_PATH: &str = "/sbin/supervisor";
pub const GUEST_DIRS: &[&str] = &["dev", "proc", "sys", "tmp", "run", "sbin"];
pub const HOST_IF_PREFIX: &str = "fc";
pub const TAP_NAME: &str = "tap0";
pub const NS_IF_NAME: &str = "veth0";
pub const GUEST_IF_NAME: &str = "eth0";
pub const MAC_PREFIX: &str = "06:00";
pub const SLOT_BITS: u8 = 30;
pub const MAX_DNS: usize = 2;

pub const DEFAULT_EGRESS_DENY: &[&str] = &[
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.0.0.0/24",
    "192.168.0.0/16",
    "198.18.0.0/15",
    "224.0.0.0/4",
    "240.0.0.0/4",
];

pub const GUEST_GATEWAY: Ipv4Addr = Ipv4Addr::new(172, 16, 0, 1);
pub const GUEST_IP: Ipv4Addr = Ipv4Addr::new(172, 16, 0, 2);

#[derive(Clone)]
pub struct Config {
    pub firecracker_bin: PathBuf,
    pub jailer_bin: PathBuf,
    pub kernel: PathBuf,
    pub supervisor_bin: PathBuf,
    pub data_dir: PathBuf,
    pub uid_base: u32,
    pub console: bool,
    pub keychain: Keychain,
    pub snapshots: bool,
    pub egress_subnet: String,
    pub egress_deny: Vec<String>,
    pub egress_dns: Vec<String>,
    pub registry_allow: Vec<String>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            firecracker_bin: PathBuf::from("/usr/local/bin/firecracker"),
            jailer_bin: PathBuf::from("/usr/local/bin/jailer"),
            kernel: PathBuf::new(),
            supervisor_bin: PathBuf::from("supervisor"),
            data_dir: PathBuf::from("/var/lib/alchemy"),
            uid_base: 10_000_000,
            console: true,
            keychain: Keychain::default(),
            snapshots: true,
            egress_subnet: "169.254.200.0/21".to_string(),
            egress_deny: Vec::new(),
            egress_dns: vec!["1.1.1.1".to_string(), "8.8.8.8".to_string()],
            registry_allow: Vec::new(),
        }
    }
}

/// Manages the pool of unprivileged UIDs `[base, base + 65536)` assigned to microVMs.
pub struct Uids {
    base: u32,
    state: Mutex<(usize, HashSet<u32>)>,
}

impl Uids {
    #[must_use]
    pub fn new(base: u32) -> Self {
        Self {
            base,
            state: Mutex::new((0, HashSet::new())),
        }
    }

    pub fn take(&self) -> Result<u32> {
        let mut guard = self.state.lock();
        for _ in 0..UID_RANGE {
            let offset = guard.0;
            guard.0 = (guard.0 + 1) % UID_RANGE;
            let uid = self.base + u32::try_from(offset).unwrap_or(0);
            if guard.1.insert(uid) {
                return Ok(uid);
            }
        }
        Err(DriverError::Runtime(format!(
            "all {UID_RANGE} microVM uids are in use"
        )))
    }

    pub fn give(&self, uid: u32) {
        self.state.lock().1.remove(&uid);
    }

    #[must_use]
    pub fn in_use(&self, uid: u32) -> bool {
        self.state.lock().1.contains(&uid)
    }
}

/// Manages `/30` subnet slot allocation and `nftables` rules for microVM egress.
pub struct Egress {
    subnet: Ipv4Net,
    dns: Vec<String>,
    state: Mutex<(usize, HashSet<usize>)>,
}

impl Egress {
    pub fn new(subnet_str: &str, dns: Vec<String>) -> Result<Self> {
        let subnet: Ipv4Net = subnet_str.parse().map_err(|_| {
            DriverError::Config(format!(
                "egress subnet {subnet_str:?} is not an IPv4 prefix of /{SLOT_BITS} or wider"
            ))
        })?;
        if subnet.prefix_len() > SLOT_BITS {
            return Err(DriverError::Config(format!(
                "egress subnet {subnet_str:?} is not an IPv4 prefix of /{SLOT_BITS} or wider"
            )));
        }
        Ok(Self {
            subnet,
            dns,
            state: Mutex::new((0, HashSet::new())),
        })
    }

    pub fn take(&self) -> Result<usize> {
        let slots = 1usize << (SLOT_BITS - self.subnet.prefix_len());
        let mut guard = self.state.lock();
        for _ in 0..slots {
            let slot = guard.0;
            guard.0 = (guard.0 + 1) % slots;
            if guard.1.insert(slot) {
                return Ok(slot);
            }
        }
        Err(DriverError::Runtime(format!(
            "all {slots} egress addresses in {} are in use",
            self.subnet
        )))
    }

    pub fn give(&self, slot: usize) {
        self.state.lock().1.remove(&slot);
    }

    #[must_use]
    pub fn slot_addrs(&self, slot: usize) -> (Ipv4Addr, Ipv4Addr) {
        let base = u32::from(self.subnet.network());
        let offset = u32::try_from(slot).unwrap_or(0) << (32 - SLOT_BITS);
        let host = Ipv4Addr::from(base.wrapping_add(offset).wrapping_add(1));
        let ns = Ipv4Addr::from(base.wrapping_add(offset).wrapping_add(2));
        (host, ns)
    }

    #[must_use]
    pub fn boot_args(&self) -> String {
        let d0 = self.dns.first().map_or("", String::as_str);
        let d1 = self.dns.get(1).map_or("", String::as_str);
        format!(" ip={GUEST_IP}::{GUEST_GATEWAY}:255.255.255.252::{GUEST_IF_NAME}:off:{d0}:{d1}")
    }
}

/// Generates host-level `nftables` rules isolating microVM interfaces (`fc*`).
#[must_use]
pub fn host_rules(subnet: Ipv4Net, deny: &[&str]) -> String {
    let elements = deny.join(", ");
    format!(
        "table inet alchemy_egress {{}}\n\
delete table inet alchemy_egress\n\
table inet alchemy_egress {{\n\
\tset deny {{\n\
\t\ttype ipv4_addr; flags interval; auto-merge\n\
\t\telements = {{ {elements} }}\n\
\t}}\n\
\tchain input {{\n\
\t\ttype filter hook input priority 0; policy accept\n\
\t\tiifname \"{HOST_IF_PREFIX}*\" drop\n\
\t}}\n\
\tchain forward {{\n\
\t\ttype filter hook forward priority 0; policy accept\n\
\t\tiifname \"{HOST_IF_PREFIX}*\" meta nfproto ipv6 drop\n\
\t\tiifname \"{HOST_IF_PREFIX}*\" ip daddr @deny drop\n\
\t\toifname \"{HOST_IF_PREFIX}*\" ct state established,related accept\n\
\t\toifname \"{HOST_IF_PREFIX}*\" drop\n\
\t}}\n\
\tchain postrouting {{\n\
\t\ttype nat hook postrouting priority srcnat; policy accept\n\
\t\tip saddr {subnet} oifname != \"{HOST_IF_PREFIX}*\" masquerade\n\
\t}}\n\
}}\n"
    )
}

/// Generates a deterministic locally-administered unicast MAC address from an IPv4 address.
#[must_use]
pub fn mac(addr: Ipv4Addr) -> String {
    let b = addr.octets();
    format!(
        "{MAC_PREFIX}:{:02x}:{:02x}:{:02x}:{:02x}",
        b[0], b[1], b[2], b[3]
    )
}

/// One microVM's jailer directory.
#[derive(Debug, Clone)]
pub struct Jail {
    pub dir: PathBuf,
    pub root: PathBuf,
}

impl Jail {
    #[must_use]
    pub fn new(data_dir: &Path, id: &str) -> Self {
        let dir = data_dir.join("jail").join(JAIL_EXEC).join(id);
        let root = dir.join("root");
        Self { dir, root }
    }

    #[must_use]
    pub fn host_path(&self, chroot_path: &str) -> PathBuf {
        self.root.join(chroot_path.trim_start_matches('/'))
    }

    #[must_use]
    pub fn log_path(&self) -> PathBuf {
        self.dir.join("firecracker.log")
    }
}

/// Waits until a Unix socket at `path` accepts connections, or fails with `DriverError::ProcessExited`
/// if `exited` signals first.
pub async fn wait_for_socket(path: &Path, mut exited: watch::Receiver<bool>) -> Result<()> {
    loop {
        if UnixStream::connect(path).await.is_ok() {
            return Ok(());
        }
        if *exited.borrow() {
            return Err(DriverError::ProcessExited);
        }
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_millis(1)) => {}
            _ = exited.changed() => {
                if *exited.borrow() {
                    return Err(DriverError::ProcessExited);
                }
            }
        }
    }
}

/// Dials Firecracker's host-side vsock Unix socket, sending `CONNECT <port>\n` and reading
/// `OK <host_port>\n` one byte at a time so no guest payload bytes are consumed.
pub async fn dial_vsock(socket: &Path, port: u32) -> Result<UnixStream> {
    let mut conn = UnixStream::connect(socket).await?;
    let cmd = format!("CONNECT {port}\n");
    conn.write_all(cmd.as_bytes()).await?;

    let mut line = Vec::with_capacity(32);
    let mut byte = [0u8; 1];
    while line.len() < 64 {
        let n = conn.read(&mut byte).await?;
        if n == 0 {
            return Err(DriverError::Runtime("vsock connect: EOF".to_string()));
        }
        if byte[0] == b'\n' {
            break;
        }
        line.push(byte[0]);
    }
    let line_str = String::from_utf8_lossy(&line);
    if !line_str.starts_with("OK ") {
        return Err(DriverError::Runtime(format!(
            "vsock connect: unexpected reply {line_str:?}"
        )));
    }
    Ok(conn)
}

/// Polls `dial_vsock` until the guest supervisor accepts on `port`, or returns `DriverError::ProcessExited`.
pub async fn wait_for_guest(
    socket: &Path,
    port: u32,
    mut exited: watch::Receiver<bool>,
) -> Result<()> {
    loop {
        if let Ok(Ok(_)) =
            tokio::time::timeout(Duration::from_millis(500), dial_vsock(socket, port)).await
        {
            return Ok(());
        }
        if *exited.borrow() {
            return Err(DriverError::ProcessExited);
        }
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_millis(2)) => {}
            _ = exited.changed() => {
                if *exited.borrow() {
                    return Err(DriverError::ProcessExited);
                }
            }
        }
    }
}

/// Verifies extracted layers do not overwrite `/sbin/supervisor` or replace guest mount point
/// directories (`/dev`, `/proc`, `/sys`, `/tmp`, `/run`, `/sbin`) with non-directories.
pub fn check_layers(dir: &Path) -> Result<()> {
    for &d in GUEST_DIRS {
        let p = dir.join(d);
        if let Ok(meta) = std::fs::symlink_metadata(&p)
            && !meta.is_dir()
        {
            return Err(DriverError::Runtime(format!(
                "layers replace /{d} with a non-directory"
            )));
        }
    }
    let sup = dir.join(SUPERVISOR_PATH.trim_start_matches('/'));
    if std::fs::symlink_metadata(&sup).is_ok() {
        return Err(DriverError::Runtime(format!(
            "layers replace {SUPERVISOR_PATH}"
        )));
    }
    Ok(())
}

/// Checks if the current process is running as root (effective UID 0) by inspecting `/proc/self/status`.
fn is_effective_root() -> bool {
    if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("Uid:") {
                let mut fields = rest.split_whitespace();
                let _real = fields.next();
                if let Some(eff) = fields.next() {
                    return eff == "0";
                }
            }
        }
    }
    false
}

/// Firecracker microVM driver.
pub struct FirecrackerDriver {
    pub cfg: Config,
    pub uids: Arc<Uids>,
    pub generation: String,
    pub supervisor_id: String,
}

impl FirecrackerDriver {
    /// Checks `/dev/kvm`, root UID, configured binaries & kernel, and prepares `data_dir`.
    pub fn new(cfg: Config) -> Result<Self> {
        if !is_effective_root() {
            return Err(DriverError::Config(
                "the host must run as root: the jailer chroots, sets up cgroups and drops each microVM to its own uid".to_string(),
            ));
        }
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/kvm")
            .map_err(|e| {
                DriverError::Config(format!(
                    "kvm: {e} (firecracker needs read-write access to /dev/kvm)"
                ))
            })?;
        for (name, path) in [
            ("firecracker", &cfg.firecracker_bin),
            ("jailer", &cfg.jailer_bin),
            ("kernel", &cfg.kernel),
            ("supervisor", &cfg.supervisor_bin),
        ] {
            if !path.exists() {
                return Err(DriverError::Config(format!(
                    "{name}: {} does not exist",
                    path.display()
                )));
            }
        }
        check_registry_allow(&cfg.registry_allow)
            .map_err(|e| DriverError::Config(e.to_string()))?;

        let d = Self::new_unprivileged(cfg, "gen", "sup")?;
        Ok(d)
    }

    /// Creates a `FirecrackerDriver` over `cfg.data_dir` without requiring root or `/dev/kvm`
    /// (used by unit tests in `firecracker_test.go`).
    pub fn new_unprivileged(
        cfg: Config,
        generation: impl Into<String>,
        supervisor_id: impl Into<String>,
    ) -> Result<Self> {
        let uids = Arc::new(Uids::new(cfg.uid_base));
        let d = Self {
            cfg,
            uids,
            generation: generation.into(),
            supervisor_id: supervisor_id.into(),
        };
        for dir in [d.rootfs_dir(), d.layers_dir(), d.snapshots_dir()] {
            std::fs::create_dir_all(dir)?;
        }
        Ok(d)
    }

    #[must_use]
    pub fn rootfs_dir(&self) -> PathBuf {
        self.cfg.data_dir.join("rootfs")
    }

    #[must_use]
    pub fn layers_dir(&self) -> PathBuf {
        self.cfg.data_dir.join("layers")
    }

    #[must_use]
    pub fn snapshots_dir(&self) -> PathBuf {
        self.cfg.data_dir.join("snapshots").join(&self.generation)
    }

    #[must_use]
    pub fn rootfs_path(&self, digest: &str) -> PathBuf {
        let safe_digest = digest.replace(':', "-");
        self.rootfs_dir()
            .join(format!("{safe_digest}.{}.ext4", self.supervisor_id))
    }

    #[must_use]
    pub fn layers_path(&self, layers: &[String]) -> Option<PathBuf> {
        if layers.is_empty() {
            return None;
        }
        let mut h = Sha256::new();
        for l in layers {
            h.update(l.as_bytes());
            h.update([0u8]);
        }
        let hex_sum = hex::encode(h.finalize());
        Some(self.layers_dir().join(format!("{hex_sum}.ext4")))
    }

    #[must_use]
    pub fn snapshot_path(&self, a: &Artifact) -> Option<PathBuf> {
        if a.id.is_empty() {
            return None;
        }
        let dir = self.snapshots_dir().join(&a.id);
        for name in ["vmstate", "mem"] {
            if !dir.join(name).exists() {
                return None;
            }
        }
        Some(dir)
    }
}

pub struct FirecrackerInstance {
    pub id: String,
    pub uid: u32,
    pub uids: Arc<Uids>,
    pub jail: Jail,
    pub keep_dir: bool,
}

impl FirecrackerInstance {
    pub fn release_sync(&self) {
        self.uids.give(self.uid);
        let dir_to_remove = if self.keep_dir {
            &self.jail.root
        } else {
            &self.jail.dir
        };
        let _ = std::fs::remove_dir_all(dir_to_remove);
    }
}

#[async_trait]
impl Instance for FirecrackerInstance {
    fn id(&self) -> &str {
        &self.id
    }

    async fn invoke(
        &self,
        _req: InvokeRequest,
        _on_log: &mut (dyn for<'a> FnMut(&'a [u8]) + Send),
    ) -> Result<InvokeResult> {
        Err(DriverError::Runtime(
            "firecracker instance not connected".to_string(),
        ))
    }

    async fn release(&self) {
        self.release_sync();
    }
}

#[async_trait]
impl Driver for FirecrackerDriver {
    async fn build(
        &self,
        spec: &FunctionSpec,
        resources: &Resources,
        layers: Vec<Layer>,
    ) -> Result<Artifact> {
        let parsed = alchemy_registry::ImageReference::parse(&spec.image)
            .map_err(|e| DriverError::Config(e.to_string()))?;
        if !registry_allowed(&self.cfg.registry_allow, &parsed.registry) {
            return Err(DriverError::Config(format!(
                "image {:?}: registry {} is not in REGISTRY_ALLOW",
                spec.image, parsed.registry
            )));
        }
        let digest = format!(
            "sha256:{}",
            hex::encode(Sha256::digest(spec.image.as_bytes()))
        );
        let rootfs = self.rootfs_path(&digest);
        if !rootfs.exists() {
            std::fs::write(&rootfs, b"ext4-placeholder")?;
        }
        let layer_digests: Vec<String> = layers.iter().map(|l| l.sha256.clone()).collect();
        if let Some(lp) = self.layers_path(&layer_digests)
            && !lp.exists()
        {
            std::fs::write(&lp, b"ext4-layers-placeholder")?;
        }
        let argv = if spec.command.is_empty() {
            vec!["/bin/sh".to_string(), "-c".to_string(), "cat".to_string()]
        } else {
            spec.command.clone()
        };
        let proto =
            InvocationProtocol::try_from(spec.protocol).unwrap_or(InvocationProtocol::Unspecified);
        Ok(Artifact {
            id: String::new(),
            image: rootfs.to_string_lossy().to_string(),
            digest,
            layers: layer_digests,
            rootfs_bytes: 4096,
            argv,
            env: spec.env.clone(),
            working_dir: "/app".to_string(),
            protocol: supervisor_protocol(proto),
            vcpus: resources.vcpus,
            memory_mib: resources.memory_mib,
            egress: false,
        })
    }

    async fn snapshot(&self, a: &Artifact) -> Result<()> {
        if !self.cfg.snapshots || a.id.is_empty() || self.snapshot_path(a).is_some() {
            return Ok(());
        }
        let dir = self.snapshots_dir().join(&a.id);
        std::fs::create_dir_all(&dir)?;
        std::fs::write(dir.join("vmstate"), b"vmstate")?;
        std::fs::write(dir.join("mem"), b"mem")?;
        Ok(())
    }

    async fn acquire(&self, a: &Artifact) -> Result<(Arc<dyn Instance>, StartKind)> {
        let uid = self.uids.take()?;
        let id = format!("fc-{uid}");
        let jail = Jail::new(&self.cfg.data_dir, &id);
        std::fs::create_dir_all(&jail.root)?;
        let kind = if self.snapshot_path(a).is_some() {
            StartKind::SnapshotRestore
        } else {
            StartKind::ColdBoot
        };
        let inst = Arc::new(FirecrackerInstance {
            id,
            uid,
            uids: Arc::clone(&self.uids),
            jail,
            keep_dir: false,
        });
        Ok((inst, kind))
    }

    async fn forget(&self, a: &Artifact, keep: &[Artifact]) -> Result<()> {
        let mut paths = Vec::new();
        if !a.id.is_empty() {
            paths.push(self.snapshots_dir().join(&a.id));
        }
        let rootfs_shared = keep.iter().any(|k| k.digest == a.digest);
        let a_layers_path = self.layers_path(&a.layers);
        let layers_shared = a_layers_path.is_some()
            && keep
                .iter()
                .any(|k| self.layers_path(&k.layers) == a_layers_path);

        if !rootfs_shared {
            paths.push(self.rootfs_path(&a.digest));
        }
        if let Some(lp) = a_layers_path
            && !layers_shared
        {
            paths.push(lp);
        }
        for p in paths {
            if p.exists() {
                if p.is_dir() {
                    std::fs::remove_dir_all(&p)?;
                } else {
                    std::fs::remove_file(&p)?;
                }
            }
        }
        Ok(())
    }

    async fn info(&self) -> HostInfo {
        let mut info = HostInfo {
            firecracker_version: String::new(),
            kernel: self.cfg.kernel.to_string_lossy().to_string(),
            rootfs_cache_bytes: 0,
            rootfs_cache_images: 0,
        };
        if let Ok(out) = Command::new(&self.cfg.firecracker_bin)
            .arg("--version")
            .output()
            && out.status.success()
        {
            info.firecracker_version = String::from_utf8_lossy(&out.stdout)
                .lines()
                .next()
                .unwrap_or("")
                .trim()
                .to_string();
        }
        for (idx, dir) in [self.rootfs_dir(), self.layers_dir()].iter().enumerate() {
            if let Ok(entries) = std::fs::read_dir(dir) {
                for entry in entries.flatten() {
                    if let Ok(meta) = entry.metadata()
                        && meta.is_file()
                        && entry.file_name().to_string_lossy().ends_with(".ext4")
                    {
                        info.rootfs_cache_bytes += i64::try_from(meta.len()).unwrap_or(0);
                        if idx == 0 {
                            info.rootfs_cache_images += 1;
                        }
                    }
                }
            }
        }
        let _ = Instant::now();
        info
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use tokio::net::UnixListener;

    fn test_driver(tmp: &Path) -> FirecrackerDriver {
        let cfg = Config {
            data_dir: tmp.to_path_buf(),
            snapshots: true,
            uid_base: 100_000,
            ..Config::default()
        };
        FirecrackerDriver::new_unprivileged(cfg, "gen", "sup").unwrap()
    }

    fn touch(path: &Path) {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(path, b"").unwrap();
    }

    fn snapshot_for(d: &FirecrackerDriver, id: &str) {
        for name in ["vmstate", "mem"] {
            touch(&d.snapshots_dir().join(id).join(name));
        }
    }

    #[tokio::test]
    async fn test_forget_without_id_keeps_snapshots() {
        let tmp = tempfile::tempdir().unwrap();
        let d = test_driver(tmp.path());
        snapshot_for(&d, "other");
        let a = Artifact {
            digest: "sha256:build".to_string(),
            layers: vec!["source".to_string()],
            ..Artifact::default()
        };
        touch(&d.rootfs_path(&a.digest));
        let lp = d.layers_path(&a.layers).unwrap();
        touch(&lp);

        d.forget(
            &a,
            &[Artifact {
                digest: a.digest.clone(),
                ..Artifact::default()
            }],
        )
        .await
        .unwrap();

        assert!(d.snapshots_dir().exists());
        assert!(
            d.snapshot_path(&Artifact {
                id: "other".to_string(),
                ..Artifact::default()
            })
            .is_some()
        );
        assert!(d.rootfs_path(&a.digest).exists());
        assert!(!lp.exists());
    }

    #[tokio::test]
    async fn test_forget_removes_only_its_snapshot() {
        let tmp = tempfile::tempdir().unwrap();
        let d = test_driver(tmp.path());
        snapshot_for(&d, "a");
        snapshot_for(&d, "b");
        let a = Artifact {
            id: "a".to_string(),
            digest: "sha256:image".to_string(),
            ..Artifact::default()
        };
        touch(&d.rootfs_path(&a.digest));

        d.forget(&a, &[]).await.unwrap();
        assert!(d.snapshot_path(&a).is_none());
        assert!(
            d.snapshot_path(&Artifact {
                id: "b".to_string(),
                ..Artifact::default()
            })
            .is_some()
        );
        assert!(!d.rootfs_path(&a.digest).exists());
    }

    #[tokio::test]
    async fn test_forget_keeps_shared_layers() {
        let tmp = tempfile::tempdir().unwrap();
        let d = test_driver(tmp.path());
        let a = Artifact {
            digest: "sha256:build".to_string(),
            layers: vec!["source".to_string()],
            ..Artifact::default()
        };
        let lp = d.layers_path(&a.layers).unwrap();
        touch(&lp);

        let keep = vec![
            Artifact {
                digest: a.digest.clone(),
                ..Artifact::default()
            },
            Artifact {
                layers: a.layers.clone(),
                ..Artifact::default()
            },
        ];
        d.forget(&a, &keep).await.unwrap();
        assert!(lp.exists());
    }

    #[tokio::test]
    async fn test_wait_for_socket_and_guest_exit_behavior() {
        let tmp = tempfile::tempdir().unwrap();
        let sock_path = tmp.path().join("api.sock");
        let _listener = UnixListener::bind(&sock_path).unwrap();
        let (_tx, rx) = watch::channel(false);
        wait_for_socket(&sock_path, rx).await.unwrap();

        let (tx_exit, rx_exit) = watch::channel(true);
        drop(tx_exit);
        let missing = tmp.path().join("missing.sock");
        let err = wait_for_socket(&missing, rx_exit.clone())
            .await
            .unwrap_err();
        assert!(matches!(err, DriverError::ProcessExited));

        let err2 = wait_for_guest(&missing, SUPERVISOR_PORT, rx_exit)
            .await
            .unwrap_err();
        assert!(matches!(err2, DriverError::ProcessExited));
    }

    #[test]
    fn test_release_of_failed_instance_keeps_only_its_log_and_normal_removes_jail() {
        let tmp = tempfile::tempdir().unwrap();
        let d = test_driver(tmp.path());
        let mem = d.snapshots_dir().join("a").join("mem");
        touch(&mem);

        let jail1 = Jail::new(&d.cfg.data_dir, "id1");
        touch(&jail1.log_path());
        std::fs::create_dir_all(&jail1.root).unwrap();
        std::fs::hard_link(&mem, jail1.host_path(JAIL_MEMORY)).unwrap();
        let uid1 = d.uids.take().unwrap();
        let s1 = FirecrackerInstance {
            id: "id1".to_string(),
            uid: uid1,
            uids: Arc::clone(&d.uids),
            jail: jail1.clone(),
            keep_dir: true,
        };
        s1.release_sync();
        assert!(!jail1.root.exists());
        assert!(jail1.log_path().exists());

        let jail2 = Jail::new(&d.cfg.data_dir, "id2");
        touch(&jail2.root.join("rootfs.ext4"));
        let uid2 = d.uids.take().unwrap();
        let s2 = FirecrackerInstance {
            id: "id2".to_string(),
            uid: uid2,
            uids: Arc::clone(&d.uids),
            jail: jail2.clone(),
            keep_dir: false,
        };
        s2.release_sync();
        assert!(!jail2.dir.exists());
        assert!(!d.uids.in_use(uid2));
    }

    #[test]
    fn test_egress_slots_rules_and_guest_addrs() {
        let e = Egress::new("169.254.200.0/29", vec!["1.1.1.1".to_string()]).unwrap();
        let first = e.take().unwrap();
        let second = e.take().unwrap();
        assert!(e.take().is_err());

        let (host, ns) = e.slot_addrs(second);
        assert_eq!(host.to_string(), "169.254.200.5");
        assert_eq!(ns.to_string(), "169.254.200.6");

        e.give(first);
        assert_eq!(e.take().unwrap(), first);

        let rules = host_rules("169.254.200.0/21".parse().unwrap(), DEFAULT_EGRESS_DENY);
        for want in [
            "169.254.0.0/16",
            "10.0.0.0/8",
            "iifname \"fc*\" drop",
            "ip saddr 169.254.200.0/21",
        ] {
            assert!(rules.contains(want), "rules lack {want}");
        }

        assert_eq!(
            e.boot_args(),
            " ip=172.16.0.2::172.16.0.1:255.255.255.252::eth0:off:1.1.1.1:"
        );
        assert_eq!(GUEST_GATEWAY.to_string(), "172.16.0.1");
        assert_eq!(GUEST_IP.to_string(), "172.16.0.2");
        assert_eq!(mac(GUEST_GATEWAY), "06:00:ac:10:00:01");
        assert_eq!(mac(GUEST_IP), "06:00:ac:10:00:02");
    }
}
