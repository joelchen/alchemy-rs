//! Command `alchemy-host` serves one machine's Firecracker microVM capacity on the NATS bus.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use alchemy_driver::Driver;
use alchemy_driver::firecracker::{Config as FcConfig, FirecrackerDriver};
use alchemy_driver::mock::MockDriver;
use alchemy_host::{Config as HostConfig, Host};
use alchemy_logs::open_bucket;
use alchemy_registry::{Keychain, aws, gcp};
use clap::Parser;
use tokio::sync::watch;

#[derive(Debug, Parser)]
#[command(
    name = "alchemy-host",
    about = "Alchemy KVM host daemon for Firecracker microVMs"
)]
struct Args {
    /// Use mock/process driver instead of KVM Firecracker (also `ALCHEMY_DRIVER=mock`)
    #[arg(long = "mock-driver", default_value_t = false)]
    mock_driver: bool,
}

#[tokio::main]
async fn main() {
    init_logger();
    let args = Args::parse();
    if let Err(e) = run(args).await {
        tracing::error!(err = %e, "host failed");
        std::process::exit(1);
    }
}

async fn run(args: Args) -> Result<(), String> {
    let hostname = std::env::var("HOSTNAME").unwrap_or_else(|_| "localhost".to_string());
    let nats_url = env_or("NATS_URL", "nats://localhost:4223");
    let logs_bucket_url = std::env::var("LOGS_BUCKET").unwrap_or_default();
    let artifacts_bucket_url = std::env::var("ARTIFACTS_BUCKET").unwrap_or_default();

    let mut cfg = HostConfig {
        name: env_or("HOST_NAME", &hostname),
        ..HostConfig::default()
    };

    if let Some(v) = env_parse::<usize>("MAX_INSTANCES")? {
        cfg.max_concurrency = v;
    }
    if let Some(v) = env_parse::<i64>("MEMORY_BUDGET_MIB")? {
        cfg.memory_mib = v;
    }
    if let Some(v) = env_parse_duration("WARM_INSTANCE_TTL")? {
        cfg.warm_ttl = v;
    }
    if let Some(v) = env_parse::<usize>("PREWARM_COUNT")? {
        cfg.prewarm = v;
    }
    if let Some(v) = env_parse::<usize>("KEPT_VERSIONS")? {
        cfg.kept_versions = v;
    }
    if let Some(v) = env_parse_duration("VERSION_IDLE_TTL")? {
        cfg.version_idle_ttl = v;
    }
    if let Some(v) = env_parse_duration("SECRETS_REFRESH_INTERVAL")? {
        cfg.secrets_refresh = v;
    }

    let mut fc_cfg = FcConfig {
        firecracker_bin: PathBuf::from(env_or("FIRECRACKER_BIN", "/usr/local/bin/firecracker")),
        jailer_bin: PathBuf::from(env_or("JAILER_BIN", "/usr/local/bin/jailer")),
        kernel: PathBuf::from(std::env::var("KERNEL_IMAGE").unwrap_or_default()),
        supervisor_bin: PathBuf::from(env_or("SUPERVISOR_BIN", "supervisor")),
        data_dir: PathBuf::from(env_or("DATA_DIR", "/var/lib/alchemy")),
        uid_base: 10_000_000,
        console: true,
        keychain: Keychain::new(vec![aws(), gcp()]),
        snapshots: true,
        egress_subnet: env_or("EGRESS_SUBNET", "169.254.200.0/21"),
        egress_deny: env_list("EGRESS_DENY"),
        egress_dns: env_list("EGRESS_DNS"),
        registry_allow: env_list("REGISTRY_ALLOW"),
    };
    if fc_cfg.egress_dns.is_empty() {
        fc_cfg.egress_dns = vec!["1.1.1.1".to_string(), "8.8.8.8".to_string()];
    }
    if let Some(v) = env_parse::<u32>("UID_BASE")? {
        fc_cfg.uid_base = v;
    }
    if let Some(v) = env_parse::<bool>("CONSOLE_ENABLED")? {
        fc_cfg.console = v;
    }
    if let Some(v) = env_parse::<bool>("SNAPSHOTS_ENABLED")? {
        fc_cfg.snapshots = v;
    }
    if fc_cfg.kernel.as_os_str().is_empty()
        && let Ok(paths) = glob::glob("/var/lib/firecracker/vmlinux-*")
        && let Some(Ok(last)) = paths.last()
    {
        fc_cfg.kernel = last;
    }

    let use_mock = args.mock_driver
        || std::env::var("ALCHEMY_DRIVER").is_ok_and(|v| v == "mock" || v == "process");
    let driver: Arc<dyn Driver> = if use_mock {
        Arc::new(MockDriver::new_process_driver())
    } else {
        Arc::new(FirecrackerDriver::new(fc_cfg).map_err(|e| format!("firecracker driver: {e}"))?)
    };

    let bus = alchemy_bus::Bus::connect(&nats_url, &format!("host/{}", cfg.name))
        .await
        .map_err(|e| e.to_string())?;
    let logs_bucket =
        open_bucket(&logs_bucket_url).map_err(|e| format!("function logs bucket: {e}"))?;
    let artifacts_bucket =
        open_bucket(&artifacts_bucket_url).map_err(|e| format!("artifacts bucket: {e}"))?;

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    tokio::spawn(async move {
        let _ = tokio::signal::ctrl_c().await;
        let _ = shutdown_tx.send(true);
    });

    Host::new(cfg, driver, bus, logs_bucket, artifacts_bucket)
        .run(shutdown_rx)
        .await
}

fn env_or(key: &str, fallback: &str) -> String {
    std::env::var(key)
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| fallback.to_string())
}

fn env_list(key: &str) -> Vec<String> {
    std::env::var(key)
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .collect()
}

fn env_parse<T: std::str::FromStr>(key: &str) -> Result<Option<T>, String>
where
    T::Err: std::fmt::Display,
{
    let Ok(s) = std::env::var(key) else {
        return Ok(None);
    };
    if s.is_empty() {
        return Ok(None);
    }
    s.parse::<T>().map(Some).map_err(|e| format!("{key}: {e}"))
}

fn env_parse_duration(key: &str) -> Result<Option<Duration>, String> {
    let Ok(s) = std::env::var(key) else {
        return Ok(None);
    };
    if s.is_empty() {
        return Ok(None);
    }
    parse_duration(&s)
        .map(Some)
        .map_err(|e| format!("{key}: {e}"))
}

fn parse_duration(s: &str) -> Result<Duration, String> {
    let trimmed = s.trim();
    if let Some(ms) = trimmed.strip_suffix("ms") {
        return ms
            .parse::<u64>()
            .map(Duration::from_millis)
            .map_err(|e| e.to_string());
    }
    if let Some(sec) = trimmed.strip_suffix('s') {
        return sec
            .parse::<u64>()
            .map(Duration::from_secs)
            .map_err(|e| e.to_string());
    }
    if let Some(min) = trimmed.strip_suffix('m') {
        return min
            .parse::<u64>()
            .map(|m| Duration::from_secs(m * 60))
            .map_err(|e| e.to_string());
    }
    if let Some(hr) = trimmed.strip_suffix('h') {
        return hr
            .parse::<u64>()
            .map(|h| Duration::from_secs(h * 3600))
            .map_err(|e| e.to_string());
    }
    Err(format!("invalid duration {s:?}"))
}

fn init_logger() {
    let filter = std::env::var("LOG_LEVEL").unwrap_or_else(|_| "info".to_string());
    let format = std::env::var("LOG_FORMAT").unwrap_or_else(|_| "json".to_string());
    if format.eq_ignore_ascii_case("text") {
        let _ = tracing_subscriber::fmt().with_env_filter(filter).try_init();
    } else {
        let _ = tracing_subscriber::fmt()
            .json()
            .with_env_filter(filter)
            .try_init();
    }
}
