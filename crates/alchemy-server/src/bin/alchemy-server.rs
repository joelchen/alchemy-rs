//! Binary `alchemy-server` is the Galaxy Functions API control plane: it owns Postgres,
//! validates contracts, records invocations, and reaches hosts over the NATS bus.

use std::sync::Arc;
use std::time::Duration;

use alchemy_bus::Bus;
use alchemy_datastore::Store;
use alchemy_logs::Bucket;
use alchemy_server::{Config, Service, router, secret_scope, ui};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use clap::Parser;
use modules_secret::Secrets;
use modules_secret::datastore::Provider as DatastoreSecretProvider;
use tracing::{error, info, warn};

#[derive(Parser, Debug)]
#[command(name = "alchemy-server", about = "Alchemy control-plane server")]
struct Args {
    /// Run datastore migrations and exit.
    #[arg(long = "migrate")]
    migrate: bool,
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_writer(std::io::stdout)
        .init();

    let raw_args: Vec<String> = std::env::args()
        .map(|a| {
            if a == "-migrate" {
                "--migrate".to_string()
            } else {
                a
            }
        })
        .collect();
    let args = Args::parse_from(raw_args);

    let res = if args.migrate {
        migrate().await
    } else {
        run().await
    };
    if let Err(err) = res {
        error!(err = %err, "server");
        std::process::exit(1);
    }
}

async fn migrate() -> anyhow::Result<()> {
    let store = Store::open(&persistence_dsn()).await?;
    let res = store.migrate().await;
    store.close().await;
    res?;
    Ok(())
}

async fn run() -> anyhow::Result<()> {
    let mut cfg = Config::default();
    let addr = normalize_listen_addr(&env_or("ADDR", ":8780"));
    let dsn = persistence_dsn();
    let nats_url = env_or("NATS_URL", "nats://localhost:4223");
    let logs_bucket_url = std::env::var("LOGS_BUCKET").unwrap_or_default();
    let artifacts_bucket_url = std::env::var("ARTIFACTS_BUCKET").unwrap_or_default();

    configure(&mut cfg)?;
    let product_urls = ui::product_urls_from_env(|k| std::env::var(k).unwrap_or_default())
        .map_err(|e| anyhow::anyhow!(e))?;

    let store = Store::open(&dsn).await?;
    let bus = Bus::connect(&nats_url, "server").await?;

    let logs_bucket = if logs_bucket_url.is_empty() {
        warn!("no function logs bucket: logs are kept on NATS only, for its retention");
        None
    } else {
        Bucket::open(&logs_bucket_url)
            .map_err(|e| anyhow::anyhow!("function logs bucket: {e}"))?
            .map(Arc::new)
    };

    let artifacts_bucket = if artifacts_bucket_url.is_empty() {
        warn!("no artifacts bucket: functions are built from images only");
        None
    } else {
        Bucket::open(&artifacts_bucket_url)
            .map_err(|e| anyhow::anyhow!("artifacts bucket: {e}"))?
            .map(Arc::new)
    };

    let secrets = build_secret_provider(&store)?;

    let svc = Service::new(
        cfg,
        store.clone(),
        bus.clone(),
        logs_bucket,
        artifacts_bucket,
        secrets,
    )
    .await?;

    let app = router(Arc::clone(&svc), None, &ui::Config { product_urls })?;

    let listener = tokio::net::TcpListener::bind(&addr).await?;
    info!(addr = %addr, nats = %nats_url, "server listening");

    axum::serve(listener, app)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await?;

    svc.close().await;
    bus.close().await;
    store.close().await;
    Ok(())
}

fn build_secret_provider(store: &Store) -> anyhow::Result<Option<Arc<dyn Secrets>>> {
    let Ok(raw_key) = std::env::var("ENCRYPTION_KEY") else {
        warn!("no secret provider: ENCRYPTION_KEY is unset, so the secrets API is off");
        return Ok(None);
    };
    if raw_key.is_empty() {
        warn!("no secret provider: ENCRYPTION_KEY is unset, so the secrets API is off");
        return Ok(None);
    }
    let key_bytes = STANDARD
        .decode(raw_key.trim())
        .map_err(|e| anyhow::anyhow!("ENCRYPTION_KEY: {e}"))?;
    let key_id = env_or("ENCRYPTION_KEY_ID", "default");
    let provider =
        DatastoreSecretProvider::new(store.secrets(), secret_scope(), key_id, &key_bytes)
            .map_err(|e| anyhow::anyhow!("secret provider: {e}"))?
            .with_name("postgres");
    Ok(Some(Arc::new(provider)))
}

fn persistence_dsn() -> String {
    env_or(
        "PERSISTENCE_DSN",
        "postgresql://alchemy:alchemy@localhost:5435/alchemy?sslmode=disable",
    )
}

fn env_or(key: &str, fallback: &str) -> String {
    std::env::var(key)
        .ok()
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| fallback.to_string())
}

fn normalize_listen_addr(addr: &str) -> String {
    if let Some(port) = addr.strip_prefix(':') {
        format!("0.0.0.0:{port}")
    } else {
        addr.to_string()
    }
}

fn configure(cfg: &mut Config) -> anyhow::Result<()> {
    if let Ok(s) = std::env::var("LOGS_RETENTION")
        && !s.is_empty()
    {
        cfg.log_retention =
            parse_go_duration(&s).map_err(|e| anyhow::anyhow!("LOGS_RETENTION: {e}"))?;
    }
    if let Ok(s) = std::env::var("LOGS_MAX_BYTES")
        && !s.is_empty()
    {
        cfg.log_max_bytes = s
            .parse::<i64>()
            .map_err(|e| anyhow::anyhow!("LOGS_MAX_BYTES: {e}"))?;
    }
    let hostname = std::env::var("HOSTNAME").unwrap_or_else(|_| "server".to_string());
    cfg.name = env_or("SERVER_NAME", &hostname);
    cfg.runtime_image_prefix = env_or("RUNTIME_IMAGE_PREFIX", &cfg.runtime_image_prefix)
        .trim_end_matches('/')
        .to_string();
    cfg.runtime_icon_base_url = env_or("RUNTIME_ICON_BASE_URL", &cfg.runtime_icon_base_url)
        .trim_end_matches('/')
        .to_string();

    if let Ok(s) = std::env::var("IDEMPOTENCY_WINDOW")
        && !s.is_empty()
    {
        cfg.idempotency_window =
            parse_go_duration(&s).map_err(|e| anyhow::anyhow!("IDEMPOTENCY_WINDOW: {e}"))?;
    }
    if let Ok(s) = std::env::var("INVOCATION_STREAM_RETENTION")
        && !s.is_empty()
    {
        cfg.invocation_retention = parse_go_duration(&s)
            .map_err(|e| anyhow::anyhow!("INVOCATION_STREAM_RETENTION: {e}"))?;
    }
    if let Ok(s) = std::env::var("INVOCATION_STREAM_REPLICAS")
        && !s.is_empty()
    {
        cfg.invocation_replicas = s
            .parse::<usize>()
            .map_err(|e| anyhow::anyhow!("INVOCATION_STREAM_REPLICAS: {e}"))?;
    }
    if let Ok(s) = std::env::var("INVOKE_DEADLINE")
        && !s.is_empty()
    {
        cfg.invoke_deadline =
            parse_go_duration(&s).map_err(|e| anyhow::anyhow!("INVOKE_DEADLINE: {e}"))?;
    }
    if let Ok(s) = std::env::var("INVOKE_MAX_DEADLINE")
        && !s.is_empty()
    {
        cfg.invoke_max_deadline =
            parse_go_duration(&s).map_err(|e| anyhow::anyhow!("INVOKE_MAX_DEADLINE: {e}"))?;
    }
    if let Ok(s) = std::env::var("ASYNC_MAX_AGE")
        && !s.is_empty()
    {
        cfg.async_max_age =
            parse_go_duration(&s).map_err(|e| anyhow::anyhow!("ASYNC_MAX_AGE: {e}"))?;
    }
    if let Ok(s) = std::env::var("RETRY_BACKOFF")
        && !s.is_empty()
    {
        cfg.retry_backoff =
            parse_go_duration(&s).map_err(|e| anyhow::anyhow!("RETRY_BACKOFF: {e}"))?;
    }
    if let Ok(s) = std::env::var("RETRY_BACKOFF_MAX")
        && !s.is_empty()
    {
        cfg.retry_backoff_max =
            parse_go_duration(&s).map_err(|e| anyhow::anyhow!("RETRY_BACKOFF_MAX: {e}"))?;
    }
    if let Ok(s) = std::env::var("INVOKE_QUEUE_REPLICAS")
        && !s.is_empty()
    {
        cfg.invoke_replicas = s
            .parse::<usize>()
            .map_err(|e| anyhow::anyhow!("INVOKE_QUEUE_REPLICAS: {e}"))?;
    }
    cfg.validate().map_err(|e| anyhow::anyhow!(e))
}

fn parse_go_duration(s: &str) -> anyhow::Result<Duration> {
    let s = s.trim();
    if let Some(ms) = s.strip_suffix("ms") {
        return Ok(Duration::from_millis(ms.parse::<u64>()?));
    }
    if let Some(sec) = s.strip_suffix('s') {
        return Ok(Duration::from_secs(sec.parse::<u64>()?));
    }
    if let Some(min) = s.strip_suffix('m') {
        return Ok(Duration::from_secs(min.parse::<u64>()? * 60));
    }
    if let Some(hr) = s.strip_suffix('h') {
        return Ok(Duration::from_secs(hr.parse::<u64>()? * 3600));
    }
    Ok(Duration::from_secs(s.parse::<u64>()?))
}
