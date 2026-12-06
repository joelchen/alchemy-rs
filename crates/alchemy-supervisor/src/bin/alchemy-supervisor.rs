//! Command `alchemy-supervisor` runs inside the microVM next to the function process and
//! serves `SupervisorService` over a Unix socket or vsock/TCP listener.

use alchemy_proto::supervisor::v1::supervisor_service_server::SupervisorServiceServer;
use alchemy_supervisor::{Service, VSOCK_PORT, init_guest};
use clap::Parser;
use tokio::net::{TcpListener, UnixListener};
use tokio_stream::wrappers::{TcpListenerStream, UnixListenerStream};
use tonic::transport::Server;

#[derive(Debug, Parser)]
#[command(
    name = "alchemy-supervisor",
    about = "In-VM guest init and function invocation supervisor"
)]
struct Args {
    /// Address to serve on: `unix:///path/to.sock` or `vsock://PORT` (default when PID 1: `vsock://1024`)
    #[arg(long = "listen", short = 'l', default_value = "")]
    listen: String,
}

#[tokio::main]
async fn main() {
    init_stderr_logger();
    let mut args = Args::parse();

    if std::process::id() == 1 {
        if let Err(e) = init_guest() {
            tracing::error!(err = %e, "init guest");
            std::process::exit(1);
        }
        if args.listen.is_empty() {
            args.listen = format!("vsock://{VSOCK_PORT}");
        }
    }

    if let Err(e) = run_server(&args.listen).await {
        tracing::error!(addr = %args.listen, err = %e, "supervisor failed");
        std::process::exit(2);
    }
}

async fn run_server(addr: &str) -> Result<(), Box<dyn std::error::Error>> {
    let svc = SupervisorServiceServer::new(Service::new());
    if let Some(unix_path) = addr.strip_prefix("unix://") {
        let _ = std::fs::remove_file(unix_path);
        let uds = UnixListener::bind(unix_path)?;
        tracing::info!(addr = %addr, "supervisor listening");
        Server::builder()
            .add_service(svc)
            .serve_with_incoming(UnixListenerStream::new(uds))
            .await?;
        return Ok(());
    }
    if let Some(port_str) = addr
        .strip_prefix("vsock://")
        .or_else(|| addr.strip_prefix("tcp://"))
    {
        let bind_addr = if port_str.contains(':') {
            port_str.to_string()
        } else {
            let port: u16 = port_str.parse()?;
            format!("127.0.0.1:{port}")
        };
        let listener = TcpListener::bind(&bind_addr).await?;
        tracing::info!(addr = %addr, "supervisor listening");
        Server::builder()
            .add_service(svc)
            .serve_with_incoming(TcpListenerStream::new(listener))
            .await?;
        return Ok(());
    }
    Err(format!("unsupported --listen address: {addr:?}").into())
}

fn init_stderr_logger() {
    let filter = std::env::var("LOG_LEVEL").unwrap_or_else(|_| "info".to_string());
    let format = std::env::var("LOG_FORMAT").unwrap_or_else(|_| "json".to_string());
    if format.eq_ignore_ascii_case("text") {
        let _ = tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_writer(std::io::stderr)
            .try_init();
    } else {
        let _ = tracing_subscriber::fmt()
            .json()
            .with_env_filter(filter)
            .with_writer(std::io::stderr)
            .try_init();
    }
}
