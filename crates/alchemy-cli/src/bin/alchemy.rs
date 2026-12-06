//! Binary `alchemy` is the Alchemy command-line interface.

use std::io::Write;

use alchemy_cli::{App, Cli, banner_line, default_context_path, show_banner};
use clap::{CommandFactory, Parser};

#[tokio::main]
async fn main() {
    let raw_args: Vec<String> = std::env::args().collect();
    if show_banner(&raw_args) {
        let _ = writeln!(std::io::stderr(), "{}", banner_line());
    }

    let cli = Cli::parse();
    let Some(cmd) = cli.command else {
        let mut cmd_app = Cli::command();
        let _ = cmd_app.print_help();
        let _ = writeln!(std::io::stdout());
        return;
    };

    let ctx_path = default_context_path();
    let app = match App::new(ctx_path, cli.context, cli.layout) {
        Ok(a) => a,
        Err(e) => {
            let _ = writeln!(std::io::stderr(), "✗ {e}");
            std::process::exit(1);
        }
    };

    let mut stdout = std::io::stdout();
    let mut stderr = std::io::stderr();
    if let Err(e) = app.execute(cmd, &mut stdout, &mut stderr).await {
        let _ = writeln!(stderr, "✗ {e}");
        std::process::exit(1);
    }
}
