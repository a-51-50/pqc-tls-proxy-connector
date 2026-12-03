use clap::Parser;
use pqc_tls_proxy::{serve, Cli, ProxyConfig};
use std::process::ExitCode;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    let print_config = cli.print_config;
    let config = match ProxyConfig::from_cli(cli) {
        Ok(config) => config,
        Err(error) => {
            eprintln!("configuration error: {error}");
            return ExitCode::from(2);
        }
    };
    if print_config {
        println!(
            "{}",
            serde_json::to_string_pretty(&config.redacted_summary())
                .unwrap_or_else(|_| "{}".to_string())
        );
        return ExitCode::SUCCESS;
    }

    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    match serve(config).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("proxy error: {error}");
            ExitCode::from(1)
        }
    }
}
