mod commands;

use clap::{Parser, Subcommand};
use lockbox_protocol::FileId;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

#[derive(Parser)]
#[command(version, about = "Short-lived encrypted file sharing")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    Keygen {
        #[arg(long)]
        secret: PathBuf,
        #[arg(long)]
        public: PathBuf,
    },
    Upload {
        #[arg(long)]
        server: SocketAddr,
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        file: PathBuf,
        #[arg(long = "to", required = true)]
        recipients: Vec<PathBuf>,
    },
    Fetch {
        #[arg(long)]
        server: SocketAddr,
        #[arg(long)]
        key: PathBuf,
        id: FileId,
        #[arg(long)]
        output: PathBuf,
    },
    Delete {
        #[arg(long)]
        server: SocketAddr,
        #[arg(long)]
        key: PathBuf,
        id: FileId,
    },
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let cli = Cli::parse();

    match tokio::time::timeout(Duration::from_secs(60), run(cli)).await {
        Ok(Ok(())) => ExitCode::SUCCESS,
        Ok(Err(error)) => {
            eprintln!("lockbox: {error}");
            ExitCode::FAILURE
        }
        Err(_) => {
            eprintln!("lockbox: command timed out");
            ExitCode::FAILURE
        }
    }
}

async fn run(cli: Cli) -> commands::Result<()> {
    match cli.command {
        Command::Keygen { secret, public } => commands::keygen(secret, public),
        Command::Upload { server, key, file, recipients } => {
            commands::upload(server.to_string(), key, file, recipients).await
        }
        Command::Fetch { server, key, id, output } => {
            commands::fetch(server.to_string(), key, id, output).await
        }
        Command::Delete { server, key, id } => {
            commands::delete(server.to_string(), key, id).await
        }
    }
}