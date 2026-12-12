use clap::Parser;

/// Identify the likely type of a hash.
#[derive(Parser)]
#[command(name = "hashid-rs", version, about)]
pub struct Cli {
    /// Hash to identify. Omit to read from --file or stdin.
    pub hash: Option<String>,

    /// Read hashes from a file, one per line.
    #[arg(short, long, conflicts_with = "hash")]
    pub file: Option<String>,

    /// Print results as JSON.
    #[arg(short, long)]
    pub json: bool,
}
