use clap::Parser;

/// What the binary parses: the public options plus hidden packaging flags.
/// The man page and completions are generated from `Cli` alone, so the
/// packaging flags never show up in them.
#[derive(Parser)]
#[command(
    name = "hashid-rs",
    version,
    about = "Identify the likely type of a hash."
)]
pub struct Invocation {
    #[command(flatten)]
    pub cli: Cli,

    /// Print shell completions for SHELL and exit (used for packaging).
    #[arg(long, value_name = "SHELL", exclusive = true, hide = true)]
    pub completions: Option<clap_complete::Shell>,

    /// Print the man page and exit (used for packaging).
    #[arg(long, exclusive = true, hide = true)]
    pub man: bool,
}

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
