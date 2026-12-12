use std::path::PathBuf;

use clap::Parser;

/// Long description for `--help` and the man page.
const LONG_ABOUT: &str = "Identify the likely type of a hash.

Hashes are read one per line from --file or stdin. A line longer than 65536 \
bytes (the longest line read) is reported on stderr and skipped, and the rest \
of the input is still read.";

/// What the binary parses: the public options plus hidden packaging flags.
/// The man page and completions are generated from `Cli` alone, so the
/// packaging flags never show up in them.
#[derive(Parser)]
#[command(
    name = "hashid-rs",
    version,
    about = "Identify the likely type of a hash.",
    long_about = LONG_ABOUT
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
#[command(name = "hashid-rs", version, about, long_about = LONG_ABOUT)]
pub struct Cli {
    /// Hash to identify. Omit to read from --file or stdin.
    pub hash: Option<String>,

    /// Read hashes from a file, one per line.
    #[arg(short, long, conflicts_with = "hash")]
    pub file: Option<PathBuf>,

    /// Print results as JSON.
    #[arg(short, long)]
    pub json: bool,
}
