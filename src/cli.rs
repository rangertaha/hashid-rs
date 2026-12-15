use std::path::PathBuf;

use clap::Parser;

/// Long description for `--help` and the man page.
const LONG_ABOUT: &str = "Identify the likely type of a hash.

Hashes are read one per line from --file or stdin. A line longer than 65536 \
bytes (the longest line read) is reported on stderr and skipped, and the rest \
of the input is still read.

Lines written by checksum tools (md5sum, sha1sum, sha256sum and the other \
sha*sum tools, b2sum, and cksum) are identified by the digest in them, so \
their output can be piped in: the GNU form \"<hex>  <file>\" or \
\"<hex> *<file>\", and the tagged form of --tag and cksum -a, \
\"<ALG> (<file>) = <hex>\", with or without a leading backslash for escaped \
file names. With several lines, each report is headed by the digest and \
the file name. In the tagged form the candidate the tag names (MD5, SHA1, \
SHA224 to SHA512, SHA3-*, BLAKE2b, BLAKE2b-<bits>, SM3) comes first, \
marked \"(tag <ALG>)\", when the digest has its length; the other \
candidates for that length follow. With --json such a report also has \
\"file\" (the file name, unescaped) and, for the tagged form, \"tag\". \
A line that is a hash on its own, such as user:hash or NetNTLM, is \
identified as it is, and so is a hash given as an argument.

--hashcat-only and --john-only leave out the candidates that hashcat, or \
john, has no mode or format for. Given both, a candidate needs both. An input \
whose candidates are all left out is reported as no match.

Examples:
  hashid-rs 5f4dcc3b5aa765d61d8327deb882cf99
  hashid-rs --hashcat-only --file hashes.txt
  hashid-rs --file hashes.txt
  md5sum file | hashid-rs
  sha256sum *.iso | hashid-rs --json
  cksum -a blake2b file | hashid-rs";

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

    /// List only candidates hashcat has a mode for.
    #[arg(long)]
    pub hashcat_only: bool,

    /// List only candidates john has a format for.
    #[arg(long)]
    pub john_only: bool,
}
