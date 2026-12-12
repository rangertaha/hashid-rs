mod cli;

use std::fs::File;
use std::io::{self, BufWriter, IsTerminal, Read, Write};

use anyhow::{Context, Result};
use clap::{CommandFactory, Parser};
use serde::Serialize;

use cli::{Cli, Invocation};
use hashid_rs::{Candidate, identify};

#[derive(Serialize)]
struct Report {
    hash: String,
    candidates: Vec<Candidate>,
}

fn main() -> Result<()> {
    let inv = Invocation::parse();
    if let Some(shell) = inv.completions {
        // clap_complete panics if its writer fails, so render to memory first.
        let mut buf = Vec::new();
        clap_complete::generate(shell, &mut Cli::command(), "hashid-rs", &mut buf);
        return quiet_on_broken_pipe(write_stdout(&buf));
    }
    if inv.man {
        let mut buf = Vec::new();
        clap_mangen::Man::new(Cli::command()).render(&mut buf)?;
        return quiet_on_broken_pipe(write_stdout(&buf));
    }
    let cli = inv.cli;

    let stdin = io::stdin();
    let tty = stdin.is_terminal();
    let inputs = collect_inputs(&cli, stdin.lock(), tty, &mut io::stderr())?;
    let reports: Vec<Report> = inputs
        .into_iter()
        .map(|hash| {
            let candidates = identify(&hash);
            Report { hash, candidates }
        })
        .collect();

    quiet_on_broken_pipe(write_reports(&reports, cli.json))
}

/// The reader went away (e.g. `| head`); stop quietly. Other errors fail.
fn quiet_on_broken_pipe(r: io::Result<()>) -> Result<()> {
    match r {
        Err(e) if e.kind() == io::ErrorKind::BrokenPipe => Ok(()),
        r => Ok(r?),
    }
}

fn write_stdout(bytes: &[u8]) -> io::Result<()> {
    let mut out = io::stdout().lock();
    out.write_all(bytes)?;
    out.flush()
}

fn write_reports(reports: &[Report], json: bool) -> io::Result<()> {
    let mut out = BufWriter::new(io::stdout().lock());
    if json {
        serde_json::to_writer_pretty(&mut out, reports)?;
        writeln!(out)?;
    } else {
        write_text(&mut out, reports)?;
    }
    out.flush()
}

/// Inputs from the hash argument, `--file`, or else `stdin`. When stdin is a
/// terminal a short hint goes to `hint` before reading.
fn collect_inputs<R: Read, W: Write>(
    cli: &Cli,
    stdin: R,
    stdin_is_tty: bool,
    hint: &mut W,
) -> Result<Vec<String>> {
    if let Some(h) = &cli.hash {
        return Ok(vec![h.trim().to_string()]);
    }
    if let Some(path) = &cli.file {
        let f = File::open(path).with_context(|| format!("cannot open {path}"))?;
        return read_lines(f).with_context(|| format!("cannot read {path}"));
    }
    if stdin_is_tty {
        // Nothing was piped in: read what the user types, like the original.
        // The hint is best effort; it only goes to stderr.
        let _ = writeln!(
            hint,
            "hashid-rs: reading hashes from stdin, one per line; press Ctrl-D to finish"
        );
    }
    read_lines(stdin).context("cannot read stdin")
}

/// Read one hash per line. Read errors are reported; a line that is not valid
/// UTF-8 is decoded lossily so the lines after it are still processed. A
/// leading UTF-8 byte order mark (as some Windows editors write) is skipped.
fn read_lines<R: Read>(mut r: R) -> io::Result<Vec<String>> {
    let mut buf = Vec::new();
    r.read_to_end(&mut buf)?;
    let text = buf.strip_prefix(b"\xef\xbb\xbf").unwrap_or(&buf);
    Ok(text
        .split(|&b| b == b'\n')
        .map(|l| String::from_utf8_lossy(l).trim().to_string())
        .filter(|l| !l.is_empty())
        .collect())
}

fn write_text<W: Write>(out: &mut W, reports: &[Report]) -> io::Result<()> {
    let many = reports.len() > 1;
    for (i, r) in reports.iter().enumerate() {
        if many {
            writeln!(out, "[{}] {}", i + 1, r.hash)?;
        }
        if r.candidates.is_empty() {
            writeln!(out, "  no match")?;
        }
        for c in &r.candidates {
            let hashcat = c
                .hashcat
                .map(|m| format!("hashcat {m}"))
                .unwrap_or_else(|| "hashcat -".to_string());
            let john = c
                .john
                .as_deref()
                .map(|j| format!("john {j}"))
                .unwrap_or_else(|| "john -".to_string());
            writeln!(out, "  {:<32} [{}] [{}]", c.name, hashcat, john)?;
        }
        if many {
            writeln!(out)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cli(hash: Option<&str>) -> Cli {
        Cli {
            hash: hash.map(str::to_string),
            file: None,
            json: false,
        }
    }

    #[test]
    fn terminal_stdin_is_read_with_a_hint() {
        let mut hint = Vec::new();
        let got = collect_inputs(
            &cli(None),
            &b"5f4dcc3b5aa765d61d8327deb882cf99\n"[..],
            true,
            &mut hint,
        )
        .unwrap();
        assert_eq!(got, ["5f4dcc3b5aa765d61d8327deb882cf99"]);
        let hint = String::from_utf8(hint).unwrap();
        assert!(hint.contains("Ctrl-D"), "{hint}");
    }

    #[test]
    fn piped_stdin_has_no_hint() {
        let mut hint = Vec::new();
        let got = collect_inputs(&cli(None), &b"abc\n\n"[..], false, &mut hint).unwrap();
        assert_eq!(got, ["abc"]);
        assert!(hint.is_empty());
    }

    #[test]
    fn argument_wins_over_stdin() {
        let mut hint = Vec::new();
        let got = collect_inputs(&cli(Some("x")), &b"y\n"[..], true, &mut hint).unwrap();
        assert_eq!(got, ["x"]);
        assert!(hint.is_empty());
    }
}
