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
        let mut out = io::stdout().lock();
        clap_complete::generate(shell, &mut Cli::command(), "hashid-rs", &mut out);
        return Ok(());
    }
    if inv.man {
        let mut out = io::stdout().lock();
        clap_mangen::Man::new(Cli::command()).render(&mut out)?;
        return Ok(());
    }
    let cli = inv.cli;

    let inputs = collect_inputs(&cli)?;
    let reports: Vec<Report> = inputs
        .into_iter()
        .map(|hash| {
            let candidates = identify(&hash);
            Report { hash, candidates }
        })
        .collect();

    match write_reports(&reports, cli.json) {
        // The reader went away (e.g. `| head`); stop quietly.
        Err(e) if e.kind() == io::ErrorKind::BrokenPipe => Ok(()),
        r => Ok(r?),
    }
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

fn collect_inputs(cli: &Cli) -> Result<Vec<String>> {
    if let Some(h) = &cli.hash {
        return Ok(vec![h.trim().to_string()]);
    }
    if let Some(path) = &cli.file {
        let f = File::open(path).with_context(|| format!("cannot open {path}"))?;
        return read_lines(f).with_context(|| format!("cannot read {path}"));
    }
    if io::stdin().is_terminal() {
        return Ok(Vec::new());
    }
    read_lines(io::stdin().lock()).context("cannot read stdin")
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
