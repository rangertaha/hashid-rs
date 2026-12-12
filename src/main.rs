mod cli;

use std::fs::File;
use std::io::{self, BufRead, BufReader, BufWriter, IsTerminal, Read, Write};

use anyhow::{Context, Result};
use clap::Parser;
use serde::Serialize;

use cli::Cli;
use hashid_rs::{Candidate, identify};

#[derive(Serialize)]
struct Report {
    hash: String,
    candidates: Vec<Candidate>,
}

fn main() -> Result<()> {
    let cli = Cli::parse();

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
        return Ok(vec![h.clone()]);
    }
    if let Some(path) = &cli.file {
        let f = File::open(path).with_context(|| format!("cannot open {path}"))?;
        return Ok(read_lines(BufReader::new(f)));
    }
    if io::stdin().is_terminal() {
        return Ok(Vec::new());
    }
    let mut s = String::new();
    io::stdin().read_to_string(&mut s)?;
    Ok(s.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(String::from)
        .collect())
}

fn read_lines<R: BufRead>(r: R) -> Vec<String> {
    r.lines()
        .map_while(Result::ok)
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty())
        .collect()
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
