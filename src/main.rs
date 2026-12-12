use std::fs::File;
use std::io::{self, BufRead, BufReader, IsTerminal, Read};

use anyhow::{Context, Result};
use clap::Parser;
use serde::Serialize;

use hashid_rs::{Candidate, identify};

/// Identify the likely type of a hash.
#[derive(Parser)]
#[command(name = "hashid-rs", version, about)]
struct Cli {
    /// Hash to identify. Omit to read from --file or stdin.
    hash: Option<String>,

    /// Read hashes from a file, one per line.
    #[arg(short, long)]
    file: Option<String>,

    /// Print results as JSON.
    #[arg(short, long)]
    json: bool,
}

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

    if cli.json {
        println!("{}", serde_json::to_string_pretty(&reports)?);
    } else {
        print_text(&reports);
    }
    Ok(())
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

fn print_text(reports: &[Report]) {
    let many = reports.len() > 1;
    for (i, r) in reports.iter().enumerate() {
        if many {
            println!("[{}] {}", i + 1, r.hash);
        }
        if r.candidates.is_empty() {
            println!("  no match");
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
            println!("  {:<32} [{}] [{}]", c.name, hashcat, john);
        }
        if many {
            println!();
        }
    }
}
