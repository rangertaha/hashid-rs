// Opt-in differential test against an installed hashcat.
// Ignored by default; run with: cargo test --test hashcat -- --ignored
// Skipped when hashcat is not installed.
//
// For every example hash hashcat ships (`--example-hashes`):
// - if the example's mode is one hashid-rs ever names, hashid-rs names it for
//   that example;
// - every hashcat mode hashid-rs names for the example loads it.

use std::collections::{BTreeMap, BTreeSet};
use std::process::Command;

use hashid_rs::identify;
use serde_json::Value;

fn examples() -> Option<Vec<(u32, String)>> {
    let out = Command::new("hashcat")
        .args(["--example-hashes", "--machine-readable", "--quiet"])
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    let json: Value = serde_json::from_str(&text[text.find('{')?..]).ok()?;
    let mut v = Vec::new();
    for (mode, e) in json.as_object()? {
        if e["example_hash_format"] == "plain"
            && let (Ok(m), Some(h)) = (mode.parse(), e["example_hash"].as_str())
        {
            v.push((m, h.to_string()));
        }
    }
    Some(v)
}

/// The hashes hashcat refuses to load in `mode`.
fn rejected(mode: u32, hashes: &[&str]) -> BTreeSet<String> {
    let mut path = std::env::temp_dir();
    path.push(format!(
        "hashid-rs-hashcat-{}-{mode}.txt",
        std::process::id()
    ));
    std::fs::write(&path, hashes.join("\n") + "\n").unwrap();
    let out = Command::new("hashcat")
        .args([
            "-m",
            &mode.to_string(),
            "--left",
            "--potfile-path=/dev/null",
        ])
        .arg(&path)
        .output()
        .unwrap();
    let _ = std::fs::remove_file(&path);
    let all = String::from_utf8_lossy(&out.stdout) + String::from_utf8_lossy(&out.stderr);
    all.lines()
        .filter_map(|l| l.strip_prefix("Hashfile '")?.split(" on line ").nth(1))
        .map(|rest| {
            let n: usize = rest.split(' ').next().unwrap().parse().unwrap();
            hashes[n - 1].to_string()
        })
        .collect()
}

#[test]
#[ignore]
fn hashcat_examples_and_named_modes_agree() {
    let Some(examples) = examples() else {
        eprintln!("hashcat not installed, skipping");
        return;
    };
    let named: Vec<BTreeSet<u32>> = examples
        .iter()
        .map(|(_, h)| identify(h).iter().filter_map(|c| c.hashcat).collect())
        .collect();
    let ours: BTreeSet<u32> = named.iter().flatten().copied().collect();
    let mut failures = Vec::new();
    for ((mode, hash), modes) in examples.iter().zip(&named) {
        if ours.contains(mode) && !modes.contains(mode) {
            failures.push(format!("example for {mode} does not name {mode}: {hash}"));
        }
    }
    let mut by_mode: BTreeMap<u32, Vec<&str>> = BTreeMap::new();
    for ((_, hash), modes) in examples.iter().zip(&named) {
        for m in modes {
            by_mode.entry(*m).or_default().push(hash);
        }
    }
    for (mode, hashes) in by_mode {
        for h in rejected(mode, &hashes) {
            failures.push(format!("hashcat {mode} rejects {h}"));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
