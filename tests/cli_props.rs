// Property tests for the command-line output: counts and agreement between
// the text and JSON forms and between file and stdin input.

use assert_cmd::Command;
use proptest::prelude::*;
use serde_json::Value;

fn run(args: &[&str], stdin: &[u8]) -> Vec<u8> {
    let out = Command::cargo_bin("hashid-rs")
        .unwrap()
        .args(args)
        .write_stdin(stdin.to_vec())
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    out.stdout
}

fn line() -> impl Strategy<Value = String> {
    prop_oneof![
        "[0-9a-f]{32}",
        "[0-9A-F]{40}",
        "[0-9a-f]{64}",
        "[0-9a-f]{8}(:[0-9a-f]{8})?",
        "\\$6\\$[a-z]{8}\\$[a-zA-Z0-9./]{20}",
        "[A-Za-z0-9+/]{4,40}={0,2}",
        "[ \t]{0,3}",
        "\\PC{0,30}",
    ]
}

/// Expected inputs: lines trimmed, blank ones dropped.
fn inputs(lines: &[String]) -> Vec<String> {
    lines
        .iter()
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty())
        .collect()
}

/// Text output parsed back into (hash, candidate lines) per input.
fn parse_text(text: &str, n: usize) -> Vec<(Option<String>, Vec<String>)> {
    let mut out: Vec<(Option<String>, Vec<String>)> = Vec::new();
    for l in text.lines() {
        if let Some(rest) = l.strip_prefix('[').filter(|_| n > 1) {
            let (num, hash) = rest.split_once("] ").unwrap();
            assert_eq!(num.parse::<usize>().unwrap(), out.len() + 1);
            out.push((Some(hash.to_string()), Vec::new()));
        } else if let Some(c) = l.strip_prefix("  ") {
            if out.is_empty() {
                out.push((None, Vec::new()));
            }
            out.last_mut().unwrap().1.push(c.to_string());
        } else {
            assert!(l.is_empty() && n > 1, "unexpected line {l:?}");
        }
    }
    out
}

fn candidate_line(c: &Value) -> String {
    let hashcat = c["hashcat"]
        .as_u64()
        .map_or("hashcat -".to_string(), |m| format!("hashcat {m}"));
    let john = c["john"]
        .as_str()
        .map_or("john -".to_string(), |j| format!("john {j}"));
    format!("{:<32} [{hashcat}] [{john}]", c["name"].as_str().unwrap())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(24))]

    #[test]
    fn text_and_json_report_every_input_once(lines in proptest::collection::vec(line(), 0..12)) {
        let stdin = lines.join("\n");
        let want = inputs(&lines);

        let json: Value = serde_json::from_slice(&run(&["--json"], stdin.as_bytes())).unwrap();
        let reports = json.as_array().unwrap();
        prop_assert_eq!(reports.len(), want.len());
        for (r, w) in reports.iter().zip(&want) {
            prop_assert_eq!(r["hash"].as_str().unwrap(), w.as_str());
            let lib = hashid_rs::identify(w);
            prop_assert_eq!(r["candidates"].as_array().unwrap().len(), lib.len());
        }

        let text = String::from_utf8(run(&[], stdin.as_bytes())).unwrap();
        let parsed = parse_text(&text, want.len());
        prop_assert_eq!(parsed.len(), want.len(), "{}", text);
        for ((hash, cands), r) in parsed.iter().zip(reports) {
            if want.len() > 1 {
                prop_assert_eq!(hash.as_deref(), r["hash"].as_str());
            }
            let from_json: Vec<String> = r["candidates"].as_array().unwrap().iter().map(candidate_line).collect();
            if from_json.is_empty() {
                prop_assert_eq!(cands, &vec!["no match".to_string()]);
            } else {
                prop_assert_eq!(cands, &from_json);
            }
        }
    }

    #[test]
    fn file_stdin_and_argument_agree(lines in proptest::collection::vec(line(), 1..8), json in any::<bool>()) {
        let stdin = lines.join("\r\n");
        let mut p = std::env::temp_dir();
        p.push(format!("hashid-rs-props-{}.txt", std::process::id()));
        std::fs::write(&p, &stdin).unwrap();
        let flag: &[&str] = if json { &["--json"] } else { &[] };
        let mut args = flag.to_vec();
        let path = p.to_str().unwrap().to_string();
        args.extend(["--file", path.as_str()]);
        let from_file = run(&args, b"");
        let _ = std::fs::remove_file(&p);
        prop_assert_eq!(&from_file, &run(flag, stdin.as_bytes()));

        let want = inputs(&lines);
        if want.len() == 1 {
            let mut args = flag.to_vec();
            args.extend(["--", lines.iter().find(|l| !l.trim().is_empty()).unwrap().as_str()]);
            prop_assert_eq!(&from_file, &run(&args, b""));
        }
    }
}
