// End-to-end tests: run the built binary on real inputs and check exact output.

use assert_cmd::Command;
use std::fs;
use std::path::PathBuf;

fn bin() -> Command {
    Command::cargo_bin("hashid-rs").unwrap()
}

fn tmp(name: &str) -> PathBuf {
    let mut p = std::env::temp_dir();
    p.push(format!("hashid-rs-e2e-{}-{}", std::process::id(), name));
    p
}

#[test]
fn bcrypt_exact_line() {
    let out = bin()
        .arg("$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy")
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_eq!(
        String::from_utf8(out.stdout).unwrap(),
        "  bcrypt                           [hashcat 3200] [john bcrypt]\n"
    );
}

#[test]
fn sha512crypt_exact_line() {
    let out = bin().arg("$6$saltstring$hash").output().unwrap();
    assert_eq!(
        String::from_utf8(out.stdout).unwrap(),
        "  sha512crypt $6$, SHA512 (Unix)   [hashcat 1800] [john sha512crypt]\n"
    );
}

#[test]
fn json_exact() {
    let out = bin().args(["--json", "7196759210defdc0"]).output().unwrap();
    let expected = r#"[
  {
    "hash": "7196759210defdc0",
    "candidates": [
      {
        "name": "MySQL323 (pre-4.1)",
        "hashcat": 200,
        "john": "mysql"
      },
      {
        "name": "CRC64"
      },
      {
        "name": "DES (Oracle)"
      },
      {
        "name": "LM half",
        "hashcat": 3000,
        "john": "lm"
      }
    ]
  }
]
"#;
    assert_eq!(String::from_utf8(out.stdout).unwrap(), expected);
}

#[test]
fn file_multiple_hashes() {
    let path = tmp("hashes.txt");
    fs::write(
        &path,
        "$6$salt$x\n*2470C0C06DEE42FD1618BB99005ADCA2EC9D1E19\n",
    )
    .unwrap();
    let out = bin().arg("--file").arg(&path).output().unwrap();
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(text.contains("[1] $6$salt$x"));
    assert!(text.contains("sha512crypt"));
    assert!(text.contains("[2] *2470C0C06DEE42FD1618BB99005ADCA2EC9D1E19"));
    assert!(text.contains("MySQL 4.1+ (mysql5, double SHA1)"));
    fs::remove_file(&path).ok();
}

#[test]
fn stdin_pipe() {
    let out = bin()
        .write_stdin("da39a3ee5e6b4b0d3255bfef95601890afd80709\n")
        .output()
        .unwrap();
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(text.starts_with("  SHA1"));
    assert!(text.contains("[hashcat 100]"));
}

#[test]
fn no_match_reported() {
    let out = bin().arg("xyz").output().unwrap();
    assert_eq!(String::from_utf8(out.stdout).unwrap(), "  no match\n");
}

#[test]
fn argument_is_trimmed_like_file_lines() {
    let out = bin()
        .args(["--json", " 7196759210defdc0\r\n"])
        .output()
        .unwrap();
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(text.contains("\"hash\": \"7196759210defdc0\","), "{text}");
}
