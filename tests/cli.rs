use assert_cmd::Command;
use predicates::prelude::*;
use std::io::Write;

fn cmd() -> Command {
    Command::cargo_bin("hashid-rs").unwrap()
}

#[test]
fn argument_md5() {
    cmd()
        .arg("5f4dcc3b5aa765d61d8327deb882cf99")
        .assert()
        .success()
        .stdout(predicate::str::contains("MD5"))
        .stdout(predicate::str::contains("hashcat 0"))
        .stdout(predicate::str::contains("NTLM"));
}

#[test]
fn bcrypt_single_candidate() {
    cmd()
        .arg("$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy")
        .assert()
        .success()
        .stdout(predicate::str::contains("bcrypt"))
        .stdout(predicate::str::contains("hashcat 3200"));
}

#[test]
fn json_output() {
    cmd()
        .arg("--json")
        .arg("da39a3ee5e6b4b0d3255bfef95601890afd80709")
        .assert()
        .success()
        .stdout(predicate::str::contains("\"name\": \"SHA1\""))
        .stdout(predicate::str::contains("\"hashcat\": 100"));
}

#[test]
fn reads_stdin() {
    let mut c = cmd();
    c.write_stdin("5f4dcc3b5aa765d61d8327deb882cf99\nda39a3ee5e6b4b0d3255bfef95601890afd80709\n");
    c.assert()
        .success()
        .stdout(predicate::str::contains("MD5"))
        .stdout(predicate::str::contains("SHA1"));
}

#[test]
fn reads_file() {
    let f = tempfile_with("$6$salt$abcdef\n");
    cmd()
        .arg("--file")
        .arg(f.path())
        .assert()
        .success()
        .stdout(predicate::str::contains("sha512crypt"));
    f.close();
}

struct Temp {
    path: std::path::PathBuf,
}
impl Temp {
    fn path(&self) -> &std::path::Path {
        &self.path
    }
    fn close(self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

fn tempfile_with(contents: &str) -> Temp {
    tempfile_named("default", contents)
}

fn tempfile_named(name: &str, contents: &str) -> Temp {
    let mut p = std::env::temp_dir();
    p.push(format!("hashid-rs-test-{}-{name}.txt", std::process::id()));
    let mut f = std::fs::File::create(&p).unwrap();
    f.write_all(contents.as_bytes()).unwrap();
    Temp { path: p }
}

#[test]
fn closed_stdout_does_not_panic() {
    use std::io::Read;
    use std::process::{Command as StdCommand, Stdio};

    let f = tempfile_named("pipe", &"5f4dcc3b5aa765d61d8327deb882cf99\n".repeat(5000));
    let mut child = StdCommand::new(assert_cmd::cargo::cargo_bin("hashid-rs"))
        .arg("--file")
        .arg(f.path())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut first = [0u8; 16];
    child.stdout.take().unwrap().read_exact(&mut first).unwrap();
    let out = child.wait_with_output().unwrap();
    f.close();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!stderr.contains("panicked"), "stderr: {stderr}");
    assert!(out.status.success(), "status: {:?}", out.status);
}
