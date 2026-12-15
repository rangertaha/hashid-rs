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
fn hashcat_only_and_john_only() {
    cmd()
        .args(["--hashcat-only", "5f4dcc3b5aa765d61d8327deb882cf99"])
        .assert()
        .success()
        .stdout(predicate::str::contains("double MD5"))
        .stdout(predicate::str::contains("hashcat -").not());
    cmd()
        .args(["--john-only", "5f4dcc3b5aa765d61d8327deb882cf99"])
        .assert()
        .success()
        .stdout(predicate::str::contains("MD2"))
        .stdout(predicate::str::contains("john -").not());
    cmd()
        .args(["--hashcat-only", "$y$j9T$abc$def"])
        .assert()
        .success()
        .stdout("  no match\n");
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

const BAD_UTF8: &[u8] =
    b"5f4dcc3b5aa765d61d8327deb882cf99\n\xff\xfe\nda39a3ee5e6b4b0d3255bfef95601890afd80709\n";

#[test]
fn file_keeps_going_after_invalid_utf8_line() {
    let mut p = std::env::temp_dir();
    p.push(format!("hashid-rs-test-{}-badutf8.txt", std::process::id()));
    std::fs::write(&p, BAD_UTF8).unwrap();
    let out = cmd().arg("--file").arg(&p).output().unwrap();
    let _ = std::fs::remove_file(&p);
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        text.contains("[1] 5f4dcc3b5aa765d61d8327deb882cf99"),
        "{text}"
    );
    assert!(
        text.contains("[3] da39a3ee5e6b4b0d3255bfef95601890afd80709"),
        "{text}"
    );
}

#[test]
fn stdin_keeps_going_after_invalid_utf8_line() {
    let out = cmd().write_stdin(BAD_UTF8).output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        text.contains("[1] 5f4dcc3b5aa765d61d8327deb882cf99"),
        "{text}"
    );
    assert!(
        text.contains("[3] da39a3ee5e6b4b0d3255bfef95601890afd80709"),
        "{text}"
    );
}

#[test]
fn unreadable_file_is_an_error() {
    cmd()
        .arg("--file")
        .arg(std::env::temp_dir())
        .assert()
        .failure()
        .stderr(predicate::str::contains("cannot read"));
}

#[test]
fn hash_argument_and_file_conflict() {
    cmd()
        .arg("5f4dcc3b5aa765d61d8327deb882cf99")
        .arg("--file")
        .arg("/nonexistent/hashes.txt")
        .assert()
        .code(2)
        .stderr(predicate::str::contains("cannot be used with"));
}

#[test]
fn man_page_from_binary() {
    let out = cmd().arg("--man").output().unwrap();
    assert!(out.status.success());
    let man = String::from_utf8(out.stdout).unwrap();
    assert!(man.contains(".TH hashid-rs 1"), "{man}");
    assert!(man.contains("\\-\\-file"), "{man}");
    assert!(!man.contains("completions"), "{man}");
    assert!(!man.contains("\\-\\-man"), "{man}");
}

#[test]
fn completions_from_binary() {
    for shell in ["bash", "zsh", "fish"] {
        let out = cmd().args(["--completions", shell]).output().unwrap();
        assert!(out.status.success(), "{shell}");
        let text = String::from_utf8(out.stdout).unwrap();
        assert!(text.contains("hashid-rs"), "{shell}: {text}");
        assert!(text.contains("file"), "{shell}: {text}");
        assert!(!text.contains("completions"), "{shell}: {text}");
        assert!(!text.contains("--man"), "{shell}: {text}");
    }
}

#[test]
fn generator_flags_hidden_from_help() {
    let out = cmd().arg("--help").output().unwrap();
    let help = String::from_utf8(out.stdout).unwrap();
    assert!(!help.contains("--man"), "{help}");
    assert!(!help.contains("--completions"), "{help}");
}

#[test]
fn generator_flags_are_exclusive() {
    cmd()
        .args(["--man", "5f4dcc3b5aa765d61d8327deb882cf99"])
        .assert()
        .code(2);
}

#[test]
fn file_with_utf8_bom_and_crlf() {
    let f = tempfile_named(
        "bom",
        "\u{feff}5f4dcc3b5aa765d61d8327deb882cf99\r\nda39a3ee5e6b4b0d3255bfef95601890afd80709\r\n",
    );
    let out = cmd().arg("--file").arg(f.path()).output().unwrap();
    f.close();
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(
        text.starts_with("[1] 5f4dcc3b5aa765d61d8327deb882cf99\n  MD5 "),
        "{text:?}"
    );
    assert!(
        text.contains("[2] da39a3ee5e6b4b0d3255bfef95601890afd80709\n  SHA1 "),
        "{text:?}"
    );
}

#[test]
fn stdin_with_utf8_bom() {
    let out = cmd()
        .write_stdin("\u{feff}5f4dcc3b5aa765d61d8327deb882cf99\n")
        .output()
        .unwrap();
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(text.starts_with("  MD5 "), "{text:?}");
}

#[test]
fn missing_file_is_an_error() {
    cmd()
        .arg("--file")
        .arg("/nonexistent/hashid-rs/hashes.txt")
        .assert()
        .code(1)
        .stdout("")
        .stderr(predicate::str::contains(
            "cannot open /nonexistent/hashid-rs/hashes.txt",
        ));
}

#[cfg(target_os = "linux")]
#[test]
fn write_error_other_than_broken_pipe_fails() {
    let full = std::fs::File::create("/dev/full").unwrap();
    let out = std::process::Command::new(assert_cmd::cargo::cargo_bin("hashid-rs"))
        .arg("5f4dcc3b5aa765d61d8327deb882cf99")
        .stdout(full)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("No space left"), "{stderr}");
}

#[cfg(target_os = "linux")]
#[test]
fn man_page_write_error_fails() {
    // Packaging redirects --man into a file; a failed write must not pass.
    let full = std::fs::File::create("/dev/full").unwrap();
    let out = std::process::Command::new(assert_cmd::cargo::cargo_bin("hashid-rs"))
        .arg("--man")
        .stdout(full)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
}

#[cfg(target_os = "linux")]
#[test]
fn help_and_version_write_error_fails() {
    for flag in ["--help", "-h", "--version"] {
        let full = std::fs::File::create("/dev/full").unwrap();
        let out = std::process::Command::new(assert_cmd::cargo::cargo_bin("hashid-rs"))
            .arg(flag)
            .stdout(full)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{flag}: {stderr}");
        assert!(stderr.contains("No space left"), "{flag}: {stderr}");
    }
}

#[test]
fn unknown_option_is_a_usage_error() {
    cmd()
        .arg("--nope")
        .assert()
        .code(2)
        .stderr(predicate::str::contains("--nope"));
}

#[test]
fn unknown_completion_shell_is_a_usage_error() {
    cmd()
        .args(["--completions", "tcsh"])
        .assert()
        .code(2)
        .stderr(predicate::str::contains("tcsh"));
}

#[test]
fn version_flag() {
    cmd()
        .arg("--version")
        .assert()
        .success()
        .stdout(format!("hashid-rs {}\n", env!("CARGO_PKG_VERSION")));
}

#[test]
fn empty_stdin_prints_nothing_or_empty_json() {
    cmd().write_stdin("\n \r\n").assert().success().stdout("");
    cmd()
        .arg("--json")
        .write_stdin("")
        .assert()
        .success()
        .stdout("[]\n");
}

#[test]
fn file_and_stdin_give_the_same_output() {
    let input = "5f4dcc3b5aa765d61d8327deb882cf99\nxyz\n$6$salt$abc\n";
    let f = tempfile_named("same", input);
    let from_file = cmd().arg("--file").arg(f.path()).output().unwrap();
    f.close();
    let from_stdin = cmd().write_stdin(input).output().unwrap();
    assert!(from_file.status.success());
    assert_eq!(from_file.stdout, from_stdin.stdout);
}

#[cfg(target_os = "linux")]
#[test]
fn completions_write_error_fails_without_panic() {
    for shell in ["bash", "zsh", "fish"] {
        let full = std::fs::File::create("/dev/full").unwrap();
        let out = std::process::Command::new(assert_cmd::cargo::cargo_bin("hashid-rs"))
            .args(["--completions", shell])
            .stdout(full)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!stderr.contains("panicked"), "{shell}: {stderr}");
        assert_eq!(out.status.code(), Some(1), "{shell}: {stderr}");
    }
}

#[test]
fn output_streams_before_input_ends() {
    // Reports are written as lines arrive instead of after the whole input
    // has been read and kept in memory.
    use std::io::Read;
    use std::process::{Command as StdCommand, Stdio};
    use std::sync::mpsc;
    use std::time::Duration;

    let mut child = StdCommand::new(assert_cmd::cargo::cargo_bin("hashid-rs"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = child.stdout.take().unwrap();
    let (done_tx, done_rx) = mpsc::channel::<()>();
    let writer = std::thread::spawn(move || {
        let lines = "5f4dcc3b5aa765d61d8327deb882cf99\n".repeat(2000);
        stdin.write_all(lines.as_bytes()).unwrap();
        stdin.flush().unwrap();
        // Keep stdin open until the reader is finished.
        let _ = done_rx.recv_timeout(Duration::from_secs(20));
        drop(stdin);
    });
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut first = [0u8; 4096];
        let r = stdout.read_exact(&mut first).map(|_| first.to_vec());
        let _ = tx.send(r);
        let mut rest = Vec::new();
        let _ = stdout.read_to_end(&mut rest);
    });
    let got = rx.recv_timeout(Duration::from_secs(10));
    done_tx.send(()).unwrap();
    writer.join().unwrap();
    child.wait().unwrap();
    let first = got.expect("no output while stdin was still open").unwrap();
    assert!(
        String::from_utf8_lossy(&first).starts_with("[1] 5f4dcc3b5aa765d61d8327deb882cf99\n  MD5 "),
        "{}",
        String::from_utf8_lossy(&first)
    );
}

#[test]
fn overlong_line_is_reported_once_and_skipped() {
    // One 1 MiB line with no hash in it, then a real hash.
    let mut input = vec![b'a'; 1 << 20];
    input.extend_from_slice(b"\n5f4dcc3b5aa765d61d8327deb882cf99\n");
    let out = cmd().write_stdin(input.clone()).output().unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8(out.stdout).unwrap();
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(
        stdout.starts_with("  MD5 "),
        "{}",
        &stdout[..stdout.len().min(200)]
    );
    assert_eq!(
        stderr.matches("longer than 65536 bytes").count(),
        1,
        "{stderr}"
    );
    assert!(stderr.contains("line 1 "), "{stderr}");

    let f = tempfile_named("long", "");
    std::fs::write(f.path(), &input).unwrap();
    let out = cmd().arg("--file").arg(f.path()).output().unwrap();
    f.close();
    assert!(String::from_utf8_lossy(&out.stdout).starts_with("  MD5 "));
    assert!(String::from_utf8_lossy(&out.stderr).contains("longer than 65536 bytes"));
}

#[test]
fn longest_line_read_is_documented() {
    let out = cmd().arg("--man").output().unwrap();
    let man = String::from_utf8(out.stdout).unwrap();
    assert!(man.contains("65536"), "{man}");
    let out = cmd().arg("--help").output().unwrap();
    assert!(String::from_utf8(out.stdout).unwrap().contains("65536"));
}

#[cfg(target_os = "linux")]
#[test]
fn endless_line_keeps_memory_flat() {
    use std::process::{Command as StdCommand, Stdio};
    let mut child = StdCommand::new(assert_cmd::cargo::cargo_bin("hashid-rs"))
        .stdin(std::fs::File::open("/dev/zero").unwrap())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    std::thread::sleep(std::time::Duration::from_millis(1500));
    let status =
        std::fs::read_to_string(format!("/proc/{}/status", child.id())).unwrap_or_default();
    child.kill().unwrap();
    let out = child.wait_with_output().unwrap();
    let rss_kb: u64 = status
        .lines()
        .find_map(|l| l.strip_prefix("VmHWM:"))
        .and_then(|v| v.split_whitespace().next()?.parse().ok())
        .expect("process exited early");
    assert!(rss_kb < 32 * 1024, "peak RSS {rss_kb} kB");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        stderr.matches("longer than 65536 bytes").count(),
        1,
        "{stderr}"
    );
}

#[cfg(unix)]
#[test]
fn file_path_need_not_be_utf8() {
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt;

    // A Latin-1 file name, as older systems and archives still produce.
    let mut name = std::env::temp_dir().into_os_string().into_vec();
    name.extend_from_slice(format!("/hashid-rs-test-{}-caf", std::process::id()).as_bytes());
    name.extend_from_slice(b"\xe9.txt");
    let path = std::path::PathBuf::from(OsString::from_vec(name));
    std::fs::write(&path, "5f4dcc3b5aa765d61d8327deb882cf99\n").unwrap();
    let out = cmd().arg("--file").arg(&path).output().unwrap();
    let _ = std::fs::remove_file(&path);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).starts_with("  MD5 "));
}

#[cfg(target_os = "linux")]
#[test]
fn overlong_line_warning_survives_a_full_stderr() {
    use std::process::{Command as StdCommand, Stdio};

    let full = std::fs::OpenOptions::new()
        .write(true)
        .open("/dev/full")
        .unwrap();
    let mut input = vec![b'a'; 70_000];
    input.extend_from_slice(b"\n5f4dcc3b5aa765d61d8327deb882cf99\n");
    let f = tempfile_named("full-stderr", std::str::from_utf8(&input).unwrap());
    let out = StdCommand::new(assert_cmd::cargo::cargo_bin("hashid-rs"))
        .arg("--file")
        .arg(f.path())
        .stdin(Stdio::null())
        .stderr(full)
        .output()
        .unwrap();
    f.close();
    assert_eq!(out.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&out.stdout).starts_with("  MD5 "));
}

#[test]
fn jwt_tool_names_follow_the_signing_algorithm() {
    let payload = "eyJzdWIiOiIxMjM0NTY3ODkwIn0";
    let hs256 = format!(
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.{payload}.Rq8IxqeX7eA6GgYxlcHdPFVRNFFZc5rEI3MQTZZbK3I"
    );
    let rs256 = format!(
        "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.{payload}.{}",
        "A".repeat(342)
    );
    let out = cmd()
        .arg("--json")
        .write_stdin(format!("{hs256}\n{rs256}\n"))
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let v: serde_json::Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(
        v[0]["candidates"],
        serde_json::json!([
            {"name": "JWT (JSON Web Token)", "hashcat": 16500, "john": "hmac-sha256"}
        ])
    );
    // Without a tool that takes it, the keys are left out rather than null.
    assert_eq!(
        v[1]["candidates"],
        serde_json::json!([{"name": "JWT (JSON Web Token)"}])
    );
    cmd()
        .arg(&rs256)
        .assert()
        .success()
        .stdout("  JWT (JSON Web Token)             [hashcat -] [john -]\n");
}

#[test]
fn ripemd320_text_output() {
    cmd()
        .arg("8339009b816d4e4c2a6be3c6e1daac6aca69a7670ecdc583adfca0db17cc8f08ce35d6c759b038ab")
        .assert()
        .success()
        .stdout("  RIPEMD-320                       [hashcat 33600] [john -]\n");
}
