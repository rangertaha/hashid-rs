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

#[test]
fn several_inputs_exact_text() {
    let out = bin()
        .write_stdin("xyz\n$1$saltsalt$hash\n")
        .output()
        .unwrap();
    assert_eq!(
        String::from_utf8(out.stdout).unwrap(),
        "[1] xyz\n  no match\n\n\
         [2] $1$saltsalt$hash\n  md5crypt $1$, MD5 (Unix)         [hashcat 500] [john md5crypt]\n\n"
    );
}

#[test]
fn json_several_inputs_and_escaping() {
    let out = bin()
        .arg("--json")
        .write_stdin("a\"b\\c\n$9$x$y\n")
        .output()
        .unwrap();
    let expected = r#"[
  {
    "hash": "a\"b\\c",
    "candidates": []
  },
  {
    "hash": "$9$x$y",
    "candidates": [
      {
        "name": "Cisco IOS type 9 scrypt",
        "hashcat": 9300,
        "john": "scrypt"
      }
    ]
  }
]
"#;
    assert_eq!(String::from_utf8(out.stdout).unwrap(), expected);
}

#[test]
fn json_omits_missing_modes() {
    let out = bin().args(["--json", "SGVsbG8gV29ybGQh"]).output().unwrap();
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(
        text.contains("{\n        \"name\": \"Base64 encoding, not a hash\"\n      }"),
        "{text}"
    );
}

#[test]
fn dcc2_and_descrypt_exact_lines() {
    let out = bin()
        .write_stdin("$DCC2$10240#6848#e2829c8af2232fa53797e2f0e35e4626\n24leDr0hHfb3A\n")
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_eq!(
        String::from_utf8(out.stdout).unwrap(),
        "[1] $DCC2$10240#6848#e2829c8af2232fa53797e2f0e35e4626\n  \
         Domain Cached Credentials 2      [hashcat 2100] [john mscash2]\n\n\
         [2] 24leDr0hHfb3A\n  \
         descrypt, DES (Unix)             [hashcat 1500] [john descrypt]\n\n"
    );
}

// Output of checksum tools piped in.

/// Whether the installed coreutils `cksum` takes `-a` (coreutils 9.0+).
fn cksum_has_algorithms() -> bool {
    std::process::Command::new("cksum")
        .args(["-a", "md5", "/dev/null"])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

/// Run a shell pipeline with `hashid-rs` standing for the built binary.
fn pipeline(script: &str) -> std::process::Output {
    let bin = assert_cmd::cargo::cargo_bin("hashid-rs");
    std::process::Command::new("sh")
        .args(["-c", script, "sh"])
        .env("HASHID", bin)
        .output()
        .unwrap()
}

/// The Debian autopkgtest for hashid: `echo Debian | cksum -a ALG | hashid |
/// grep ALG`. The match must come from the identified candidate, which here
/// is listed first and marked with the tag, not from an echo of the input.
#[test]
fn debian_cksum_tagged_lines() {
    if !cksum_has_algorithms() {
        eprintln!("cksum -a not supported by the installed coreutils, skipping");
        return;
    }
    let cases = [
        (
            "md5",
            "MD5",
            "MD5                              [hashcat 0] [john raw-md5]",
        ),
        (
            "sha1",
            "SHA1",
            "SHA1                             [hashcat 100] [john raw-sha1]",
        ),
        (
            "sha384",
            "SHA384",
            "SHA-384                          [hashcat 10800] [john raw-sha384]",
        ),
        (
            "blake2b",
            "BLAKE2b",
            "BLAKE2b-512                      [hashcat -] [john raw-blake2]",
        ),
    ];
    for (alg, tag, first) in cases {
        let out = pipeline(&format!(
            "echo Debian | cksum -a {alg} | \"$HASHID\" | grep {tag}"
        ));
        assert!(out.status.success(), "{alg}: grep found nothing");
        let text = String::from_utf8(out.stdout).unwrap();
        // Other candidates may share the name (double MD5), never the tag.
        assert_eq!(
            text.lines().next(),
            Some(format!("  {first} (tag {tag})").as_str()),
            "{alg}"
        );
        assert!(text.lines().all(|l| l.starts_with("  ")), "{text}");

        // Without grep: no echo of the input, the tagged candidate first.
        let out = pipeline(&format!("echo Debian | cksum -a {alg} | \"$HASHID\""));
        assert!(out.status.success());
        let text = String::from_utf8(out.stdout).unwrap();
        assert!(
            text.starts_with(&format!("  {first} (tag {tag})\n")),
            "{text}"
        );
        assert!(!text.contains("(-)") && !text.contains(" = "), "{text}");
    }
}

#[test]
fn md5sum_line_from_stdin() {
    let out = bin()
        .write_stdin("32865e97b5342e762ab140e00f3da23b  -\n")
        .output()
        .unwrap();
    assert!(out.status.success());
    let plain = bin()
        .arg("32865e97b5342e762ab140e00f3da23b")
        .output()
        .unwrap();
    assert_eq!(out.stdout, plain.stdout);
    assert!(
        String::from_utf8(out.stdout)
            .unwrap()
            .starts_with("  MD5   ")
    );
}

#[test]
fn md5sum_pipeline() {
    let out = pipeline("echo Debian | md5sum | \"$HASHID\" --json");
    assert!(out.status.success());
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v[0]["hash"], "32865e97b5342e762ab140e00f3da23b");
    assert_eq!(v[0]["file"], "-");
    assert!(v[0].get("tag").is_none());
    assert_eq!(v[0]["candidates"][0]["name"], "MD5");
}

const SHA_X: &str = "73cb3858a687a8494ca3323053016282f3dad39d42cf62ca4e79dda2aac7d9ac";
const SHA_Y: &str = "3bb2abb69ebb27fbfe63c7639624c6ec5e331b841a5bc8c3ebc10b9285e90877";
const SHA_Z: &str = "594e519ae499312b29433b7dd8a97ff068defcba9755b6d5d00e84c524d67b06";

/// What `sha256sum -b` prints for files named `name with spaces`, `a\b` and
/// `nl<newline>name` holding "x\n", "y\n" and "z".
fn sha256sum_lines() -> String {
    format!("{SHA_X} *name with spaces\n\\{SHA_Y} *a\\\\b\n\\{SHA_Z} *nl\\nname\n")
}

#[test]
fn gnu_lines_for_several_files_in_text() {
    let path = tmp("SHA256SUMS");
    fs::write(&path, sha256sum_lines()).unwrap();
    let out = bin().arg("--file").arg(&path).output().unwrap();
    fs::remove_file(&path).ok();
    assert!(out.status.success());
    let text = String::from_utf8(out.stdout).unwrap();
    let plain = String::from_utf8(bin().arg(SHA_X).output().unwrap().stdout).unwrap();
    assert_eq!(
        text,
        format!(
            "[1] {SHA_X} (name with spaces)\n{plain}\n\
             [2] {SHA_Y} (a\\\\b)\n{plain}\n\
             [3] {SHA_Z} (nl\\nname)\n{plain}\n"
        )
    );
}

#[test]
fn gnu_lines_for_several_files_in_json() {
    let out = bin()
        .arg("--json")
        .write_stdin(sha256sum_lines())
        .output()
        .unwrap();
    assert!(out.status.success());
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let want = [
        (SHA_X, "name with spaces"),
        (SHA_Y, "a\\b"),
        (SHA_Z, "nl\nname"),
    ];
    assert_eq!(v.as_array().unwrap().len(), 3);
    for (r, (hash, file)) in v.as_array().unwrap().iter().zip(want) {
        assert_eq!(r["hash"], hash);
        assert_eq!(r["file"], file);
        assert!(r.get("tag").is_none());
        assert_eq!(r["candidates"][0]["name"], "SHA-256");
    }
}

#[test]
fn real_sha256sum_and_tagged_output() {
    let dir = tmp("sums");
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("name with spaces"), "x\n").unwrap();
    fs::write(dir.join("a\\b"), "y\n").unwrap();
    fs::write(dir.join("file1"), "x\n").unwrap();
    let run = |cmd: &str| {
        let out = std::process::Command::new("sh")
            .args([
                "-c",
                &format!("{cmd} file1 'name with spaces' 'a\\b' | \"$HASHID\" --json"),
            ])
            .current_dir(&dir)
            .env("HASHID", assert_cmd::cargo::cargo_bin("hashid-rs"))
            .output()
            .unwrap();
        assert!(out.status.success(), "{cmd}");
        serde_json::from_slice::<serde_json::Value>(&out.stdout).unwrap()
    };
    for (cmd, tag) in [
        ("sha256sum", None),
        ("sha256sum -b", None),
        ("sha256sum --tag", Some("SHA256")),
    ] {
        let v = run(cmd);
        let files: Vec<&str> = v
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["file"].as_str().unwrap())
            .collect();
        assert_eq!(files, ["file1", "name with spaces", "a\\b"], "{cmd}");
        assert_eq!(v[0]["hash"], SHA_X, "{cmd}");
        assert_eq!(v[2]["hash"], SHA_Y, "{cmd}");
        for r in v.as_array().unwrap() {
            assert_eq!(r.get("tag").and_then(|t| t.as_str()), tag, "{cmd}");
            assert_eq!(r["candidates"][0]["name"], "SHA-256", "{cmd}");
        }
    }
    fs::remove_dir_all(&dir).ok();
}

#[test]
fn b2sum_length_variant_names_blake2b_256() {
    let b256 = "462042a25115443c1a38df7bba235f8032bc57f7a5408cefee6a28fc4b25adc2";
    let out = bin()
        .write_stdin(format!("BLAKE2b-256 (-) = {b256}\n"))
        .output()
        .unwrap();
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(
        text.starts_with(
            "  BLAKE2b-256                      [hashcat -] [john -] (tag BLAKE2b-256)\n  SHA-256 "
        ),
        "{text}"
    );
}

#[test]
fn checksum_argument_is_taken_as_is() {
    let out = bin()
        .arg("32865e97b5342e762ab140e00f3da23b  -")
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_eq!(String::from_utf8(out.stdout).unwrap(), "  no match\n");
}

#[test]
fn hash_lines_are_not_unwrapped() {
    // Lines that are hashes in their own right, and checksum lines whose
    // digest matches nothing, are reported whole as before.
    let lines = "admin:5f4dcc3b5aa765d61d8327deb882cf99\nabc  file\n";
    let out = bin().arg("--json").write_stdin(lines).output().unwrap();
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v[0]["hash"], "admin:5f4dcc3b5aa765d61d8327deb882cf99");
    assert!(v[0].get("file").is_none());
    assert_eq!(v[1]["hash"], "abc  file");
    assert_eq!(v[1]["candidates"], serde_json::json!([]));
}
