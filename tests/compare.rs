// Opt-in black-box comparison with the original hashid.
// Ignored by default; run with: cargo test --test compare -- --ignored
// Skipped when the original hashid is not installed. Never reads its source.
//
// The two tools print in different formats, so this checks that the original
// also recognizes our top candidate family, not that the output is identical.

use assert_cmd::cargo::cargo_bin;
use std::process::Command;

fn orig_available() -> bool {
    Command::new("hashid")
        .arg("--help")
        .output()
        .map(|o| o.status.success() || !o.stdout.is_empty())
        .unwrap_or(false)
}

fn ours_top(hash: &str) -> String {
    let out = Command::new(cargo_bin("hashid-rs"))
        .arg(hash)
        .output()
        .unwrap();
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .next()
        .unwrap_or("")
        .to_string()
}

fn orig_text(hash: &str) -> String {
    let out = Command::new("hashid").arg(hash).output().unwrap();
    String::from_utf8_lossy(&out.stdout).into_owned()
}

#[test]
#[ignore]
fn original_recognizes_our_top_type() {
    if !orig_available() {
        eprintln!("original hashid not installed, skipping");
        return;
    }
    // hash, our top type, keyword the original is expected to list too
    let cases = [
        ("5f4dcc3b5aa765d61d8327deb882cf99", "MD5", "MD5"),
        ("da39a3ee5e6b4b0d3255bfef95601890afd80709", "SHA1", "SHA-1"),
        (
            "$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy",
            "bcrypt",
            "bcrypt",
        ),
        (
            "$1$O3JMY.Tw$AdLnLjQ/5jXF9.MTp3gHv/",
            "md5crypt $1$, MD5 (Unix)",
            "MD5 Crypt",
        ),
    ];
    for (hash, ours, keyword) in cases {
        let top = ours_top(hash);
        let name = top.trim().split("  ").next().unwrap_or("");
        assert_eq!(name, ours, "our top type for {hash}");
        let orig = orig_text(hash).to_lowercase();
        assert!(
            orig.contains(&keyword.to_lowercase()),
            "original did not list {keyword} for {hash}"
        );
    }
}
