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

mod generated {
    use super::{orig_available, orig_text, ours_top};
    use proptest::prelude::*;

    // hex length, our top type, the name the original prints for it
    const LENGTHS: [(usize, &str, &str); 10] = [
        (8, "CRC32", "CRC-32"),
        (16, "MySQL323 (pre-4.1)", "MySQL323"),
        (32, "MD5", "MD5"),
        (40, "SHA1", "SHA-1"),
        (48, "Tiger-192", "Tiger-192"),
        (56, "SHA-224", "SHA-224"),
        (64, "SHA-256", "SHA-256"),
        (80, "RIPEMD-320", "RIPEMD-320"),
        (96, "SHA-384", "SHA-384"),
        (128, "SHA-512", "SHA-512"),
    ];

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(24))]

        #[test]
        #[ignore]
        fn original_lists_our_top_type_for_random_hex(i in 0..LENGTHS.len(), seed in "[0-9a-f]{128}", upper in any::<bool>()) {
            if !orig_available() {
                return Ok(());
            }
            let (len, ours, theirs) = LENGTHS[i];
            let h = if upper { seed[..len].to_uppercase() } else { seed[..len].to_string() };
            let top = ours_top(&h);
            prop_assert_eq!(top.trim().split("  ").next().unwrap_or(""), ours);
            let orig = orig_text(&h);
            prop_assert!(
                orig.lines().any(|l| l.trim_end() == format!("[+] {theirs}")),
                "original did not list {} for {}:\n{}", theirs, h, orig
            );
        }
    }
}
