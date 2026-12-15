// Property tests for the identification table.

use hashid_rs::{Candidate, identify, identify_checksum, identify_tagged, tag_confirmed};
use proptest::prelude::*;

const HEX: &str = "0123456789abcdef";
const B64: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const BCRYPT: &str = "./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

fn hex(len: usize) -> impl Strategy<Value = String> {
    proptest::collection::vec(proptest::sample::select(HEX.as_bytes()), len)
        .prop_map(|v| String::from_utf8(v).unwrap())
}

fn from_alphabet(alpha: &'static str, len: usize) -> impl Strategy<Value = String> {
    proptest::collection::vec(proptest::sample::select(alpha.as_bytes()), len)
        .prop_map(|v| String::from_utf8(v).unwrap())
}

fn base64(bytes: &[u8]) -> String {
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(B64[((n >> (18 - 6 * i)) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

fn mode_of(c: &[Candidate], name: &str) -> Option<(Option<u32>, Option<String>)> {
    c.iter()
        .find(|c| c.name == name)
        .map(|c| (c.hashcat, c.john.clone()))
}

/// Hex lengths in the table: first candidate and number of candidates.
const LENGTHS: [(usize, &str, usize); 10] = [
    (8, "CRC32", 4),
    (16, "MySQL323 (pre-4.1)", 4),
    (32, "MD5", 10),
    (40, "SHA1", 6),
    (48, "Tiger-192", 3),
    (56, "SHA-224", 4),
    (64, "SHA-256", 11),
    (80, "RIPEMD-320", 1),
    (96, "SHA-384", 3),
    (128, "SHA-512", 6),
];

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn surrounding_whitespace_never_changes_the_result(s in "\\PC{0,80}", pre in "[ \t]{0,3}", post in "[ \t\r\n]{0,3}") {
        prop_assert_eq!(identify(&format!("{pre}{s}{post}")), identify(&s));
    }

    #[test]
    fn arbitrary_input_gives_distinct_named_candidates(s in "\\PC{0,200}") {
        let c = identify(&s);
        let mut names: Vec<&str> = c.iter().map(|c| c.name.as_str()).collect();
        prop_assert!(names.iter().all(|n| !n.is_empty()));
        names.sort_unstable();
        names.dedup();
        prop_assert_eq!(names.len(), c.len(), "{:?}", c);
    }

    #[test]
    fn hex_case_does_not_matter(h in "[0-9a-f]{1,160}") {
        prop_assert_eq!(identify(&h.to_uppercase()), identify(&h));
    }

    #[test]
    fn listed_hex_lengths_rank_their_top_type(i in 0..LENGTHS.len(), seed in hex(128)) {
        let (len, top, count) = LENGTHS[i];
        let c = identify(&seed[..len]);
        prop_assert_eq!(c.len(), count);
        prop_assert_eq!(c[0].name.as_str(), top);
    }

    #[test]
    fn other_hex_lengths_match_nothing(len in 1usize..200, seed in hex(200)) {
        prop_assume!(!LENGTHS.iter().any(|l| l.0 == len));
        prop_assert!(identify(&seed[..len]).is_empty(), "{}", len);
    }

    #[test]
    fn lettered_bcrypt_is_bcrypt_and_any_extra_char_is_not(
        v in proptest::sample::select(vec!["2a", "2b", "2x", "2y"]),
        cost in 4u32..32,
        body in from_alphabet(BCRYPT, 53),
        extra in proptest::sample::select(BCRYPT.as_bytes()),
    ) {
        let h = format!("${v}${cost:02}${body}");
        let c = identify(&h);
        prop_assert_eq!(c.len(), 1);
        prop_assert_eq!(
            (c[0].name.as_str(), c[0].hashcat, c[0].john.as_deref()),
            ("bcrypt", Some(3200), Some("bcrypt"))
        );
        let longer = format!("{h}{}", extra as char);
        prop_assert!(identify(&longer).iter().all(|c| c.name != "bcrypt"));
        prop_assert!(identify(&h[..h.len() - 1]).iter().all(|c| c.name != "bcrypt"));
    }

    #[test]
    fn base64_with_mixed_case_is_never_unmatched(bytes in proptest::collection::vec(any::<u8>(), 6..90)) {
        let b = base64(&bytes);
        let mixed = b.bytes().any(|c| c.is_ascii_uppercase()) && b.bytes().any(|c| c.is_ascii_lowercase());
        prop_assume!(mixed);
        prop_assert!(!identify(&b).is_empty(), "{}", b);
    }

    #[test]
    fn netntlm_forms(user in "[A-Za-z0-9]{0,12}", dom in "[A-Za-z0-9]{1,12}",
                     lm in hex(48), nt in hex(48), chal in hex(16), proof in hex(32), blob in hex(60)) {
        let v1 = identify(&format!("{user}::{dom}:{lm}:{nt}:{chal}"));
        prop_assert_eq!(mode_of(&v1, "NetNTLMv1"), Some((Some(5500), Some("netntlm".into()))));
        let v2 = identify(&format!("{user}::{dom}:{chal}:{proof}:{blob}"));
        prop_assert_eq!(mode_of(&v2, "NetNTLMv2"), Some((Some(5600), Some("netntlmv2".into()))));
    }

    #[test]
    fn checksum_seed_form_lists_crc32_mode(sum in hex(8), seed in hex(8)) {
        let c = identify(&format!("{sum}:{seed}"));
        prop_assert_eq!(mode_of(&c, "CRC32"), Some((Some(11500), None)));
        // The bare checksum is not a form hashcat's CRC32 mode loads.
        prop_assert!(identify(&sum).iter().all(|c| c.hashcat.is_none()));
    }

    #[test]
    fn mysql5_forms(h in hex(40)) {
        let star = identify(&format!("*{h}"));
        prop_assert_eq!(star.len(), 1);
        prop_assert_eq!((star[0].hashcat, star[0].john.as_deref()), (None, Some("mysql-sha1")));
        let bare = identify(&h);
        let m = bare.iter().find(|c| c.hashcat == Some(300));
        prop_assert_eq!(m.map(|c| c.john.as_deref()), Some(None));
    }

    #[test]
    fn blake2_tag_decides_the_hashcat_mode(h in hex(128)) {
        let tagged = identify(&format!("$BLAKE2${h}"));
        prop_assert_eq!(mode_of(&tagged, "BLAKE2b-512"), Some((Some(600), Some("raw-blake2".into()))));
        let bare = identify(&h);
        prop_assert_eq!(mode_of(&bare, "BLAKE2b-512"), Some((None, Some("raw-blake2".into()))));
    }

    #[test]
    fn kerberos_forms(user in "[a-z]{1,10}", realm in "[A-Z]{1,10}\\.COM", ck in hex(32), data in hex(64), salt in "[A-Za-z]{0,12}") {
        let s = |x: &str| Some(x.to_string());
        let asrep = identify(&format!("$krb5asrep$23${user}@{realm}:{ck}${data}"));
        prop_assert_eq!((asrep[0].hashcat, asrep[0].john.clone()), (Some(18200), s("krb5asrep")));
        let asrep_john = identify(&format!("$krb5asrep$23${ck}${data}"));
        prop_assert_eq!((asrep_john[0].hashcat, asrep_john[0].john.clone()), (None, s("krb5asrep")));
        for (e, m) in [("17", 19800), ("18", 19900)] {
            let hc = identify(&format!("$krb5pa${e}${user}${realm}${data}"));
            prop_assert_eq!((hc[0].hashcat, hc[0].john.clone()), (Some(m), None));
            let jn = identify(&format!("$krb5pa${e}${user}${realm}${salt}${data}"));
            prop_assert_eq!((jn[0].hashcat, jn[0].john.clone()), (None, s("krb5pa-sha1")));
        }
        let tgs = identify(&format!("$krb5tgs$23$*{user}${realm}$spn*${ck}${data}"));
        prop_assert_eq!((tgs[0].hashcat, tgs[0].john.clone()), (Some(13100), s("krb5tgs")));
    }
}

/// A file name as a checksum tool prints it: `\\`, newline and carriage
/// return escaped, and whether the line needs the leading `\\`.
fn escape_name(name: &str) -> (String, bool) {
    let escaped = name
        .replace('\\', "\\\\")
        .replace('\n', "\\n")
        .replace('\r', "\\r");
    let needed = escaped != name;
    (escaped, needed)
}

/// Checksum tags and the hex length each names.
const TAGS: [(&str, usize); 8] = [
    ("MD5", 32),
    ("SHA1", 40),
    ("SHA224", 56),
    ("SHA256", 64),
    ("SHA384", 96),
    ("SHA512", 128),
    ("BLAKE2b", 128),
    ("SM3", 64),
];

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    /// A hash identifies the same bare and wrapped in the GNU form, with any
    /// file name, in text or binary mode.
    #[test]
    fn gnu_wrapped_hash_identifies_like_the_bare_one(
        i in 0..LENGTHS.len(), seed in hex(128), upper in any::<bool>(),
        name in "[^\\x00]{1,40}", binary in any::<bool>(),
    ) {
        let len = LENGTHS[i].0;
        let h = if upper { seed[..len].to_uppercase() } else { seed[..len].to_string() };
        // Lines are read trimmed, so a name's trailing whitespace is lost.
        prop_assume!(name.trim_end() == name);
        let (escaped, needed) = escape_name(&name);
        let line = format!("{}{h}{}{escaped}", if needed { "\\" } else { "" }, if binary { " *" } else { "  " });
        let (ck, c) = identify_checksum(&line).unwrap();
        prop_assert_eq!(ck.hash, h.as_str());
        prop_assert_eq!(&ck.file, &name);
        prop_assert_eq!(ck.tag, None);
        prop_assert_eq!(c, identify(&h));
    }

    /// Wrapped in the tagged form, a hash gets the same candidates; a tag
    /// that fits only moves the candidate it names to the front.
    #[test]
    fn tagged_hash_identifies_like_the_bare_one(
        t in 0..TAGS.len(), i in 0..LENGTHS.len(), seed in hex(128),
        name in "[^\\x00]{1,40}",
    ) {
        let (tag, tag_len) = TAGS[t];
        let len = LENGTHS[i].0;
        let h = &seed[..len];
        // Lines are read trimmed, so a name's trailing whitespace is lost.
        prop_assume!(name.trim_end() == name);
        let (escaped, needed) = escape_name(&name);
        let line = format!("{}{tag} ({escaped}) = {h}", if needed { "\\" } else { "" });
        let (ck, c) = identify_checksum(&line).unwrap();
        prop_assert_eq!((ck.hash, ck.tag), (h, Some(tag)));
        prop_assert_eq!(&ck.file, &name);
        prop_assert_eq!(&c, &identify_tagged(h, tag));
        let bare = identify(h);
        let sorted = |v: &[Candidate]| { let mut n: Vec<String> = v.iter().map(|c| c.name.clone()).collect(); n.sort(); n };
        if len == tag_len {
            let named = tag_confirmed(h, tag).unwrap();
            prop_assert_eq!(&c[0].name, &named);
            let rest: Vec<&Candidate> = bare.iter().filter(|b| b.name != named).collect();
            prop_assert_eq!(c[1..].iter().collect::<Vec<_>>(), rest);
            prop_assert!(bare.iter().any(|b| b.name == named));
            prop_assert_eq!(sorted(&c), sorted(&bare));
        } else {
            prop_assert_eq!(c, bare);
        }
    }

    /// Lines that are hashes on their own are never taken apart.
    #[test]
    fn hash_lines_are_never_unwrapped(s in "\\PC{0,80}") {
        if !identify(&s).is_empty() {
            prop_assert!(identify_checksum(&s).is_none(), "{}", s);
        }
    }
}
