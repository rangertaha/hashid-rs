//! Lines written by checksum tools: GNU coreutils `md5sum`, `sha*sum`,
//! `b2sum` and `cksum`, in their default form and in the BSD tagged form of
//! `--tag` and `cksum -a`.
//!
//! Default form: `<hex>  <name>`, or `<hex> *<name>` for binary mode.
//! Tagged form: `<ALG> (<name>) = <hex>`. In both, a line that starts with
//! `\` has a file name with `\\`, `\n` and `\r` escaped.

use crate::{Candidate, identify, is_hex};

/// A checksum line split into its parts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checksum<'a> {
    /// The digest, as written.
    pub hash: &'a str,
    /// The file name as written in the line (still escaped, on one line).
    pub name: &'a str,
    /// The file name with escapes undone.
    pub file: String,
    /// The algorithm named by the tagged form, such as `SHA256` or
    /// `BLAKE2b-256`.
    pub tag: Option<&'a str>,
}

/// Split a checksum line, or None when the whole line is not one.
pub fn parse_checksum(line: &str) -> Option<Checksum<'_>> {
    let (escaped, body) = match line.strip_prefix('\\') {
        Some(rest) => (true, rest),
        None => (false, line),
    };
    let (tag, hash, name) = tagged(body).or_else(|| untagged(body))?;
    let file = match escaped {
        true => unescape(name).unwrap_or_else(|| name.to_string()),
        false => name.to_string(),
    };
    Some(Checksum {
        hash,
        name,
        file,
        tag,
    })
}

/// `<ALG> (<name>) = <hex>`. The name may itself contain `) = `; the digest
/// never does, so the last one ends the name.
fn tagged(s: &str) -> Option<(Option<&str>, &str, &str)> {
    let (tag, rest) = s.split_once(" (")?;
    let tag_ok = !tag.is_empty()
        && tag
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'/' || b == b'_');
    let (name, hash) = rest.rsplit_once(") = ")?;
    (tag_ok && !name.is_empty() && is_hex(hash)).then_some((Some(tag), hash, name))
}

/// `<hex>  <name>` or `<hex> *<name>`.
fn untagged(s: &str) -> Option<(Option<&str>, &str, &str)> {
    let n = s.bytes().take_while(u8::is_ascii_hexdigit).count();
    let (hash, rest) = s.split_at(n);
    let name = rest
        .strip_prefix("  ")
        .or_else(|| rest.strip_prefix(" *"))?;
    (n > 0 && !name.is_empty()).then_some((None, hash, name))
}

/// Undo the escapes of a name on a line that starts with `\`. None when the
/// name has an escape the tools never write.
fn unescape(name: &str) -> Option<String> {
    let mut out = String::with_capacity(name.len());
    let mut chars = name.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        out.push(match chars.next()? {
            '\\' => '\\',
            'n' => '\n',
            'r' => '\r',
            _ => return None,
        });
    }
    Some(out)
}

/// The candidate a checksum tag names and the digest length in hex digits.
fn tag_algorithm(tag: &str) -> Option<(String, usize)> {
    let t = tag.to_ascii_uppercase();
    let fixed = match t.as_str() {
        "MD5" => Some(("MD5", 32)),
        "SHA1" => Some(("SHA1", 40)),
        "SHA224" | "SHA2-224" => Some(("SHA-224", 56)),
        "SHA256" | "SHA2-256" => Some(("SHA-256", 64)),
        "SHA384" | "SHA2-384" => Some(("SHA-384", 96)),
        "SHA512" | "SHA2-512" => Some(("SHA-512", 128)),
        "SHA3-224" => Some(("SHA3-224", 56)),
        "SHA3-256" => Some(("SHA3-256", 64)),
        "SHA3-384" => Some(("SHA3-384", 96)),
        "SHA3-512" => Some(("SHA3-512", 128)),
        "SM3" => Some(("SM3", 64)),
        "BLAKE2B" => Some(("BLAKE2b-512", 128)),
        // The BSD `sha512t256` and `rmd160` tools.
        "SHA512T256" => Some(("SHA-512/256", 64)),
        "RMD160" | "RIPEMD160" => Some(("RIPEMD-160", 40)),
        _ => None,
    };
    if let Some((name, len)) = fixed {
        return Some((name.to_string(), len));
    }
    // `b2sum -l N` and `cksum -a blake2b -l N`: N bits, a multiple of 8.
    let bits: usize = t.strip_prefix("BLAKE2B-")?.parse().ok()?;
    let ok = (8..=512).contains(&bits) && bits.is_multiple_of(8);
    ok.then(|| (format!("BLAKE2b-{bits}"), bits / 4))
}

/// The candidate `tag` names when `hash` is hex of that algorithm's length,
/// or None when the tag is unknown or the digest does not fit it.
pub fn tag_confirmed(hash: &str, tag: &str) -> Option<String> {
    let (name, len) = tag_algorithm(tag)?;
    (hash.len() == len && is_hex(hash)).then_some(name)
}

/// Candidates for `hash` from a tagged line. When the tag names a known
/// algorithm and the digest has its length, that candidate comes first (and
/// is added if the length alone does not suggest it, as for BLAKE2b-256); the
/// other candidates for the length follow, since the tag is only a claim.
pub fn identify_tagged(hash: &str, tag: &str) -> Vec<Candidate> {
    let mut c = identify(hash);
    if let Some(name) = tag_confirmed(hash, tag) {
        let named = match c.iter().position(|x| x.name == name) {
            Some(i) => c.remove(i),
            None => Candidate::new(&name, None, None),
        };
        c.insert(0, named);
    }
    c
}

/// Identify a line from a checksum tool by its digest. None when the line is
/// not in a checksum format, when it is a hash on its own (such as NetNTLM
/// or `user:hash`, which stay as they are), or when nothing matches the
/// digest either, so that such a line is reported whole as before.
pub fn identify_checksum(line: &str) -> Option<(Checksum<'_>, Vec<Candidate>)> {
    let line = line.trim();
    let ck = parse_checksum(line)?;
    if !identify(line).is_empty() {
        return None;
    }
    let c = match ck.tag {
        Some(tag) => identify_tagged(ck.hash, tag),
        None => identify(ck.hash),
    };
    (!c.is_empty()).then_some((ck, c))
}

#[cfg(test)]
mod tests {
    use super::*;

    const MD5: &str = "32865e97b5342e762ab140e00f3da23b";

    fn names(c: &[Candidate]) -> Vec<&str> {
        c.iter().map(|c| c.name.as_str()).collect()
    }

    #[test]
    fn gnu_text_and_binary_forms() {
        let line = format!("{MD5}  -");
        let ck = parse_checksum(&line).unwrap();
        assert_eq!((ck.hash, ck.name, ck.tag), (MD5, "-", None));
        let line = format!("{MD5} *name with spaces");
        let ck = parse_checksum(&line).unwrap();
        assert_eq!(
            (ck.name, ck.file.as_str()),
            ("name with spaces", "name with spaces")
        );
        // A name may start with a space or a star of its own.
        let line = format!("{MD5}   *x");
        let ck = parse_checksum(&line).unwrap();
        assert_eq!(ck.file, " *x");
    }

    #[test]
    fn escaped_names_are_decoded() {
        let line = format!("\\{MD5} *a\\\\b\\nc\\rd");
        let ck = parse_checksum(&line).unwrap();
        assert_eq!(ck.hash, MD5);
        assert_eq!(ck.name, "a\\\\b\\nc\\rd");
        assert_eq!(ck.file, "a\\b\nc\rd");
        let line = format!("\\MD5 (x\\ny) = {MD5}");
        let ck = parse_checksum(&line).unwrap();
        assert_eq!((ck.file.as_str(), ck.tag), ("x\ny", Some("MD5")));
        // An escape the tools never write leaves the name as written.
        for name in ["a\\tb", "trailing\\"] {
            let line = format!("\\{MD5}  {name}");
            let ck = parse_checksum(&line).unwrap();
            assert_eq!(ck.file, name);
        }
        // Without the leading backslash nothing is decoded.
        let line = format!("{MD5}  a\\nb");
        let ck = parse_checksum(&line).unwrap();
        assert_eq!(ck.file, "a\\nb");
    }

    #[test]
    fn tagged_form() {
        let line = format!("MD5 (-) = {MD5}");
        let ck = parse_checksum(&line).unwrap();
        assert_eq!((ck.hash, ck.name, ck.tag), (MD5, "-", Some("MD5")));
        let line = format!("SHA256 (a (1)) = b) = {MD5}");
        let ck = parse_checksum(&line).unwrap();
        assert_eq!((ck.name, ck.tag), ("a (1)) = b", Some("SHA256")));
        let line = format!("BLAKE2b-256 (my file) = {MD5}");
        let ck = parse_checksum(&line).unwrap();
        assert_eq!(ck.tag, Some("BLAKE2b-256"));
    }

    #[test]
    fn other_shapes_are_not_checksum_lines() {
        for line in [
            MD5.to_string(),
            format!("{MD5} -"),
            format!("{MD5}  "),
            format!("{MD5} *"),
            format!("{MD5}\t-"),
            format!("  {MD5}"),
            "  -".to_string(),
            format!("xyz{MD5}  -"),
            format!("MD5 (-) = {MD5}x"),
            "MD5 (-) = ".to_string(),
            format!("MD5 () = {MD5}"),
            format!(" (-) = {MD5}"),
            format!("MD 5 (-) = {MD5}"),
            format!("MD5 (-) =  {MD5}"),
            format!("MD5(-)= {MD5}"),
            format!("\\\\{MD5}  -"),
        ] {
            assert_eq!(parse_checksum(&line), None, "{line:?}");
        }
    }

    #[test]
    fn tag_algorithms() {
        assert_eq!(tag_algorithm("md5"), Some(("MD5".into(), 32)));
        assert_eq!(tag_algorithm("SHA2-384"), Some(("SHA-384".into(), 96)));
        assert_eq!(tag_algorithm("SHA3-224"), Some(("SHA3-224".into(), 56)));
        assert_eq!(tag_algorithm("BLAKE2b"), Some(("BLAKE2b-512".into(), 128)));
        assert_eq!(tag_algorithm("BLAKE2b-8"), Some(("BLAKE2b-8".into(), 2)));
        assert_eq!(
            tag_algorithm("BLAKE2b-512"),
            Some(("BLAKE2b-512".into(), 128))
        );
        assert_eq!(tag_algorithm("RMD160"), Some(("RIPEMD-160".into(), 40)));
        assert_eq!(
            tag_algorithm("SHA512t256"),
            Some(("SHA-512/256".into(), 64))
        );
        for t in [
            "BLAKE2b-0",
            "BLAKE2b-12",
            "BLAKE2b-520",
            "BLAKE2b-x",
            "CRC",
            "FOO",
        ] {
            assert_eq!(tag_algorithm(t), None, "{t}");
        }
    }

    #[test]
    fn tag_puts_its_algorithm_first() {
        let sm3 = "5087dc892050b8ee9e2d160a970a9098f3f48584798ee2bb74963651fdd78598";
        let plain = identify(sm3);
        let tagged = identify_tagged(sm3, "SM3");
        assert_eq!(tagged[0].name, "SM3");
        assert_eq!(tagged[0].hashcat, Some(31100));
        assert_eq!(tagged.len(), plain.len());
        assert_eq!(names(&tagged[1..]), names(&plain)[..plain.len() - 1]);
        // MD5 is already first.
        assert_eq!(identify_tagged(MD5, "MD5"), identify(MD5));
    }

    #[test]
    fn tag_adds_blake2b_lengths_the_table_lacks() {
        let b256 = "462042a25115443c1a38df7bba235f8032bc57f7a5408cefee6a28fc4b25adc2";
        let c = identify_tagged(b256, "BLAKE2b-256");
        assert_eq!(c[0], Candidate::new("BLAKE2b-256", None, None));
        assert_eq!(c[1..], identify(b256)[..]);
        let c = identify_tagged("8c", "BLAKE2b-8");
        assert_eq!(names(&c), ["BLAKE2b-8"]);
    }

    #[test]
    fn tag_of_the_wrong_length_or_unknown_changes_nothing() {
        assert_eq!(identify_tagged(MD5, "SHA1"), identify(MD5));
        assert_eq!(identify_tagged(MD5, "BLAKE2b-64"), identify(MD5));
        assert_eq!(identify_tagged(MD5, "FOO"), identify(MD5));
        assert_eq!(tag_confirmed(MD5, "SHA1"), None);
        assert_eq!(tag_confirmed(&"g".repeat(32), "MD5"), None);
        assert_eq!(tag_confirmed(MD5, "md5").as_deref(), Some("MD5"));
    }

    #[test]
    fn checksum_lines_are_identified_by_their_digest() {
        let line = format!("{MD5}  -");
        let (ck, c) = identify_checksum(&line).unwrap();
        assert_eq!(ck.hash, MD5);
        assert_eq!(c, identify(MD5));
        let line = format!(" MD5 (-) = {MD5}\r\n");
        let (ck, c) = identify_checksum(&line).unwrap();
        assert_eq!(ck.tag, Some("MD5"));
        assert_eq!(c, identify(MD5));
    }

    #[test]
    fn hashes_and_unknown_digests_are_left_alone() {
        // Lines that are hashes in their own right.
        for line in [
            MD5,
            "admin:5f4dcc3b5aa765d61d8327deb882cf99",
            "u4-netntlm::kNS:338d08f8e26de93300000000000000000000000000000000:9526fb8c23a90751cdd619b6cea564742e1e4bf33006ba41:cb8086049ec4736c",
        ] {
            assert!(identify_checksum(line).is_none(), "{line}");
        }
        // NetNTLMv1 with a user name that makes it look like a GNU line:
        // a hash on its own, so it stays whole.
        let user = format!("{MD5}  bob");
        let netntlm = format!(
            "{user}::DOM:{}:{}:{}",
            "a".repeat(48),
            "b".repeat(48),
            "c".repeat(16)
        );
        assert!(parse_checksum(&netntlm).is_some());
        assert_eq!(identify(&netntlm)[0].name, "NetNTLMv1");
        assert!(identify_checksum(&netntlm).is_none());
        // Checksum lines whose digest matches nothing.
        for line in ["abc  file", "8c  -", "FOO (x) = abc", "\\abc *a\\nb"] {
            assert!(identify_checksum(line).is_none(), "{line}");
        }
    }
}
