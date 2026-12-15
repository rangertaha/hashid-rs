//! Hash type identification from public format specifications.

use serde::Serialize;

mod checksum;

pub use checksum::{Checksum, identify_checksum, identify_tagged, parse_checksum, tag_confirmed};

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Candidate {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hashcat: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub john: Option<String>,
}

impl Candidate {
    fn new(name: &str, hashcat: Option<u32>, john: Option<&str>) -> Self {
        Candidate {
            name: name.to_string(),
            hashcat,
            john: john.map(|s| s.to_string()),
        }
    }
}

fn is_hex(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn looks_base64(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/' || b == b'=')
}

fn looks_base64url(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'=')
}

/// Padded base64 (standard or URL-safe alphabet): a multiple of 4 long, `=`
/// only as up to two trailing pad characters, and both upper and lower case
/// letters, which encoded data nearly always has and plain words rarely do.
fn is_base64_text(h: &str) -> bool {
    if !h.len().is_multiple_of(4) {
        return false;
    }
    let body = h
        .strip_suffix("==")
        .or_else(|| h.strip_suffix('='))
        .unwrap_or(h);
    !body.contains('=')
        && (looks_base64(body) || looks_base64url(body))
        && body.bytes().any(|b| b.is_ascii_uppercase())
        && body.bytes().any(|b| b.is_ascii_lowercase())
}

/// The number of bytes standard base64 decodes to, with or without its
/// trailing `=` padding, or None when it is not base64.
fn base64_len(s: &str) -> Option<usize> {
    let body = s.trim_end_matches('=');
    let pad = s.len() - body.len();
    let ok = !body.is_empty()
        && body
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/')
        && body.len() % 4 != 1
        && (pad == 0 || (pad <= 2 && s.len().is_multiple_of(4)));
    ok.then_some(body.len() * 6 / 8)
}

/// descrypt: two salt and eleven hash characters from the crypt alphabet. The
/// last character holds the final 4 bits, so only every fourth one occurs.
/// Thirteen hex digits are left alone: a real descrypt hash is almost never
/// all hex, and hex of a length no hash uses matches nothing.
fn is_descrypt(h: &str) -> bool {
    let b = h.as_bytes();
    b.len() == 13
        && !is_hex(h)
        && b[..12]
            .iter()
            .all(|&c| c.is_ascii_alphanumeric() || c == b'.' || c == b'/')
        && b".26AEIMQUYcgkosw".contains(&b[12])
}

/// bcrypt: `$2$`, `$2a$`, `$2b$`, `$2x$` or `$2y$`, a two-digit cost, `$`, then
/// 22 salt and 31 hash characters from the bcrypt base64 alphabet. Returns
/// the version prefix.
fn bcrypt_prefix(h: &str) -> Option<&'static str> {
    let (prefix, rest) = ["$2a$", "$2b$", "$2x$", "$2y$", "$2$"]
        .iter()
        .find_map(|p| h.strip_prefix(p).map(|r| (*p, r)))?;
    let b = rest.as_bytes();
    let ok = b.len() == 56
        && b[0].is_ascii_digit()
        && b[1].is_ascii_digit()
        && b[2] == b'$'
        && b[3..]
            .iter()
            .all(|&c| c.is_ascii_alphanumeric() || c == b'.' || c == b'/');
    ok.then_some(prefix)
}

/// Decode unpadded base64url, as JWT segments are written.
fn base64url_decode(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let (mut acc, mut bits) = (0u32, 0u32);
    for b in s.bytes() {
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => return None,
        };
        acc = (acc << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    Some(out)
}

/// The `alg` named in a JWT header segment, if it decodes to a JSON object.
fn jwt_alg(header: &str) -> Option<String> {
    let json: serde_json::Value = serde_json::from_slice(&base64url_decode(header)?).ok()?;
    Some(json.get("alg")?.as_str()?.to_string())
}

/// Return ranked candidate hash types for a single input string.
pub fn identify(input: &str) -> Vec<Candidate> {
    let h = input.trim();
    if h.is_empty() {
        return Vec::new();
    }

    if let Some(c) = structured(h) {
        return c;
    }

    let mut out = by_length(h);

    // Hex of a length no hash uses is still hex, not base64.
    if out.is_empty() && !is_hex(h) && is_base64_text(h) {
        out.push(Candidate::new("Base64 encoding, not a hash", None, None));
    }

    out
}

/// Prefixed or otherwise self-describing formats. Returns None when the input
/// is not one of them, so the caller falls back to length matching.
fn structured(h: &str) -> Option<Vec<Candidate>> {
    match bcrypt_prefix(h) {
        // hashcat 3200 and john's bcrypt format take only the lettered versions.
        Some("$2$") => {
            return Some(vec![Candidate::new(
                "bcrypt $2$ (original version)",
                None,
                None,
            )]);
        }
        Some(_) => {
            return Some(vec![Candidate::new("bcrypt", Some(3200), Some("bcrypt"))]);
        }
        None => {}
    }

    if h.starts_with("$6$") {
        return Some(vec![Candidate::new(
            "sha512crypt $6$, SHA512 (Unix)",
            Some(1800),
            Some("sha512crypt"),
        )]);
    }
    if h.starts_with("$5$") {
        return Some(vec![Candidate::new(
            "sha256crypt $5$, SHA256 (Unix)",
            Some(7400),
            Some("sha256crypt"),
        )]);
    }
    if h.starts_with("$1$") {
        return Some(vec![Candidate::new(
            "md5crypt $1$, MD5 (Unix)",
            Some(500),
            Some("md5crypt"),
        )]);
    }
    if h.starts_with("$apr1$") {
        return Some(vec![Candidate::new(
            "Apache apr1 MD5",
            Some(1600),
            Some("md5crypt"),
        )]);
    }
    // john's argon2 format covers Argon2d and Argon2i only.
    if h.starts_with("$argon2id$") {
        return Some(vec![Candidate::new("Argon2id", Some(34000), None)]);
    }
    if h.starts_with("$argon2i$") {
        return Some(vec![Candidate::new("Argon2i", Some(34000), Some("argon2"))]);
    }
    if h.starts_with("$argon2d$") {
        return Some(vec![Candidate::new("Argon2d", Some(34000), Some("argon2"))]);
    }
    // yescrypt, the default /etc/shadow hash on current Debian, Ubuntu and
    // Fedora; john cracks it through its system `crypt` format.
    if h.starts_with("$y$") {
        return Some(vec![Candidate::new("yescrypt", None, Some("crypt"))]);
    }
    // scrypt in the Openwall/libsodium crypt format.
    if h.starts_with("$7$") {
        return Some(vec![Candidate::new("scrypt", None, Some("scrypt"))]);
    }
    // hashcat's own scrypt format; john's scrypt takes only crypt forms.
    if h.starts_with("SCRYPT:") {
        return Some(vec![Candidate::new("scrypt", Some(8900), None)]);
    }
    // passlib's scrypt format, which neither tool reads directly.
    if h.starts_with("$scrypt$") {
        return Some(vec![Candidate::new("scrypt (passlib)", None, None)]);
    }
    // phpass: WordPress ($P$) and phpBB3 ($H$)
    if (h.starts_with("$P$") || h.starts_with("$H$")) && h.len() == 34 {
        return Some(vec![Candidate::new(
            "phpass, WordPress or phpBB3 MD5",
            Some(400),
            Some("phpass"),
        )]);
    }

    // Django. john's django format wants `$django$*1*` in front, so it
    // does not load the hash as Django stores it.
    if h.starts_with("pbkdf2_sha256$") {
        return Some(vec![Candidate::new(
            "Django PBKDF2-HMAC-SHA256",
            Some(10000),
            None,
        )]);
    }
    if h.starts_with("pbkdf2_sha1$") {
        return Some(vec![Candidate::new("Django PBKDF2-HMAC-SHA1", None, None)]);
    }
    if h.starts_with("bcrypt_sha256$") {
        return Some(vec![Candidate::new("Django bcrypt-SHA256", None, None)]);
    }
    if h.starts_with("sha1$") && h.matches('$').count() == 2 {
        return Some(vec![Candidate::new("Django salted SHA1", Some(124), None)]);
    }
    if h.starts_with("md5$") && h.matches('$').count() == 2 {
        return Some(vec![Candidate::new("Django salted MD5", None, None)]);
    }

    // Cisco
    if h.starts_with("$8$") {
        return Some(vec![Candidate::new(
            "Cisco IOS type 8 PBKDF2-SHA256",
            Some(9200),
            Some("pbkdf2-hmac-sha256"),
        )]);
    }
    if h.starts_with("$9$") {
        return Some(vec![Candidate::new(
            "Cisco IOS type 9 scrypt",
            Some(9300),
            Some("scrypt"),
        )]);
    }

    // Kerberos: the hashcat mode (and for pre-auth the john format) depends on
    // the encryption type after the prefix: 23 is RC4, 17/18 are AES128/256.
    for (prefix, kind) in [
        ("$krb5tgs$", "TGS-REP"),
        ("$krb5asrep$", "AS-REP"),
        ("$krb5pa$", "AS-REQ"),
    ] {
        if let Some(rest) = h.strip_prefix(prefix) {
            let fields: Vec<&str> = rest.split('$').collect();
            let etype = fields[0];
            let (mut hashcat, mut john) = match (kind, etype) {
                ("TGS-REP", "23") => (Some(13100), Some("krb5tgs")),
                ("TGS-REP", "17") => (Some(19600), None),
                ("TGS-REP", "18") => (Some(19700), None),
                ("AS-REP", "23") => (Some(18200), Some("krb5asrep")),
                ("AS-REP", "17") => (Some(32100), Some("krb5asrep")),
                ("AS-REP", "18") => (Some(32200), Some("krb5asrep")),
                ("AS-REQ", "23") => (Some(7500), Some("krb5pa-md5")),
                ("AS-REQ", "17") => (Some(19800), Some("krb5pa-sha1")),
                ("AS-REQ", "18") => (Some(19900), Some("krb5pa-sha1")),
                _ => (None, None),
            };
            // john writes two forms hashcat does not load: AS-REP without the
            // `user:` before the checksum, and AES pre-auth with a salt field
            // (`user$realm$salt$hash` instead of `user$realm$hash`).
            let john_only = match (kind, etype) {
                ("AS-REP", "23") => !fields.get(1).is_some_and(|f| f.contains(':')),
                ("AS-REQ", "17" | "18") => fields.len() != 4,
                _ => false,
            };
            if john_only {
                hashcat = None;
            }
            // And the other way round: john loads neither AES form hashcat
            // writes, AS-REP with the user and realm in fields of their own
            // (`user$realm$checksum$edata2`) and pre-auth without the salt.
            let hashcat_only = match (kind, etype) {
                ("AS-REP", "17" | "18") => fields.len() != 4,
                ("AS-REQ", "17" | "18") => fields.len() == 4,
                _ => false,
            };
            if hashcat_only {
                john = None;
            }
            let name = match etype {
                "17" | "18" | "23" => format!("Kerberos 5 {kind}, etype {etype}"),
                _ => format!("Kerberos 5 {kind}"),
            };
            return Some(vec![Candidate::new(&name, hashcat, john)]);
        }
    }

    // JWT: three base64url segments separated by dots; header and payload are
    // both JSON objects, so their base64 starts "ey". A Flask session cookie
    // has the same shape but a base64 timestamp in the middle.
    if h.starts_with("eyJ") {
        let parts: Vec<&str> = h.split('.').collect();
        if parts.len() == 3 && parts.iter().all(|p| looks_base64url(p) && !p.is_empty()) {
            if parts[1].starts_with("ey") {
                // hashcat 16500 and john's HMAC-SHA* formats crack only
                // HMAC-signed tokens; hashcat loads one only when the signature
                // is the length of an HS256/384/512 MAC.
                let john = match (jwt_alg(parts[0]).as_deref(), parts[2].len()) {
                    (Some("HS256"), 43) => Some("hmac-sha256"),
                    (Some("HS384"), 64) => Some("hmac-sha384"),
                    (Some("HS512"), 86) => Some("hmac-sha512"),
                    _ => None,
                };
                return Some(vec![Candidate::new(
                    "JWT (JSON Web Token)",
                    john.map(|_| 16500),
                    john,
                )]);
            }
            // hashcat 29100 takes a 4-byte timestamp and Flask's default
            // HMAC-SHA1 signature, 6 and 27 base64url characters.
            let hashcat = (parts[1].len() == 6 && parts[2].len() == 27).then_some(29100);
            return Some(vec![Candidate::new("Flask session cookie", hashcat, None)]);
        }
    }

    // BLAKE2 with the `$BLAKE2$` tag hashcat and john use: 128 hex is
    // BLAKE2b-512, 64 hex is BLAKE2s-256 or BLAKE2b-256.
    if let Some(rest) = h.strip_prefix("$BLAKE2$")
        && is_hex(rest)
    {
        match rest.len() {
            128 => {
                return Some(vec![Candidate::new(
                    "BLAKE2b-512",
                    Some(600),
                    Some("raw-blake2"),
                )]);
            }
            64 => {
                return Some(vec![
                    Candidate::new("BLAKE2s-256", Some(31000), None),
                    Candidate::new("BLAKE2b-256", Some(34800), None),
                ]);
            }
            _ => {}
        }
    }

    // hashcat's checksum:seed form, 8 hex each, shared by its CRC32 (11500),
    // CRC32C and 32-bit MurmurHash modes and Skip32 (ciphertext:plaintext).
    // At 16 hex each it is DES and 3DES ciphertext:plaintext, CRC64Jones and
    // MurmurHash64A checksum:seed.
    if let Some((sum, seed)) = h.split_once(':')
        && sum.len() == seed.len()
        && is_hex(sum)
        && is_hex(seed)
    {
        match sum.len() {
            8 => {
                return Some(vec![
                    Candidate::new("CRC32", Some(11500), None),
                    Candidate::new("CRC32C", Some(27900), None),
                    Candidate::new("MurmurHash3", Some(27800), None),
                    Candidate::new("MurmurHash", Some(25700), None),
                    Candidate::new("Skip32", Some(14900), None),
                ]);
            }
            16 => {
                return Some(vec![
                    Candidate::new("DES (ciphertext:plaintext)", Some(14000), None),
                    Candidate::new("3DES (ciphertext:plaintext)", Some(14100), None),
                    Candidate::new("CRC64Jones", Some(28000), None),
                    Candidate::new("MurmurHash64A", Some(34200), None),
                ]);
            }
            _ => {}
        }
    }

    // MySQL 4.1+ (SHA1 of SHA1), printed with a leading '*'. john loads it as
    // is; hashcat 300 wants the 40 hex digits without the '*'.
    if let Some(rest) = h.strip_prefix('*')
        && rest.len() == 40
        && is_hex(rest)
    {
        return Some(vec![Candidate::new(
            "MySQL 4.1+ (mysql5, double SHA1)",
            None,
            Some("mysql-sha1"),
        )]);
    }

    // LDAP userPassword schemes: base64 of the digest, followed by the salt
    // for the salted ones.
    for (tag, name, hashcat, john, digest, salted) in [
        (
            "{SHA}",
            "LDAP SHA1 (base64)",
            Some(101),
            Some("raw-sha1"),
            20,
            false,
        ),
        (
            "{SSHA}",
            "LDAP salted SHA1 (base64)",
            Some(111),
            Some("salted-sha1"),
            20,
            true,
        ),
        (
            "{SSHA256}",
            "LDAP salted SHA256 (base64)",
            Some(1411),
            None,
            32,
            true,
        ),
        (
            "{SSHA512}",
            "LDAP salted SHA512 (base64)",
            Some(1711),
            Some("ssha512"),
            64,
            true,
        ),
        (
            "{MD5}",
            "LDAP MD5 (base64)",
            None,
            Some("raw-md5"),
            16,
            false,
        ),
    ] {
        if let Some(rest) = h.strip_prefix(tag) {
            let fits =
                base64_len(rest).is_some_and(|n| if salted { n > digest } else { n == digest });
            return fits.then(|| vec![Candidate::new(name, hashcat, john)]);
        }
    }
    // Atlassian: base64 of a 16-byte salt and a 32-byte PBKDF2-HMAC-SHA1 key.
    if let Some(rest) = h.strip_prefix("{PKCS5S2}") {
        return (base64_len(rest) == Some(48)).then(|| {
            vec![Candidate::new(
                "Atlassian PBKDF2-HMAC-SHA1",
                Some(12001),
                Some("pbkdf2-hmac-sha1"),
            )]
        });
    }

    // Domain Cached Credentials 2: `$DCC2$iterations#user#hash`. john also
    // takes it without the iteration count, which hashcat does not.
    if let Some(rest) = h.strip_prefix("$DCC2$") {
        let parts: Vec<&str> = rest.split('#').collect();
        let hash = parts[parts.len() - 1];
        if parts.len() >= 2 && hash.len() == 32 && is_hex(hash) {
            let iterations = parts.len() >= 3 && parts[0].bytes().all(|b| b.is_ascii_digit());
            return Some(vec![Candidate::new(
                "Domain Cached Credentials 2",
                iterations.then_some(2100),
                Some("mscash2"),
            )]);
        }
        return None;
    }

    // Drupal 7: `$S$`, a cost character, 8 salt and 43 hash characters.
    if let Some(rest) = h.strip_prefix("$S$") {
        let ok = rest.len() == 52
            && rest
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'.' || c == b'/');
        return ok.then(|| vec![Candidate::new("Drupal 7", Some(7900), Some("drupal7"))]);
    }
    if h.starts_with("$sha1$") {
        return Some(vec![Candidate::new(
            "sha1crypt (NetBSD)",
            Some(15100),
            Some("sha1crypt"),
        )]);
    }
    // passlib's PBKDF2 formats; john reads only the SHA256 one.
    for (prefix, name, hashcat, john) in [
        (
            "$pbkdf2-sha256$",
            "PBKDF2-HMAC-SHA256 (passlib)",
            20300,
            Some("pbkdf2-hmac-sha256"),
        ),
        (
            "$pbkdf2-sha512$",
            "PBKDF2-HMAC-SHA512 (passlib)",
            20200,
            None,
        ),
        ("$pbkdf2$", "PBKDF2-HMAC-SHA1 (passlib)", 20400, None),
    ] {
        if h.starts_with(prefix) {
            return Some(vec![Candidate::new(name, Some(hashcat), john)]);
        }
    }

    if let Some(c) = application(h) {
        return Some(vec![c]);
    }

    // MSSQL: 0x, a version, a 4-byte salt, then SHA1 (2005), SHA1 and the SHA1
    // of the uppercased password (2000), or SHA512 (2012 and later).
    if let Some(rest) = h.strip_prefix("0x")
        && is_hex(rest)
    {
        let (version, body) = rest.split_at(4.min(rest.len()));
        let found = match (version, body.len()) {
            ("0100", 88) => Some(("MSSQL 2000", 131, "mssql")),
            ("0100", 48) => Some(("MSSQL 2005", 132, "mssql05")),
            ("0200", 136) => Some(("MSSQL 2012/2014", 1731, "mssql12")),
            _ => None,
        };
        if let Some((name, hashcat, john)) = found {
            return Some(vec![Candidate::new(name, Some(hashcat), Some(john))]);
        }
    }

    if is_descrypt(h) {
        return Some(vec![Candidate::new(
            "descrypt, DES (Unix)",
            Some(1500),
            Some("descrypt"),
        )]);
    }

    // NetNTLM: user::domain:...  v1 is lm(48 hex, or empty when the client
    // sent no LM response):nt(48 hex):challenge(16 hex), v2 is
    // challenge(16 hex):NTProofStr(32 hex):blob(hex).
    if h.contains("::") {
        let fields: Vec<&str> = h.split(':').collect();
        if fields.len() == 6 && fields[1].is_empty() {
            let (a, b, c) = (fields[3], fields[4], fields[5]);
            if (a.is_empty() || (a.len() == 48 && is_hex(a)))
                && b.len() == 48
                && c.len() == 16
                && is_hex(b)
                && is_hex(c)
            {
                return Some(vec![Candidate::new(
                    "NetNTLMv1",
                    Some(5500),
                    Some("netntlm"),
                )]);
            }
            if a.len() == 16 && b.len() == 32 && is_hex(a) && is_hex(b) && is_hex(c) {
                return Some(vec![Candidate::new(
                    "NetNTLMv2",
                    Some(5600),
                    Some("netntlmv2"),
                )]);
            }
        }
    }

    None
}

/// Encrypted documents, archives, wallets and other application formats, in
/// the forms hashcat and john's *2john tools write them.
fn application(h: &str) -> Option<Candidate> {
    let found = |name: &str, hashcat: u32, john: Option<&str>| {
        Some(Candidate::new(name, Some(hashcat), john))
    };
    // MS Office: `$office$*<version>*...`, one hashcat mode per version.
    if let Some(rest) = h.strip_prefix("$office$*") {
        return match rest.split('*').next() {
            Some("2007") => found("MS Office 2007", 9400, Some("office")),
            Some("2010") => found("MS Office 2010", 9500, Some("office")),
            Some("2013") => found("MS Office 2013", 9600, Some("office")),
            _ => None,
        };
    }
    // PDF: `$pdf$V*R*bits*...`. The security handler revision R picks the
    // hashcat mode: 2 is 40-bit RC4, 3 and 4 are RC4 or AES (mode 10510 when
    // R3 uses a 40-bit key), 5 and 6 are the AES-256 handlers of Acrobat 9
    // and Acrobat 10 and later. R2 with `:<key>` after it is hashcat's
    // collider form, which john does not read.
    if let Some(rest) = h.strip_prefix("$pdf$") {
        let mut fields = rest.split('*');
        let (_v, r, bits) = (fields.next(), fields.next(), fields.next());
        return match (r, bits) {
            (Some("2"), _) if h.contains(':') => found("PDF 1.1-1.3, collider form", 10420, None),
            (Some("2"), _) => found("PDF 1.1-1.3 (Acrobat 2-4)", 10400, Some("pdf")),
            (Some("3"), Some("40")) => {
                found("PDF 1.3-1.6 (Acrobat 4-8) RC4-40", 10510, Some("pdf"))
            }
            (Some("3" | "4"), _) => found("PDF 1.4-1.6 (Acrobat 5-8)", 10500, Some("pdf")),
            (Some("5"), _) => found("PDF 1.7 Level 3 (Acrobat 9)", 10600, Some("pdf")),
            (Some("6"), _) => found("PDF 1.7 Level 8 (Acrobat 10-11)", 10700, Some("pdf")),
            _ => None,
        };
    }
    // Ethereum keystore wallets: `p` for PBKDF2-HMAC-SHA256, `s` for scrypt.
    if let Some(rest) = h.strip_prefix("$ethereum$") {
        return match rest.split('*').next() {
            Some("p") => found("Ethereum wallet (PBKDF2-SHA256)", 15600, Some("ethereum")),
            Some("s") => found("Ethereum wallet (scrypt)", 15700, Some("ethereum")),
            _ => None,
        };
    }
    // KeePass 1 (KDB) and KeePass 2 (KDBX 2/3) databases.
    if let Some(rest) = h.strip_prefix("$keepass$*") {
        return match rest.split('*').next() {
            Some("1" | "2") => found("KeePass (KDB, KDBX 2/3)", 13400, Some("keepass")),
            _ => None,
        };
    }
    for (prefix, name, hashcat, john) in [
        (
            "$bitcoin$",
            "Bitcoin/Litecoin wallet.dat",
            11300,
            Some("bitcoin"),
        ),
        ("$7z$", "7-Zip", 11600, Some("7z")),
        ("$rar5$", "RAR5", 13000, Some("rar5")),
        ("$zip2$", "WinZip AES", 13600, Some("zip")),
        ("$ansible$", "Ansible Vault", 16900, Some("ansible")),
        // macOS 10.8+ and GRUB 2 keep PBKDF2-HMAC-SHA512 in their own forms,
        // which john's PBKDF2-HMAC-SHA512 format reads as they are.
        (
            "$ml$",
            "macOS v10.8+ (PBKDF2-SHA512)",
            7100,
            Some("pbkdf2-hmac-sha512"),
        ),
        (
            "grub.pbkdf2.sha512.",
            "GRUB 2 (PBKDF2-SHA512)",
            7200,
            Some("pbkdf2-hmac-sha512"),
        ),
        // PostgreSQL 10+ password_encryption = scram-sha-256. john's scram
        // format reads MongoDB's form, not this one.
        ("SCRAM-SHA-256$", "PostgreSQL SCRAM-SHA-256", 28600, None),
    ] {
        if h.starts_with(prefix) {
            return found(name, hashcat, john);
        }
    }
    None
}

/// Plain hex (and a few fixed-length) hashes resolved by length. Ambiguous
/// lengths return every candidate, most common first.
fn by_length(h: &str) -> Vec<Candidate> {
    if !is_hex(h) {
        return Vec::new();
    }
    let mut v = Vec::new();
    match h.len() {
        // hashcat's CRC32 mode wants the checksum:seed form handled above.
        8 => {
            v.push(Candidate::new("CRC32", None, None));
            v.push(Candidate::new("CRC32B", None, None));
            v.push(Candidate::new("Adler32", None, None));
            v.push(Candidate::new("FCS-32", None, None));
        }
        16 => {
            v.push(Candidate::new(
                "MySQL323 (pre-4.1)",
                Some(200),
                Some("mysql"),
            ));
            v.push(Candidate::new("CRC64", None, None));
            v.push(Candidate::new("DES (Oracle)", None, None));
            // john's lm format takes 32 hex digits or `$LM$` and 16, not 16 bare.
            v.push(Candidate::new("LM half", Some(3000), None));
        }
        32 => {
            v.push(Candidate::new("MD5", Some(0), Some("raw-md5")));
            v.push(Candidate::new("NTLM", Some(1000), Some("nt")));
            v.push(Candidate::new("MD4", Some(900), Some("raw-md4")));
            v.push(Candidate::new("LM", Some(3000), Some("lm")));
            v.push(Candidate::new("MD2", None, Some("md2")));
            v.push(Candidate::new("RIPEMD-128", None, Some("ripemd-128")));
            v.push(Candidate::new("Haval-128", None, Some("haval-128-4")));
            v.push(Candidate::new("Tiger-128", None, None));
            v.push(Candidate::new("Snefru-128", None, Some("snefru-128")));
            v.push(Candidate::new("double MD5", Some(2600), None));
        }
        40 => {
            v.push(Candidate::new("SHA1", Some(100), Some("raw-sha1")));
            v.push(Candidate::new("RIPEMD-160", Some(6000), Some("ripemd-160")));
            v.push(Candidate::new("Tiger-160", None, None));
            v.push(Candidate::new("Haval-160", None, None));
            // john's mysql-sha1 wants the leading '*' handled above.
            v.push(Candidate::new("MySQL 4.1+ (double SHA1)", Some(300), None));
            v.push(Candidate::new("double SHA1", Some(4500), None));
        }
        48 => {
            v.push(Candidate::new("Tiger-192", None, Some("tiger")));
            v.push(Candidate::new("Haval-192", None, None));
            v.push(Candidate::new(
                "macOS v10.4-v10.6 (salted SHA1)",
                Some(122),
                Some("xsha"),
            ));
        }
        56 => {
            v.push(Candidate::new("SHA-224", Some(1300), Some("raw-sha224")));
            v.push(Candidate::new("SHA3-224", Some(17300), None));
            v.push(Candidate::new("Keccak-224", Some(17700), None));
            v.push(Candidate::new("Haval-224", None, None));
        }
        64 => {
            v.push(Candidate::new("SHA-256", Some(1400), Some("raw-sha256")));
            v.push(Candidate::new("SHA3-256", Some(17400), None));
            v.push(Candidate::new(
                "Keccak-256",
                Some(17800),
                Some("raw-keccak-256"),
            ));
            v.push(Candidate::new("RIPEMD-256", None, None));
            v.push(Candidate::new("Haval-256", None, Some("haval-256-3")));
            v.push(Candidate::new("SHA-512/256", None, None));
            v.push(Candidate::new("BLAKE2s-256", None, None));
            v.push(Candidate::new("GOST R 34.11-94", Some(6900), Some("gost")));
            v.push(Candidate::new("Snefru-256", None, Some("snefru-256")));
            v.push(Candidate::new("Streebog-256", Some(11700), None));
            v.push(Candidate::new("SM3", Some(31100), None));
        }
        80 => {
            v.push(Candidate::new("RIPEMD-320", Some(33600), None));
        }
        96 => {
            v.push(Candidate::new("SHA-384", Some(10800), Some("raw-sha384")));
            v.push(Candidate::new("SHA3-384", Some(17500), None));
            v.push(Candidate::new("Keccak-384", Some(17900), None));
        }
        128 => {
            v.push(Candidate::new("SHA-512", Some(1700), Some("raw-sha512")));
            v.push(Candidate::new("SHA3-512", Some(17600), Some("raw-sha3")));
            v.push(Candidate::new(
                "Keccak-512",
                Some(18000),
                Some("raw-keccak"),
            ));
            v.push(Candidate::new("Whirlpool", Some(6100), Some("whirlpool")));
            // hashcat 600 needs the `$BLAKE2$` tag handled above.
            v.push(Candidate::new("BLAKE2b-512", None, Some("raw-blake2")));
            v.push(Candidate::new("Streebog-512", Some(11800), None));
        }
        _ => {}
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(input: &str) -> Vec<String> {
        identify(input).into_iter().map(|c| c.name).collect()
    }

    #[test]
    fn md5_and_friends() {
        let n = names("5f4dcc3b5aa765d61d8327deb882cf99");
        assert_eq!(n[0], "MD5");
        assert!(n.contains(&"NTLM".to_string()));
        assert!(n.contains(&"MD4".to_string()));
    }

    #[test]
    fn sha1_first() {
        let n = names("da39a3ee5e6b4b0d3255bfef95601890afd80709");
        assert_eq!(n[0], "SHA1");
    }

    #[test]
    fn sha256_first() {
        let n = names(&"a".repeat(64));
        assert_eq!(n[0], "SHA-256");
    }

    #[test]
    fn application_formats() {
        // Example hashes from `hashcat --example-hashes` and, for KeePass 1,
        // john's own test vectors.
        for (hash, name, hashcat, john) in [
            (
                "$ml$1024$2484380731132131624506271467162123576077004878124365203837706482$89a3a979ee186c0c837ca4551f32e951e6564c7ac6798aa35baf4427fbf6bd1d630642c12cfd5c236c7b0104782237db95e895f7c0e372cd81d58f0448daf958",
                "macOS v10.8+ (PBKDF2-SHA512)",
                7100,
                Some("pbkdf2-hmac-sha512"),
            ),
            (
                "grub.pbkdf2.sha512.1024.03510507805003756325721848020561235456073188241051876082416068104377357018503082587026352628170170411053726157658716047762755750.aac26b18c2b0c44bcf56514d46aabd52eea097d9c95122722087829982e9dd957b2b641cb1e015d4df16a84d0571e96cf6d3de6361431bdeed4ddb0940f2425b",
                "GRUB 2 (PBKDF2-SHA512)",
                7200,
                Some("pbkdf2-hmac-sha512"),
            ),
            (
                "$office$*2007*20*128*16*18410007331073848057180885845227*944c70a5ee6e5ab2a6a86ff54b5f621a*e6650f1f2630c27fd8fc0f5e56e2e01f99784b9f",
                "MS Office 2007",
                9400,
                Some("office"),
            ),
            (
                "$office$*2010*100000*128*16*34170046140146368675746031258762*de5bc114991bb3a5679a6e24320bdb09*1b72a4ddffba3dcd5395f6a5ff75b126cb832b733c298e86162028ca47a235a9",
                "MS Office 2010",
                9500,
                Some("office"),
            ),
            (
                "$office$*2013*100000*256*16*67805436882475302087847656644837*0c392d3b9ca889656d1e615c54f9f3c9*612b79e33b96322c3253fc8a0f314463cd76bc4efe1352f7efffca0f374f7e4b",
                "MS Office 2013",
                9600,
                Some("office"),
            ),
            (
                "$pdf$1*2*40*-1*0*16*01221086741440841668371056103222*32*27c3fecef6d46a78eb61b8b4dbc690f5f8a2912bbb9afc842c12d79481568b74*32*0000000000000000000000000000000000000000000000000000000000000000",
                "PDF 1.1-1.3 (Acrobat 2-4)",
                10400,
                Some("pdf"),
            ),
            (
                "$pdf$1*2*40*-1*0*16*01221086741440841668371056103222*32*27c3fecef6d46a78eb61b8b4dbc690f5f8a2912bbb9afc842c12d79481568b74*32*0000000000000000000000000000000000000000000000000000000000000000:6a8aedccb7",
                "PDF 1.1-1.3, collider form",
                10420,
                None,
            ),
            (
                "$pdf$2*3*128*-4*1*16*62888255846156252261477183186121*32*6879919b1afd520bd3b7dbcc0868a0a500000000000000000000000000000000*32*0000000000000000000000000000000000000000000000000000000000000000",
                "PDF 1.4-1.6 (Acrobat 5-8)",
                10500,
                Some("pdf"),
            ),
            (
                "$pdf$1*3*40*-4*1*16*5e1f73575e1f73575e1f73575e1f7357*32*c0be424bef466277092f2a1ba0fbe506ebabe5c01db100dedc0ffeebabe5c01d*32*0ff1cedeadce110ff1cedeadce110ff1cedeadce110ff1cedeadce11babebabe",
                "PDF 1.3-1.6 (Acrobat 4-8) RC4-40",
                10510,
                Some("pdf"),
            ),
            (
                "$pdf$5*5*256*-1028*1*16*28562274676426582441147358074521*127*a3aab04cff2c536118870976d768f1fdd445754d6b2dd81fba10bb6e742acd7f2856227467642658244114735807452100000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000*127*00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000*32*0000000000000000000000000000000000000000000000000000000000000000*32*0000000000000000000000000000000000000000000000000000000000000000",
                "PDF 1.7 Level 3 (Acrobat 9)",
                10600,
                Some("pdf"),
            ),
            (
                "$pdf$5*6*256*-1028*1*16*62137640825124540503886403748430*127*0391647179352257f7181236ba371e540c2dbb82fac1c462313eb58b772a54956213764082512454050388640374843000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000*127*00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000*32*0000000000000000000000000000000000000000000000000000000000000000*32*0000000000000000000000000000000000000000000000000000000000000000",
                "PDF 1.7 Level 8 (Acrobat 10-11)",
                10700,
                Some("pdf"),
            ),
            (
                "$bitcoin$96$c265931309b4a59307921cf054b4ec6b6e4554369be79802e94e16477645777d948ae1d375191831efc78e5acd1f0443$16$8017214013543185$200460$96$480008005625057442352316337722323437108374245623701184230273883222762730232857701607167815448714$66$014754433300175043011633205413774877455616682000536368706315333388",
                "Bitcoin/Litecoin wallet.dat",
                11300,
                Some("bitcoin"),
            ),
            (
                "$7z$0$14$0$$11$33363437353138333138300000000000$2365089182$16$12$d00321533b483f54a523f624a5f63269",
                "7-Zip",
                11600,
                Some("7z"),
            ),
            (
                "$rar5$16$38466361001011015181344360681307$15$00000000000000000000000000000000$8$cc7a30583e62676a",
                "RAR5",
                13000,
                Some("rar5"),
            ),
            (
                "$keepass$*2*24569*0*c40432355cce7348c48053ceea0a28e7d18859c4ea47e3a799c6300861f64b95*265dafcc42e1537ff42e97e1e283c70014133be0fe2d420b4d24c6d57c9d2207*a00e20a852694c15aabb074d61b902fa*48dd553fb96f7996635f2414bfe6a1a8429ef0ffb71a1752abbef31853172c35*a44ae659958ad7fae8c8952cb83f3cf03fec2371ce22a8bf7fac1e687af2f249*1*64*5a26ea376cc5afc955104c334571d30486acbac512a94b75ca82a9e31dd97bf7",
                "KeePass (KDB, KDBX 2/3)",
                13400,
                Some("keepass"),
            ),
            (
                "$zip2$*0*1*0*0675369741458183*5dc5*0**36b85538918416712640*$/zip2$",
                "WinZip AES",
                13600,
                Some("zip"),
            ),
            (
                "$ethereum$p*1024*38353131353831333338313138363430*a8b4dfe92687dbc0afeb5dae7863f18964241e96b264f09959903c8c924583fc*0a9252861d1e235994ce33dbca91c98231764d8ecb4950015a8ae20d6415b986",
                "Ethereum wallet (PBKDF2-SHA256)",
                15600,
                Some("ethereum"),
            ),
            (
                "$ethereum$s*262144*8*1*3134313837333434333838303231333633373433323633373534333136363537*73da7f80ec3bd4f2a128c3a815cfb4d576ecb1a9b47024c902e62ea926f7795b*910e0f8dc1f7ba41959e1089bb769f3e919109591913cc33ba03953d7a905efd",
                "Ethereum wallet (scrypt)",
                15700,
                Some("ethereum"),
            ),
            (
                "$ansible$0*0*6b761adc6faeb0cc0bf197d3d4a4a7d3f1682e4b169cae8fa6b459b3214ed41e*426d313c5809d4a80a4b9bc7d4823070*d8bad190c7fbc7c3cb1c60a27abfb0ff59d6fb73178681c7454d94a0f56a4360",
                "Ansible Vault",
                16900,
                Some("ansible"),
            ),
            (
                "SCRAM-SHA-256$4096:IKfxzJ8Nq4PkLJCfgKcPmA==$iRw3qwTp18uaBnsTOEExbtgWdKeBMbSSnZvqD4sdqLQ=:hPciC1CcnBna3szR8Mf3MVc8t0W7QPbIHoMMrh4zRV0=",
                "PostgreSQL SCRAM-SHA-256",
                28600,
                None,
            ),
            (
                "$keepass$*1*50000*124*60eed105dac456cfc37d89d950ca846e*72ffef7c0bc3698b8eca65184774f6cd91a9356d338e5140e47e319a87f5e46a*8725bdfd3580cf054a1564dc724aaffe*8e58cc08af2462ddffe2ee39735ad14b15e8cb96dc05ef70d8e64d475eca7bf5*1*752*71d7e65fb3e20b288da8cd582b5c2bc3b63162eef6894e5e92eea73f711fe86e7a7285d5ac9d5ffd07798b83673b06f34180b7f5f3d05222ebf909c67e6580c646bcb64ad039fcdc6f33178fe475739a562dc78012f6be3104da9af69e0e12c2c9c5cd7134bb99d5278f2738a40155acbe941ff2f88db18daf772c7b5fc1855ff9e93ceb35a1db2c30cabe97a96c58b07c16912b2e095e530cc8c24041e7d4876b842f2e7c6df41d08da8c5c4f2402dd3241c3367b6e6e06cd0fa369934e78a6aab1479756a15264af09e3c8e1037f07a58f70f4bf634737ff58725414db10d7b2f61a7ed69878bc0de8bb99f3795bf9980d87992848cd9b9abe0fa6205a117ab1dd5165cf11ffa10b765e8723251ea0907bbc5f3eef8cf1f08bb89e193842b40c95922f38c44d0c3197033a5c7c926a33687aa71c482c48381baa4a34a46b8a4f78715f42eccbc8df80ee3b43335d92bdeb3bb0667cf6da83a018e4c0cd5803004bf6c300b9bee029246d16bd817ff235fcc22bb8c729929499afbf90bf787e98479db5ff571d3d727059d34c1f14454ff5f0a1d2d025437c2d8db4a7be7b901c067b929a0028fe8bb74fa96cb84831ccd89138329708d12c76bd4f5f371e43d0a2d234e5db2b3d6d5164e773594ab201dc9498078b48d4303dd8a89bf81c76d1424084ebf8d96107cb2623fb1cb67617257a5c7c6e56a8614271256b9dd80c76b6d668de4ebe17574ad617f5b1133f45a6d8621e127fcc99d8e788c535da9f557d91903b4e388108f02e9539a681d42e61f8e2f8b06654d4dec308690902a5c76f55b3d79b7c9a0ce994494bc60eff79ff41debc3f2684f40fc912f09035aae022148238ba6f5cfb92f54a5fb28cbb417ff01f39cc464e95929fba5e19be0251bef59879303063e6392c3a49032af3d03d5c9027868d5d6a187698dd75dfc295d2789a0e6cf391a380cc625b0a49f3084f45558ac273b0bbe62a8614db194983b2e207cef7deb1fa6a0bd39b0215d72bf646b599f187ee0009b7b458bb4930a1aea55222099446a0250a975447ff52",
                "KeePass (KDB, KDBX 2/3)",
                13400,
                Some("keepass"),
            ),
        ] {
            let c = identify(hash);
            assert_eq!(c.len(), 1, "{hash}");
            assert_eq!(
                (c[0].name.as_str(), c[0].hashcat, c[0].john.as_deref()),
                (name, Some(hashcat), john),
                "{hash}"
            );
        }
        // Versions with no mode of their own are not guessed.
        for hash in [
            "$office$*2003*1*2*3",
            "$pdf$9*9*256*-1*1",
            "$keepass$*4*1*2",
            "$ethereum$w*abc",
        ] {
            assert!(identify(hash).is_empty(), "{hash}");
        }
    }

    #[test]
    fn sha3_and_keccak_john_formats() {
        let john = |h: &str, name: &str| {
            identify(h)
                .into_iter()
                .find(|c| c.name == name)
                .and_then(|c| c.john)
        };
        let h256 = "a".repeat(64);
        let h512 = "a".repeat(128);
        assert_eq!(john(&h256, "SHA3-256"), None);
        assert_eq!(john(&h256, "Keccak-256").as_deref(), Some("raw-keccak-256"));
        assert_eq!(john(&h512, "SHA3-512").as_deref(), Some("raw-sha3"));
        assert_eq!(john(&h512, "Keccak-512").as_deref(), Some("raw-keccak"));
    }

    #[test]
    fn snefru_john_formats() {
        let john = |h: &str| {
            identify(h)
                .into_iter()
                .find(|c| c.name.starts_with("Snefru"))
                .and_then(|c| c.john)
        };
        assert_eq!(john(&"a".repeat(32)).as_deref(), Some("snefru-128"));
        assert_eq!(john(&"a".repeat(64)).as_deref(), Some("snefru-256"));
    }

    #[test]
    fn sha512_and_whirlpool() {
        let n = names(&"a".repeat(128));
        assert_eq!(n[0], "SHA-512");
        assert!(n.contains(&"Whirlpool".to_string()));
    }

    #[test]
    fn bcrypt_is_unambiguous() {
        let c = identify("$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy");
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].name, "bcrypt");
        assert_eq!(c[0].hashcat, Some(3200));
    }

    #[test]
    fn bcrypt_needs_exact_shape() {
        let good = "$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy";
        assert!(identify(&format!("{good}EXTRA_JUNK")).is_empty());
        assert!(
            identify("$2a$xx$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy").is_empty()
        );
        assert!(
            identify("$2b$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lh:y").is_empty()
        );
        assert_eq!(
            identify("$2y$12$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy")[0].name,
            "bcrypt"
        );
    }

    #[test]
    fn original_bcrypt_version_names_no_tool() {
        // Neither hashcat 3200 nor john's bcrypt format loads the `$2$` prefix.
        let c = identify("$2$05$MBCzKhG1KhezLh.0LRa0Kuw12nLJtpHy6DIaU.JAnqJUDYspHC.Ou");
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].name, "bcrypt $2$ (original version)");
        assert_eq!((c[0].hashcat, c[0].john.as_deref()), (None, None));
    }

    #[test]
    fn bare_crc32_names_no_hashcat_mode() {
        // hashcat 11500 only loads the checksum:seed form.
        let c = identify("29937c08");
        assert_eq!((c[0].name.as_str(), c[0].hashcat), ("CRC32", None));
        assert!(c.iter().all(|c| c.hashcat.is_none()), "{c:?}");
    }

    #[test]
    fn untagged_blake2b_names_no_hashcat_mode() {
        // hashcat 600 only loads BLAKE2b-512 with the `$BLAKE2$` tag; john's
        // raw-blake2 takes the bare hex too.
        let c = identify(&"0f".repeat(64));
        let b = c.iter().find(|c| c.name == "BLAKE2b-512").unwrap();
        assert_eq!((b.hashcat, b.john.as_deref()), (None, Some("raw-blake2")));
    }

    #[test]
    fn mysql5_star_names_no_hashcat_mode() {
        // hashcat 300 takes the 40 hex digits without the leading '*'.
        let c = identify("*2470C0C06DEE42FD1618BB99005ADCA2EC9D1E19");
        assert_eq!(
            (c[0].hashcat, c[0].john.as_deref()),
            (None, Some("mysql-sha1"))
        );
        // Without the '*' it is the other way round: john's mysql-sha1
        // does not load it.
        let c = identify("2470C0C06DEE42FD1618BB99005ADCA2EC9D1E19");
        let m = c.iter().find(|c| c.hashcat == Some(300)).unwrap();
        assert_eq!(m.john, None);
    }

    #[test]
    fn kerberos_john_forms_name_no_hashcat_mode() {
        let modes = |h: &str| {
            let c = identify(h);
            (c[0].hashcat, c[0].john.clone())
        };
        let s = |x: &str| Some(x.to_string());
        // john's pre-auth form has a salt field hashcat does not take.
        assert_eq!(
            modes("$krb5pa$18$user1$EXAMPLE.COM$$2a0e68168d1eac344da458599c3a2b33"),
            (None, s("krb5pa-sha1"))
        );
        assert_eq!(
            modes("$krb5pa$17$user1$EXAMPLE.COM$salt$c5461873dc13665771b98ba80be53939"),
            (None, s("krb5pa-sha1"))
        );
        // john's AS-REP form without a user name.
        assert_eq!(
            modes("$krb5asrep$23$771adbc2397abddef676742924414f2b$2df6eb2d9c71820dc3fa"),
            (None, s("krb5asrep"))
        );
        // john's AES AS-REP form, which hashcat loads too.
        assert_eq!(
            modes(
                "$krb5asrep$18$EXAMPLE.COMlulu$b49aa3de9314e2d8daafe323$a5245c7f39480a840da0e4c6"
            ),
            (Some(32200), s("krb5asrep"))
        );
        // The hashcat forms keep their modes; john loads the AES ones in
        // neither format.
        assert_eq!(
            modes("$krb5pa$18$hashcat$HASHCATDOMAIN.COM$96c289009b05181bfd320629"),
            (Some(19900), None)
        );
        assert_eq!(
            modes("$krb5asrep$17$user$EXAMPLE.COM$a419c4030e555734b06c2629$c09a1421f96eb126"),
            (Some(32100), None)
        );
        assert_eq!(
            modes("$krb5asrep$23$user@domain.com:3e156ada591263b8aab0965f5aebd837$0074"),
            (Some(18200), s("krb5asrep"))
        );
    }

    #[test]
    fn sha512crypt() {
        let c = identify("$6$saltstring$abcdefg");
        assert_eq!(c[0].hashcat, Some(1800));
    }

    #[test]
    fn md5crypt() {
        let c = identify("$1$saltsalt$abcdefghijklmnop");
        assert_eq!(c[0].hashcat, Some(500));
    }

    #[test]
    fn apr1() {
        let c = identify("$apr1$salt$hashhashhashhashhash");
        assert_eq!(c[0].name, "Apache apr1 MD5");
    }

    #[test]
    fn argon2id() {
        let c = identify("$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHQ$aaaa");
        assert_eq!(c[0].name, "Argon2id");
    }

    #[test]
    fn argon2_john_format_only_for_d_and_i() {
        // john's argon2 format takes Argon2d and Argon2i, not Argon2id.
        let id = identify(
            "$argon2id$v=19$m=65536,t=3,p=1$FBMjI4RJBhIykCgol1KEJA$2ky5GAdhT1kH4kIgPN/oERE3Taiy43vNN70a3HpiKQU",
        );
        assert_eq!((id[0].hashcat, id[0].john.as_deref()), (Some(34000), None));
        let i = identify(
            "$argon2i$v=19$m=4096,t=3,p=1$ZGFtYWdlX2RvbmU$N59QwnpxDQZRj1/cO6bqm408dD6Z2Z9LKYpwFJSPVKA",
        );
        assert_eq!(i[0].john.as_deref(), Some("argon2"));
        let d = identify(
            "$argon2d$v=19$m=4096,t=3,p=1$ZGFtYWdlX2RvbmU$w9w3s5/zV8+PcAZlJhnTCOE+vBkZssmZf6jOq3dKv50",
        );
        assert_eq!(d[0].john.as_deref(), Some("argon2"));
    }

    #[test]
    fn phpass_wordpress() {
        let c = identify("$P$984478476IagS59wHZvyQMArzfx58u.");
        assert_eq!(c[0].hashcat, Some(400));
    }

    #[test]
    fn django_pbkdf2() {
        let c = identify("pbkdf2_sha256$260000$salt$hashvalue");
        assert_eq!((c[0].hashcat, c[0].john.as_deref()), (Some(10000), None));
    }

    #[test]
    fn django_other_schemes() {
        // hashcat 12001 is Atlassian and 3200 is plain bcrypt.
        let c = identify("pbkdf2_sha1$10000$salt$aGFzaA==");
        assert_eq!((c[0].hashcat, c[0].john.as_deref()), (None, None));
        let c =
            identify("bcrypt_sha256$$2b$12$abcdefghijklmnopqrstuuabcdefghijklmnopqrstuvwxyz0123");
        assert_eq!((c[0].hashcat, c[0].john.as_deref()), (None, None));
        let c = identify("sha1$salt$da39a3ee5e6b4b0d3255bfef95601890afd80709");
        assert_eq!((c[0].hashcat, c[0].john.as_deref()), (Some(124), None));
        let c = identify("md5$salt$5f4dcc3b5aa765d61d8327deb882cf99");
        assert_eq!((c[0].hashcat, c[0].john.as_deref()), (None, None));
    }

    #[test]
    fn cisco_type8() {
        let c = identify("$8$saltsalt$hashhashhash");
        assert_eq!(c[0].name, "Cisco IOS type 8 PBKDF2-SHA256");
    }

    #[test]
    fn cisco_john_formats() {
        let c = identify("$8$dsYGNam3K1SIJO$7nv/35M/qr6t.dVc7UY9zrJDWRVqncHub1PE9UlMQFs");
        assert_eq!(c[0].john.as_deref(), Some("pbkdf2-hmac-sha256"));
        let c = identify("$9$cvWdfQlRRDKq/U$VFTPha5VHTCbSgSUAo.nPoh50ZiXOw1zmljEjXkaq1g");
        assert_eq!(c[0].john.as_deref(), Some("scrypt"));
    }

    #[test]
    fn krb5tgs() {
        let c = identify("$krb5tgs$23$*user$realm$test*$abcdef$0123456789");
        assert_eq!(c[0].hashcat, Some(13100));
    }

    #[test]
    fn kerberos_aes_etypes() {
        let mode = |h: &str| {
            let c = identify(h);
            (c[0].hashcat, c[0].john.clone())
        };
        let s = |x: &str| Some(x.to_string());
        assert_eq!(
            mode("$krb5tgs$17$user$REALM$*spn*$aa$bb"),
            (Some(19600), None)
        );
        assert_eq!(
            mode("$krb5tgs$18$user$REALM$*spn*$aa$bb"),
            (Some(19700), None)
        );
        assert_eq!(
            mode("$krb5asrep$23$user@domain.com:aa$bb"),
            (Some(18200), s("krb5asrep"))
        );
        assert_eq!(
            mode("$krb5asrep$17$user$EXAMPLE.COM$aa$bb"),
            (Some(32100), None)
        );
        assert_eq!(
            mode("$krb5asrep$18$user$EXAMPLE.COM$aa$bb"),
            (Some(32200), None)
        );
        assert_eq!(
            mode("$krb5pa$23$user$realm$salt$aabb"),
            (Some(7500), s("krb5pa-md5"))
        );
        assert_eq!(mode("$krb5pa$17$user$REALM$aabb"), (Some(19800), None));
        assert_eq!(mode("$krb5pa$18$user$REALM$aabb"), (Some(19900), None));
    }

    #[test]
    fn jwt() {
        let c = identify("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTYifQ.abcDEF123_-");
        assert_eq!(c[0].name, "JWT (JSON Web Token)");
    }

    #[test]
    fn jwt_names_hashcat_only_for_hmac_signatures() {
        // hashcat 16500 cracks HS256/384/512 and loads a JWT only when its
        // signature is the length of one of those MACs.
        let p = "eyJzdWIiOiIxMjM0NTY3ODkwIn0";
        let hs256 = format!(
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.{p}.Rq8IxqeX7eA6GgYxlcHdPFVRNFFZc5rEI3MQTZZbK3I"
        );
        assert_eq!(identify(&hs256)[0].hashcat, Some(16500));
        // RS256: a 256-byte RSA signature, which hashcat rejects.
        let rs256 = format!(
            "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.{p}.{}",
            "A".repeat(342)
        );
        let c = identify(&rs256);
        assert_eq!(c.len(), 1);
        assert_eq!(
            (c[0].name.as_str(), c[0].hashcat),
            ("JWT (JSON Web Token)", None)
        );
        // ES256 has an 86-character signature like HS512, but is not an HMAC.
        let es256 = format!(
            "eyJhbGciOiJFUzI1NiIsInR5cCI6IkpXVCJ9.{p}.{}",
            "A".repeat(86)
        );
        assert_eq!(identify(&es256)[0].hashcat, None);
        // HS256 with a signature of the wrong length.
        let short = format!("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.{p}.abcDEF123_-");
        assert_eq!(identify(&short)[0].hashcat, None);
        // A header that is not base64url JSON.
        assert_eq!(identify(&format!("eyJhbGciOi.{p}.abc"))[0].hashcat, None);
    }

    #[test]
    fn base64url_decodes_the_url_safe_alphabet_only() {
        assert_eq!(base64url_decode("-_8").as_deref(), Some(&[0xfb, 0xff][..]));
        assert_eq!(base64url_decode("SGk").as_deref(), Some(&b"Hi"[..]));
        assert_eq!(base64url_decode("").as_deref(), Some(&[][..]));
        assert_eq!(base64url_decode("+/8"), None);
        assert_eq!(base64url_decode("SGk="), None);
    }

    #[test]
    fn jwt_alg_needs_a_json_object_with_a_string_alg() {
        let enc = |json: &str| {
            let mut s = String::new();
            for chunk in json.as_bytes().chunks(3) {
                let n = chunk.iter().fold(0u32, |a, &b| a << 8 | u32::from(b))
                    << (8 * (3 - chunk.len()));
                for i in 0..=chunk.len() {
                    let v = (n >> (18 - 6 * i)) & 63;
                    s.push(
                        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
                            [v as usize] as char,
                    );
                }
            }
            s
        };
        assert_eq!(
            jwt_alg(&enc(r#"{"alg":"HS256"}"#)).as_deref(),
            Some("HS256")
        );
        assert_eq!(jwt_alg(&enc(r#"{"alg":256}"#)), None);
        assert_eq!(jwt_alg(&enc(r#"{"typ":"JWT"}"#)), None);
        assert_eq!(jwt_alg(&enc("not json")), None);
        // A padded header is not a JWT segment.
        assert_eq!(jwt_alg("eyJhbGciOiJIUzI1NiJ9=="), None);
    }

    #[test]
    fn hmac_jwt_names_the_john_hmac_format() {
        // john's HMAC-SHA* formats load a JWT as it is.
        let p = "eyJzdWIiOiIxMjM0NTY3ODkwIn0";
        let john = |header: &str, sig_len: usize| {
            let c = identify(&format!("{header}.{p}.{}", "A".repeat(sig_len)));
            (c[0].hashcat, c[0].john.clone())
        };
        let s = |x: &str| Some(x.to_string());
        assert_eq!(
            john("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9", 43),
            (Some(16500), s("hmac-sha256"))
        );
        assert_eq!(
            john("eyJhbGciOiJIUzM4NCIsInR5cCI6IkpXVCJ9", 64),
            (Some(16500), s("hmac-sha384"))
        );
        assert_eq!(
            john("eyJhbGciOiJIUzUxMiIsInR5cCI6IkpXVCJ9", 86),
            (Some(16500), s("hmac-sha512"))
        );
        assert_eq!(
            john("eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9", 342),
            (None, None)
        );
    }

    #[test]
    fn flask_session_cookie_is_not_jwt() {
        // The middle part of a Flask cookie is a timestamp, not a JSON payload.
        let c = identify("eyJ1c2VybmFtZSI6ImFkbWluIn0.YjdgRQ.1OTlf1PD0H9wXsu_qS0aywAJVD8");
        assert_eq!(c.len(), 1);
        assert_eq!(
            (c[0].name.as_str(), c[0].hashcat),
            ("Flask session cookie", Some(29100))
        );
    }

    #[test]
    fn flask_cookie_names_hashcat_only_for_sha1_signatures() {
        // hashcat 29100 takes Flask's default HMAC-SHA1 signature (27
        // characters); a cookie signed with another digest is not loaded.
        let c = identify(
            "eyJ1c2VybmFtZSI6ImFkbWluIn0.YjdgRQ.1OTlf1PD0H9wXsu_qS0aywAJVD8xxxxxxxxxxxxxxxx",
        );
        assert_eq!(
            (c[0].name.as_str(), c[0].hashcat),
            ("Flask session cookie", None)
        );
        let c = identify("eyJ1c2VybmFtZSI6ImFkbWluIn0.YjdgRQx.1OTlf1PD0H9wXsu_qS0aywAJVD8");
        assert_eq!(c[0].hashcat, None);
    }

    #[test]
    fn lm_half_names_no_john_format() {
        let c = identify("299bd128c1101fd6");
        let lm = c.iter().find(|c| c.name == "LM half").unwrap();
        assert_eq!((lm.hashcat, lm.john.as_deref()), (Some(3000), None));
    }

    #[test]
    fn mysql5_star() {
        let c = identify("*2470C0C06DEE42FD1618BB99005ADCA2EC9D1E19");
        assert_eq!(c[0].name, "MySQL 4.1+ (mysql5, double SHA1)");
        assert_eq!(c[0].john.as_deref(), Some("mysql-sha1"));
    }

    #[test]
    fn mysql5_star_lowercase() {
        let c = identify("*2470c0c06dee42fd1618bb99005adca2ec9d1e19");
        assert_eq!(c[0].name, "MySQL 4.1+ (mysql5, double SHA1)");
        assert_eq!(c[0].john.as_deref(), Some("mysql-sha1"));
    }

    #[test]
    fn mysql323() {
        let c = identify("7196759210defdc0");
        assert_eq!(c[0].name, "MySQL323 (pre-4.1)");
    }

    #[test]
    fn crc32() {
        let c = identify("190a7fd1");
        assert_eq!(c[0].name, "CRC32");
    }

    #[test]
    fn crc32_hashcat_format() {
        let c = identify("c762de4a:00000000");
        assert_eq!((c[0].name.as_str(), c[0].hashcat), ("CRC32", Some(11500)));
        let modes: Vec<_> = c.iter().map(|c| c.hashcat).collect();
        assert_eq!(
            modes,
            [
                Some(11500),
                Some(27900),
                Some(27800),
                Some(25700),
                Some(14900)
            ]
        );
        assert!(identify("c762de4a:0000000g").is_empty());
        assert!(identify("c762de4a:000000").is_empty());
    }

    #[test]
    fn skip32_shares_the_8_hex_checksum_seed_form() {
        let c = identify("7090b6b9:04223875");
        assert_eq!(
            c.last().map(|c| (c.name.as_str(), c.hashcat)),
            Some(("Skip32", Some(14900)))
        );
    }

    #[test]
    fn hashcat_16_hex_pairs() {
        // hashcat's CRC64Jones and MurmurHash64A take checksum:seed, and its
        // DES and 3DES modes ciphertext:plaintext, all 16 hex digits each.
        for h in [
            "65c1f848fe38cce6:4260950400318054",
            "EF3014941BF1102D:837163B2348DFAE1",
        ] {
            let c = identify(h);
            let modes: Vec<_> = c.iter().map(|c| c.hashcat).collect();
            assert_eq!(modes, [Some(14000), Some(14100), Some(28000), Some(34200)]);
            assert!(c.iter().all(|c| c.john.is_none()), "{c:?}");
            assert_eq!(c[2].name, "CRC64Jones");
        }
        assert!(identify("65c1f848fe38cce6:426095040031805").is_empty());
        assert!(identify("65c1f848fe38cce6:426095040031805g").is_empty());
        assert!(identify("65c1f848fe38cce:64260950400318054").is_empty());
        // Equal halves of a length no hashcat mode pairs.
        assert!(identify("65c1f848fe38:426095040031").is_empty());
    }

    fn top(h: &str) -> (String, Option<u32>, Option<String>, usize) {
        let c = identify(h);
        assert!(!c.is_empty(), "{h}: no match");
        (c[0].name.clone(), c[0].hashcat, c[0].john.clone(), c.len())
    }

    fn named(
        name: &str,
        hashcat: Option<u32>,
        john: Option<&str>,
    ) -> (String, Option<u32>, Option<String>, usize) {
        (name.to_string(), hashcat, john.map(str::to_string), 1)
    }

    #[test]
    fn ldap_schemes() {
        assert_eq!(
            top("{SHA}uJ6qx+YUFzQbcQtyd2gpTQ5qJ3s="),
            named("LDAP SHA1 (base64)", Some(101), Some("raw-sha1"))
        );
        assert_eq!(
            top("{SSHA}FLzWcQqyle6Mo7NvrwXCMAmRzXQxNjYxMTYzNw=="),
            named("LDAP salted SHA1 (base64)", Some(111), Some("salted-sha1"))
        );
        // Unpadded, with a 4-byte salt.
        assert_eq!(top("{SSHA}bPXG4M1KkwZh2Hbgnuoszvpat0T/OS86").1, Some(111));
        assert_eq!(
            top("{SSHA256}L5Wk0zPY2lmoR5pH20zngq37KkxFwgTquEhx95rxfVk3Ng=="),
            named("LDAP salted SHA256 (base64)", Some(1411), None)
        );
        assert_eq!(
            top(
                "{SSHA512}Bz8w5q6qEtB1Nnc8b1jfTvTXVTwohWag33oghQGOtLChnkZTw/cuJaHQlLJEI3AWKZGCRyLA6Phujdxo+is7AjA2MDcyNjY1Mg=="
            ),
            named("LDAP salted SHA512 (base64)", Some(1711), Some("ssha512"))
        );
        assert_eq!(
            top("{MD5}CY9rzUYh03PK3k6DJie09g=="),
            named("LDAP MD5 (base64)", None, Some("raw-md5"))
        );
        // Wrong digest sizes, a salted scheme without salt, bad base64.
        assert!(identify("{SHA}uJ6qx+YUFzQbcQtyd2gpTQ5qJ3sA").is_empty());
        assert!(identify("{SSHA}uJ6qx+YUFzQbcQtyd2gpTQ5qJ3s=").is_empty());
        assert!(identify("{SHA}uJ6qx+YUFzQbcQ!yd2gpTQ5qJ3s=").is_empty());
        assert!(identify("{SHA}uJ6qx+YUFzQbcQtyd2gpTQ5qJ3=s").is_empty());
        // AIX uses lowercase tags and its own layout.
        assert!(
            identify("{ssha256}06$YPhynOx/iJQaJOeV$EXQbOSYZftEo3k01uoanAbA7jEKZRUU9LCCs/tyU.wG")
                .is_empty()
        );
    }

    #[test]
    fn atlassian_pkcs5s2() {
        assert_eq!(
            top("{PKCS5S2}NTczNTY0NDY2NjQyNzU1Mx8gGiRGobaZYwumctGHbn2ZOHB8LkwzH+Z1gkWfy1zD"),
            named(
                "Atlassian PBKDF2-HMAC-SHA1",
                Some(12001),
                Some("pbkdf2-hmac-sha1")
            )
        );
        assert!(identify("{PKCS5S2}NTczNTY0NDY2NjQyNzU1Mx8g").is_empty());
    }

    #[test]
    fn descrypt() {
        assert_eq!(
            top("24leDr0hHfb3A"),
            named("descrypt, DES (Unix)", Some(1500), Some("descrypt"))
        );
        assert_eq!(top("CC4rMpbg9AMZ.").1, Some(1500));
        // The last character carries 4 bits, so only every fourth one occurs.
        assert!(identify("24leDr0hHfb3B").is_empty());
        assert!(identify("24leDr0hHfb3").iter().all(|c| c.hashcat.is_none()));
        assert!(identify("24leDr0hHfb3AA").is_empty());
        assert!(identify("24le-r0hHfb3A").is_empty());
        assert!(identify("0123456789ab2").is_empty());
    }

    #[test]
    fn domain_cached_credentials_2() {
        assert_eq!(
            top("$DCC2$10240#6848#e2829c8af2232fa53797e2f0e35e4626"),
            named("Domain Cached Credentials 2", Some(2100), Some("mscash2"))
        );
        // john also takes it without the iteration count; hashcat does not.
        assert_eq!(
            top("$DCC2$joe#1e1e20f482ff748038e47d801d0d1bda"),
            named("Domain Cached Credentials 2", None, Some("mscash2"))
        );
        assert!(identify("$DCC2$10240#joe#1e1e20f482ff748038e47d801d0d1bd").is_empty());
    }

    #[test]
    fn drupal7_and_sha1crypt() {
        assert_eq!(
            top("$S$C20340258nzjDWpoQthrdNTR02f0pmev0K/5/Nx80WSkOQcPEQRh"),
            named("Drupal 7", Some(7900), Some("drupal7"))
        );
        assert!(identify("$S$C20340258nzjDWpoQthrdNTR02f0pmev0K/5/Nx80WSkOQcPEQR").is_empty());
        assert_eq!(
            top("$sha1$20000$75552156$HhYMDdaEHiK3eMIzTldOFPnw.s2Q"),
            named("sha1crypt (NetBSD)", Some(15100), Some("sha1crypt"))
        );
    }

    #[test]
    fn passlib_pbkdf2() {
        assert_eq!(
            top(
                "$pbkdf2-sha256$29000$x9h7j/Ge8x6DMEao1VqrdQ$kra3R1wEnY8mPdDWOpTqOTINaAmZvRMcYd8u5OBQP9A"
            ),
            named(
                "PBKDF2-HMAC-SHA256 (passlib)",
                Some(20300),
                Some("pbkdf2-hmac-sha256")
            )
        );
        assert_eq!(
            top(
                "$pbkdf2-sha512$25000$LyWE0HrP2RsjZCxlDGFMKQ$1vC5Ohk2mCS9b6akqsEfgeb4l74SF8XjH.SljXf3dMLHdlY1GK9ojcCKts6/asR4aPqBmk74nCDddU3tvSCJvw"
            ),
            named("PBKDF2-HMAC-SHA512 (passlib)", Some(20200), None)
        );
        assert_eq!(
            top("$pbkdf2$131000$r5WythYixPgfQ2jt3buXcg$8Kdr.QQEOaZIXNOrrru36I/.6Po"),
            named("PBKDF2-HMAC-SHA1 (passlib)", Some(20400), None)
        );
    }

    #[test]
    fn mssql() {
        assert_eq!(
            top(
                "0x0100778883860000000000000000000000000000000000000000eda3604e067a06f2732b05b9cb90b8a710996939"
            ),
            named("MSSQL 2000", Some(131), Some("mssql"))
        );
        assert_eq!(
            top("0x010045083578BF13A6E30CA29C40E540813772754D54A5FFD325"),
            named("MSSQL 2005", Some(132), Some("mssql05"))
        );
        assert_eq!(
            top(
                "0x02003788006711b2e74e7d8cb4be96b1d187c962c5591a02d5a6ae81b3a4a094b26b7877958b26733e45016d929a756ed30d0a5ee65d3ce1970f9b7bf946e705c595f07625b1"
            ),
            named("MSSQL 2012/2014", Some(1731), Some("mssql12"))
        );
        assert!(identify("0x010045083578BF13A6E30CA29C40E540813772754D54A5FFD32").is_empty());
        assert!(identify("0x020045083578BF13A6E30CA29C40E540813772754D54A5FFD325").is_empty());
        assert!(identify("0x010045083578BF13A6E30CA29C40E540813772754D54A5FFD32Z").is_empty());
    }

    #[test]
    fn candidate_names_fit_the_text_column() {
        // The text output pads names to 32 columns; a longer one would push
        // its hashcat and john columns out of line.
        let samples = [
            "{SSHA512}Bz8w5q6qEtB1Nnc8b1jfTvTXVTwohWag33oghQGOtLChnkZTw/cuJaHQlLJEI3AWKZGCRyLA6Phujdxo+is7AjA2MDcyNjY1Mg==",
            "{PKCS5S2}NTczNTY0NDY2NjQyNzU1Mx8gGiRGobaZYwumctGHbn2ZOHB8LkwzH+Z1gkWfy1zD",
            "$DCC2$10240#6848#e2829c8af2232fa53797e2f0e35e4626",
            "$pbkdf2-sha256$29000$x9h7j/Ge8x6DMEao1VqrdQ$kra3R1wEnY8mPdDWOpTqOTINaAmZvRMcYd8u5OBQP9A",
            "0x010045083578BF13A6E30CA29C40E540813772754D54A5FFD325",
            "65c1f848fe38cce6:4260950400318054",
            "*2470C0C06DEE42FD1618BB99005ADCA2EC9D1E19",
            "$krb5asrep$23$user@domain.com:aa$bb",
            "$2$05$MBCzKhG1KhezLh.0LRa0Kuw12nLJtpHy6DIaU.JAnqJUDYspHC.Ou",
            "SGVsbG8gV29ybGQh",
        ];
        let hex = [8, 16, 32, 40, 48, 56, 64, 80, 96, 128].map(|n| "0f".repeat(n / 2));
        for h in samples
            .iter()
            .copied()
            .chain(hex.iter().map(String::as_str))
        {
            let c = identify(h);
            assert!(!c.is_empty(), "{h}");
            for c in c {
                assert!(c.name.len() <= 32, "{}", c.name);
            }
        }
    }

    #[test]
    fn netntlmv2() {
        let c = identify(
            "admin::WORKGROUP:1122334455667788:1234567890abcdef1234567890abcdef:0101000000000000abcdef",
        );
        assert_eq!(c[0].name, "NetNTLMv2");
    }

    #[test]
    fn netntlmv1_hashcat_example() {
        let c = identify(
            "::5V4T:ada06359242920a500000000000000000000000000000000:0556d5297b5daa70eaffde82ef99293a3f3bb59b7c9704ea:9c23f6c094853920",
        );
        assert_eq!(c[0].name, "NetNTLMv1");
    }

    #[test]
    fn netntlmv1_without_an_lm_response() {
        // hashcat 5500 and john's netntlm load and crack a v1 response with
        // an empty LM field.
        let c =
            identify("User::::35B62750E1B9B3205C50D6BA351092C12A1B9B3CDC65D44A:1122334455667788");
        assert_eq!(c.len(), 1);
        assert_eq!(
            (c[0].name.as_str(), c[0].hashcat, c[0].john.as_deref()),
            ("NetNTLMv1", Some(5500), Some("netntlm"))
        );
        // A 16-digit LM field is not an ESS client challenge to either tool.
        assert!(
            identify(
                "u::d:4765f360625700b0:81f5ecd8a77fe819f7f6689a08a27ac705fc2e1bb00cecb2:c75c20bff9baa71f"
            )
            .is_empty()
        );
    }

    #[test]
    fn netntlm_needs_hex_fields() {
        assert!(identify("fe80::1:2:3:4").is_empty());
        assert!(identify("a::b:c:d:e").is_empty());
        assert!(identify("user::dom:zz:yy:xx").is_empty());
    }

    #[test]
    fn base64_flagged() {
        let c = identify("SGVsbG8gV29ybGQh");
        assert_eq!(c[0].name, "Base64 encoding, not a hash");
    }

    #[test]
    fn tiger192_by_length() {
        let c = identify("3293AC630C13F0245F92BBB1766E16167A4E58492DDE73F3");
        assert_eq!(c[0].name, "Tiger-192");
        assert_eq!(c[0].john.as_deref(), Some("tiger"));
        assert!(c.iter().any(|c| c.name == "Haval-192"));
        assert!(c.iter().any(|c| c.hashcat == Some(122)));
    }

    #[test]
    fn haval256_listed_for_64_hex() {
        // Every other Haval size is listed; john's haval-256-3 loads bare hex.
        let c = identify("4f6938531f0bc8991f62da7bbd6f7de3fad44562b8c6c4ebf146d5b4e46f7c17");
        let h = c.iter().find(|c| c.name == "Haval-256").expect("Haval-256");
        assert_eq!((h.hashcat, h.john.as_deref()), (None, Some("haval-256-3")));
    }

    #[test]
    fn haval128_names_the_john_format() {
        // john's haval-128-4 loads bare 32-digit hex, like haval-256-3 at 64.
        let c = identify("ee6bbf4d6a46a679b3a856c88538bb98");
        let h = c.iter().find(|c| c.name == "Haval-128").expect("Haval-128");
        assert_eq!((h.hashcat, h.john.as_deref()), (None, Some("haval-128-4")));
    }

    #[test]
    fn sm3_and_streebog_listed_with_their_hashcat_modes() {
        // hashcat loads bare hex for SM3 (31100) and Streebog-256/512
        // (11700/11800).
        let mode = |h: &str, name: &str| {
            identify(h)
                .into_iter()
                .find(|c| c.name == name)
                .map(|c| (c.hashcat, c.john))
        };
        let h64 = "51227e48ea74827b77fc142c3ec21d25cc42c794e6ac422825cd47ad4ac7913d";
        assert_eq!(mode(h64, "SM3"), Some((Some(31100), None)));
        assert_eq!(mode(h64, "Streebog-256"), Some((Some(11700), None)));
        assert_eq!(
            mode(&"0f".repeat(64), "Streebog-512"),
            Some((Some(11800), None))
        );
    }

    #[test]
    fn ripemd320_by_length() {
        let c = identify(
            "8339009b816d4e4c2a6be3c6e1daac6aca69a7670ecdc583adfca0db17cc8f08ce35d6c759b038ab",
        );
        assert_eq!(c.len(), 1);
        assert_eq!(
            (c[0].name.as_str(), c[0].hashcat, c[0].john.as_deref()),
            ("RIPEMD-320", Some(33600), None)
        );
    }

    #[test]
    fn blake2_tagged() {
        let b = format!("$BLAKE2${}", "296c269e70ac5f0095e6fb47693480f0".repeat(4));
        let c = identify(&b);
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].name, "BLAKE2b-512");
        assert_eq!(
            (c[0].hashcat, c[0].john.as_deref()),
            (Some(600), Some("raw-blake2"))
        );
        let s =
            identify("$BLAKE2$2c719b484789ad5f6fc1739012182169b25484af156adc91d4f64f72400e574a");
        assert_eq!(s.len(), 2);
        assert_eq!(s[0].name, "BLAKE2s-256");
        assert_eq!((s[0].hashcat, s[0].john.as_deref()), (Some(31000), None));
        assert_eq!(
            (s[1].name.as_str(), s[1].hashcat),
            ("BLAKE2b-256", Some(34800))
        );
        assert!(identify("$BLAKE2$abc").is_empty());
    }

    #[test]
    fn yescrypt_and_scrypt_crypt_formats() {
        let c =
            identify("$y$j9T$F5Jx5fExrKuPp53xLKQ..1$X3DX6M94c7o.9agCG9G317fhZg9SqC.5i5rd.RhAtQ7");
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].name, "yescrypt");
        assert_eq!((c[0].hashcat, c[0].john.as_deref()), (None, Some("crypt")));
        let c =
            identify("$7$C6..../....SodiumChloride$kBGj9fHznVYFQMEn/qDCfrDevf9YDtcDdKvEqHJLV8D");
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].name, "scrypt");
        assert_eq!((c[0].hashcat, c[0].john.as_deref()), (None, Some("scrypt")));
    }

    #[test]
    fn scrypt_forms_name_only_tools_that_take_them() {
        let modes = |h: &str| {
            let c = identify(h);
            (c[0].hashcat, c[0].john.clone())
        };
        // hashcat 8900 takes SCRYPT:N:r:p:salt:hash; john takes neither form.
        assert_eq!(
            modes("SCRYPT:16384:8:1:OTEyNzU0ODg=:Cc8SPjRH1hFQhuIPCdF51uNGtJ2aOY/isuoMlMUsJ8c="),
            (Some(8900), None)
        );
        assert_eq!(
            modes(
                "$scrypt$ln=16,r=8,p=1$aM15713r3Xsvxbi31lqr1Q$nFNh2CVHVjNldFVKDHDlm4CbdRSCdEBsjjJxD+iCs5E"
            ),
            (None, None)
        );
    }

    #[test]
    fn hex_of_unlisted_length_is_not_base64() {
        for len in [12, 20, 24, 44, 72] {
            let h = "0123456789abcdef".repeat(6)[..len].to_string();
            assert!(identify(&h).is_empty(), "{len}: {:?}", identify(&h));
        }
    }

    #[test]
    fn base64_needs_mixed_case_and_trailing_padding() {
        for s in [
            "password", "hello123", "PASSWORD", "abcd", "ab=c", "aGVs=G8=",
        ] {
            assert!(identify(s).is_empty(), "{s}: {:?}", identify(s));
        }
        for s in ["aGVsbG8=", "SGVsbG8gV29ybGQ_", "SGVsbG8gV29ybA=="] {
            assert_eq!(identify(s)[0].name, "Base64 encoding, not a hash", "{s}");
        }
    }

    #[test]
    fn every_hex_length_lists_its_top_type() {
        // length, first candidate, its hashcat mode and john format, count
        type Row = (
            usize,
            &'static str,
            Option<u32>,
            Option<&'static str>,
            usize,
        );
        let table: [Row; 10] = [
            (8, "CRC32", None, None, 4),
            (16, "MySQL323 (pre-4.1)", Some(200), Some("mysql"), 4),
            (32, "MD5", Some(0), Some("raw-md5"), 10),
            (40, "SHA1", Some(100), Some("raw-sha1"), 6),
            (48, "Tiger-192", None, Some("tiger"), 3),
            (56, "SHA-224", Some(1300), Some("raw-sha224"), 4),
            (64, "SHA-256", Some(1400), Some("raw-sha256"), 11),
            (80, "RIPEMD-320", Some(33600), None, 1),
            (96, "SHA-384", Some(10800), Some("raw-sha384"), 3),
            (128, "SHA-512", Some(1700), Some("raw-sha512"), 6),
        ];
        for (len, name, hashcat, john, count) in table {
            let c = identify(&"0f".repeat(len / 2));
            assert_eq!(c.len(), count, "{len}");
            assert_eq!(
                (c[0].name.as_str(), c[0].hashcat, c[0].john.as_deref()),
                (name, hashcat, john),
                "{len}"
            );
        }
        let c = identify(&"0f".repeat(28));
        assert_eq!(c[1].name, "SHA3-224");
        assert_eq!(c[2].hashcat, Some(17700));
        let c = identify(&"0f".repeat(48));
        assert_eq!(c[1].name, "SHA3-384");
        assert_eq!(c[2].hashcat, Some(17900));
    }

    #[test]
    fn uppercase_hex_matches_like_lowercase() {
        assert_eq!(
            identify("5F4DCC3B5AA765D61D8327DEB882CF99"),
            identify("5f4dcc3b5aa765d61d8327deb882cf99")
        );
    }

    #[test]
    fn sha256crypt() {
        let c = identify("$5$7777657035274252$XftMj84MW.New1/ViLY5V4CM4Y7EBvfETaZsCW9vcJ8");
        assert_eq!(
            (c[0].hashcat, c[0].john.as_deref()),
            (Some(7400), Some("sha256crypt"))
        );
    }

    #[test]
    fn phpbb3_and_phpass_length() {
        let c = identify("$H$9y5boZ2wsUlgl2tI6b5PrRoADzYfXD1");
        assert_eq!(c[0].hashcat, Some(400));
        assert!(identify("$P$984478476IagS59wHZvyQMArzfx58u").is_empty());
    }

    #[test]
    fn kerberos_unknown_etype_has_no_modes() {
        let c = identify("$krb5tgs$99$user$realm$aa$bb");
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].name, "Kerberos 5 TGS-REP");
        assert_eq!((c[0].hashcat, c[0].john.as_deref()), (None, None));
    }

    #[test]
    fn blake2_tag_needs_a_known_length() {
        assert!(identify(&format!("$BLAKE2${}", "ab".repeat(16))).is_empty());
    }

    #[test]
    fn jwt_needs_three_base64url_parts() {
        assert!(identify("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0").is_empty());
        assert!(identify("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.a+b").is_empty());
        assert!(identify("eyJhbGciOiJIUzI1NiJ9..abc").is_empty());
    }

    #[test]
    fn mysql5_star_needs_40_hex() {
        assert!(identify("*2470C0C06DEE42FD1618BB99005ADCA2EC9D1E1").is_empty());
        assert!(identify("*2470C0C06DEE42FD1618BB99005ADCA2EC9D1E1Z").is_empty());
    }

    #[test]
    fn netntlm_field_lengths() {
        // v1 lengths with a v2-sized challenge field, and v2 with a short proof.
        let lm = "a".repeat(48);
        assert!(identify(&format!("u::d:{lm}:{lm}:1122")).is_empty());
        assert!(identify("u::d:1122334455667788:abcd:0101").is_empty());
        // Seven fields is neither version.
        assert!(
            identify("u::d:1122334455667788:1234567890abcdef1234567890abcdef:01:02").is_empty()
        );
    }

    #[test]
    fn surrounding_whitespace_is_ignored() {
        assert_eq!(
            identify("\t5f4dcc3b5aa765d61d8327deb882cf99 \r\n")[0].name,
            "MD5"
        );
    }

    #[test]
    fn empty_is_empty() {
        assert!(identify("").is_empty());
        assert!(identify("   ").is_empty());
    }
}
