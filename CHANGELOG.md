# Changelog

All notable changes to this project are kept here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-12-12

### Added

- Identify a hash from a command-line argument, a file, or stdin.
- Ranked candidate types with hashcat mode and John the Ripper format names.
- Patterns for the common families: MD4/MD5/NTLM/LM, SHA1, SHA2, SHA3, RIPEMD, Whirlpool, CRC32, MySQL.
- Prefixed formats: bcrypt, scrypt, argon2, sha512crypt/sha256crypt/md5crypt, Apache apr1, phpass, Django, Cisco, Kerberos, NetNTLMv1/v2, JWT.
- Base64-looking strings flagged as encoding, not a hash.
- JSON output with --json.
- Man page and bash, zsh and fish completions in the .deb, .rpm and release tarballs.

### Fixed

- No longer panics when stdout is closed early, e.g. when piped into `head`.
- `--file` no longer stops silently at the first line that is not valid UTF-8, and stdin no longer rejects the whole input for one such line.
- `--file` on a path that cannot be read (such as a directory) is now an error instead of empty output.
- Passing a hash argument together with `--file` is now a usage error; the file used to be ignored without a warning.
- MySQL 4.1+ hashes with a leading `*` are recognized in lowercase hex too.
- NetNTLMv1/v2 now require the response and challenge fields to be hex of the right length; any six colon-separated fields, such as an IPv6 address, used to match NetNTLMv2.
- Kerberos TGS-REP, AS-REP and pre-auth hashes with AES etypes 17/18 now report hashcat modes 19600/19700, 32100/32200 and 19800/19900 (john `krb5pa-sha1` for pre-auth) instead of the RC4 etype 23 modes.
- Django PBKDF2-SHA1 no longer reports hashcat 12001 (Atlassian) and Django bcrypt-SHA256 no longer reports hashcat 3200; john `django` is only listed for PBKDF2-SHA256, the one scheme that format takes.
- Cisco IOS type 8 and type 9 now name the john formats `pbkdf2-hmac-sha256` and `scrypt`; `cisco-ios` is not a john format.
- SHA3-256 no longer names john `raw-keccak-256`, which is Keccak-256; that name moved to Keccak-256, and SHA3-512/Keccak-512 now name `raw-sha3`/`raw-keccak`.
- bcrypt now requires the exact `$2?$NN$` + 53 character shape; longer or malformed strings with a bcrypt prefix used to match.
- Hex strings of a length no listed hash uses are no longer reported as Base64 encoding.
- `cargo install` no longer writes the man page and completions into the crate source directory; they are generated from the built binary at packaging time instead of by a build script.

[Unreleased]: https://github.com/rangertaha/hashid-rs/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/rangertaha/hashid-rs/releases/tag/v0.1.0
