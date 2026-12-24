# Changelog

All notable changes to this project are kept here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.1] - 2026-12-24

First release with packages. 0.1.0 was tagged, but its packages were never built. The features are
listed under 0.1.0 in the [changelog](https://github.com/rangertaha/hashid-rs/blob/main/CHANGELOG.md).

### Changed

- `make` without a target lists the targets.

## [0.1.0] - 2026-12-15

### Added

- Identify a hash from a command-line argument, a file, or stdin.
- Ranked candidate types with hashcat mode and John the Ripper format names.
- Patterns for the common families: MD4/MD5/NTLM/LM, SHA1, SHA2, SHA3, RIPEMD, Whirlpool, CRC32, MySQL.
- Prefixed formats: bcrypt, scrypt, argon2, sha512crypt/sha256crypt/md5crypt, Apache apr1, phpass, Django, Cisco, Kerberos, NetNTLMv1/v2, JWT.
- Base64-looking strings flagged as encoding, not a hash.
- JSON output with --json.
- Output of `md5sum`, `sha1sum`, `sha256sum` and the other `sha*sum` tools, `b2sum` and `cksum` piped in or read with `--file` is identified by its digest: the GNU form (`<hex>  <file>`, `<hex> *<file>`) and the tagged form of `--tag` and `cksum -a` (`<ALG> (<file>) = <hex>`, including `BLAKE2b-<bits>`, `SHA3-*` and `SM3`), with escaped file names. The candidate a tag names comes first, marked with the tag, when the digest has its length. JSON reports for such lines add `file` and, for the tagged form, `tag`. Lines that are hashes on their own and hash arguments are identified as before.
- .deb, .rpm and tarballs for x86_64 and aarch64, all with a static musl
  binary, a man page and bash, zsh and fish completions.
- --hashcat-only and --john-only list only the candidates hashcat has a mode
  for or john has a format for.
- MS Office 2007/2010/2013, PDF (each security handler revision), 7-Zip,
  RAR5, WinZip AES, KeePass, Bitcoin/Litecoin and Ethereum wallets, Ansible
  Vault, macOS 10.8+ and GRUB 2 PBKDF2-SHA512 and PostgreSQL SCRAM-SHA-256,
  each with its hashcat mode and john format.

### Fixed

- No longer panics when stdout is closed early, e.g. when piped into `head`.
- `--file` no longer stops silently at the first line that is not valid UTF-8, and stdin no longer rejects the whole input for one such line.
- `--file` on a path that cannot be read (such as a directory) is now an error instead of empty output.
- `--file` accepts paths that are not valid UTF-8; they used to be rejected as a usage error.
- `--file` and stdin input is identified and written line by line; every report used to be held in memory until the end, about 1.5 GB for a million hashes.
- Lines from `--file` and stdin are capped at 65536 bytes; a longer line is reported on stderr and skipped. Input with no line breaks, such as `/dev/zero`, used to grow memory without limit.
- Passing a hash argument together with `--file` is now a usage error; the file used to be ignored without a warning.
- MySQL 4.1+ hashes with a leading `*` are recognized in lowercase hex too.
- MySQL 4.1+ hashes with a leading `*` no longer name hashcat 300, which takes the hash without the `*`; the bare 40-digit form still lists it.
- NetNTLMv1/v2 now require the response and challenge fields to be hex of the right length; any six colon-separated fields, such as an IPv6 address, used to match NetNTLMv2.
- NetNTLMv1 responses with an empty LM field, which hashcat 5500 and john `netntlm` load, are recognized; they used to give no match.
- Kerberos TGS-REP, AS-REP and pre-auth hashes with AES etypes 17/18 now report hashcat modes 19600/19700, 32100/32200 and 19800/19900 (john `krb5pa-sha1` for pre-auth) instead of the RC4 etype 23 modes.
- Kerberos hashes in john's own forms, AS-REP without a user name and AES pre-auth with a salt field, no longer name hashcat 18200 or 19800/19900, which do not load them.
- Django PBKDF2-SHA1 no longer reports hashcat 12001 (Atlassian) and Django bcrypt-SHA256 no longer reports hashcat 3200; john `django` is only listed for PBKDF2-SHA256, the one scheme that format takes.
- Cisco IOS type 8 and type 9 now name the john formats `pbkdf2-hmac-sha256` and `scrypt`; `cisco-ios` is not a john format.
- SHA3-256 no longer names john `raw-keccak-256`, which is Keccak-256; that name moved to Keccak-256, and SHA3-512/Keccak-512 now name `raw-sha3`/`raw-keccak`.
- bcrypt now requires the exact `$2?$NN$` + 53 character shape; longer or malformed strings with a bcrypt prefix used to match.
- bcrypt with the original `$2$` prefix no longer names hashcat 3200 or john `bcrypt`; neither loads it.
- Hex strings of a length no listed hash uses are no longer reported as Base64 encoding.
- 48-character hex hashes now match Tiger-192 (john `tiger`), Haval-192 and macOS v10.4-v10.6 salted SHA1 (hashcat 122, john `xsha`).
- 80-character hex hashes now match RIPEMD-320 (hashcat 33600); they used to give no match.
- 64-character hex hashes also list Haval-256 (john `haval-256-3`), like the other Haval sizes.
- 64-character hex hashes also list Streebog-256 (hashcat 11700) and SM3 (31100), and 128-character hex Streebog-512 (11800); these hashes used to get only wrong candidates.
- Plain words such as `password` and strings with `=` before the end are no longer flagged as Base64 encoding; the check now wants trailing-only padding and mixed-case letters.
- A UTF-8 byte order mark at the start of `--file` or stdin input no longer makes the first hash fail to match.
- A hash argument is trimmed of surrounding whitespace in the output, as file and stdin lines already were.
- Run with no hash and no `--file` from a terminal, hashid-rs now reads hashes typed on stdin (ending with Ctrl-D) and says so on stderr; it used to exit without output. Each typed hash is identified as soon as its line is entered, numbered like several inputs.
- BLAKE2 hashes with the `$BLAKE2$` tag, the form hashcat modes 600/31000 and john `raw-blake2` take, are recognized as BLAKE2b-512, or BLAKE2s-256 and BLAKE2b-256.
- Untagged 128-digit hex no longer names hashcat 600 for BLAKE2b-512; hashcat only loads it with the `$BLAKE2$` tag.
- yescrypt (`$y$`, the default shadow hash on current Linux distributions) and scrypt in `$7$` crypt format are recognized; both used to give no match.
- descrypt, LDAP `{SHA}`/`{SSHA}`/`{SSHA256}`/`{SSHA512}`/`{MD5}`, MSSQL 2000/2005/2012, Domain Cached Credentials 2 (`$DCC2$`), Drupal 7 (`$S$`), sha1crypt (`$sha1$`), passlib PBKDF2 (`$pbkdf2-sha256$`, `$pbkdf2-sha512$`, `$pbkdf2$`) and Atlassian `{PKCS5S2}` are recognized with their hashcat modes and john formats; they used to give no match.
- scrypt in hashcat's `SCRYPT:` form no longer names john `scrypt`, and passlib's `$scrypt$` form no longer names hashcat 8900 or john `scrypt`; neither tool reads those forms.
- Argon2id no longer names john `argon2`, which only takes Argon2d and Argon2i.
- Snefru-128 and Snefru-256 name the john formats `snefru-128` and `snefru-256`.
- Haval-128 names the john format `haval-128-4`, which loads bare 32-digit hex.
- CRC32 in hashcat's `checksum:seed` form (mode 11500, shared with CRC32C and MurmurHash) is recognized; it used to give no match.
- hashcat's 16-digit `checksum:seed` and `ciphertext:plaintext` pairs (CRC64Jones 28000, MurmurHash64A 34200, DES 14000, 3DES 14100) are recognized, and Skip32 (14900) is listed with the 8-digit form; they used to give no match.
- A bare 8-digit hex CRC32 no longer names hashcat 11500, which only loads the `checksum:seed` form.
- Flask session cookies (JSON payload, timestamp, signature) are reported as such instead of as a JWT, with hashcat 29100 when the signature is the default HMAC-SHA1 one that mode loads.
- JWTs signed with RSA or ECDSA (RS256, ES256 and the like) no longer name hashcat 16500, which only loads HMAC-signed tokens (HS256/384/512) with a signature of the matching length.
- HMAC-signed JWTs name the john format that loads them as they are: `hmac-sha256`, `hmac-sha384` or `hmac-sha512`.
- `cargo install` no longer writes the man page and completions into the crate source directory; they are generated from the built binary at packaging time instead of by a build script.
- --help and --version exit 1 with an error when stdout can't be written;
  they used to exit 0 with nothing written.
- A 65536-byte line with a CRLF ending is read; the `\r` was counted toward
  the line limit and the line was skipped as too long.
- Bare 40-digit hex no longer names john `mysql-sha1` for MySQL 4.1+; that
  format only loads the hash with its leading `*`.
- 16-digit hex no longer names john `lm` for LM half; john's lm format
  doesn't load 16 bare digits.
- Kerberos AS-REP and pre-auth hashes with AES etypes 17/18 in hashcat's form
  no longer name john `krb5asrep` or `krb5pa-sha1`, which don't load them.
- Django PBKDF2-SHA256 no longer names john `django`, which only loads the
  hash with `$django$*1*` in front.

[Unreleased]: https://github.com/rangertaha/hashid-rs/compare/v0.1.1...HEAD
[0.1.1]: https://github.com/rangertaha/hashid-rs/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/rangertaha/hashid-rs/releases/tag/v0.1.0
