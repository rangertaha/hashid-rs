# hashid-rs

[![Build](https://github.com/rangertaha/hashid-rs/actions/workflows/release.yml/badge.svg)](https://github.com/rangertaha/hashid-rs/actions/workflows/release.yml)
[![Coverage](https://img.shields.io/endpoint?url=https://rangertaha.github.io/hashid-rs/coverage.json)](https://rangertaha.github.io/hashid-rs/)
[![Release](https://img.shields.io/github/v/release/rangertaha/hashid-rs)](https://github.com/rangertaha/hashid-rs/releases/latest)
[![crates.io](https://img.shields.io/crates/v/hashid-rs.svg)](https://crates.io/crates/hashid-rs)
[![Docs](https://img.shields.io/badge/docs-site-blue.svg)](https://rangertaha.github.io/hashid-rs/)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Rust 1.88+](https://img.shields.io/badge/rust-1.88%2B-orange.svg)](https://www.rust-lang.org)
[![Dependencies](https://deps.rs/repo/github/rangertaha/hashid-rs/status.svg)](https://deps.rs/repo/github/rangertaha/hashid-rs)
[![Downloads](https://img.shields.io/github/downloads/rangertaha/hashid-rs/total)](https://github.com/rangertaha/hashid-rs/releases)
[![Stars](https://img.shields.io/github/stars/rangertaha/hashid-rs)](https://github.com/rangertaha/hashid-rs/stargazers)

Identifies the likely type of a hash. Takes input as an argument, from a file, or on stdin, and ranks the candidate types with their hashcat mode and John the Ripper format names.

The pattern table is written from public format specs. Ambiguous lengths return every candidate, most common first.

* Covers MD4/MD5/NTLM/LM, SHA1, SHA2, SHA3, RIPEMD, Whirlpool, CRC32, MySQL
* Covers bcrypt, scrypt, argon2, sha512crypt/sha256crypt/md5crypt, Apache apr1, phpass
* Covers Django, Cisco, Kerberos, NetNTLMv1/v2, JWT
* Covers descrypt, LDAP, MSSQL, DCC2, Drupal 7, passlib and Atlassian PBKDF2, sha1crypt
* Covers MS Office, PDF, 7-Zip, RAR5, WinZip, KeePass, Bitcoin and Ethereum wallets, Ansible Vault, macOS and GRUB 2 PBKDF2, PostgreSQL SCRAM
* Flags base64-looking strings as encoding, not a hash
* Reads `md5sum`/`sha*sum`/`b2sum`/`cksum` output and identifies each digest
* JSON output with `--json`
* Only the candidates hashcat or john can crack with `--hashcat-only` and `--john-only`

![hashid-rs identifying an MD5 hash](docs/images/identify.png)

## Requirements

* [Rust](https://www.rust-lang.org/tools/install) 1.88 or newer (edition 2024)

## Installation

Download the `.deb`, `.rpm` or tarball for x86_64 or aarch64 from the
[Releases](https://github.com/rangertaha/hashid-rs/releases) page. All of them
hold a static binary, so they install on any distribution release.

```bash
sudo dpkg -i hashid-rs_0.1.0-1_amd64.deb      # or _arm64.deb
# or
sudo rpm -i hashid-rs-0.1.0-1.x86_64.rpm      # or .aarch64.rpm
```

From crates.io:

```bash
cargo install hashid-rs
```

From source:

```bash
git clone https://github.com/rangertaha/hashid-rs
cd hashid-rs
cargo build --release
```

## Usage

Pass a hash as an argument:

```
$ hashid-rs 5f4dcc3b5aa765d61d8327deb882cf99
  MD5                              [hashcat 0] [john raw-md5]
  NTLM                             [hashcat 1000] [john nt]
  MD4                              [hashcat 900] [john raw-md4]
  LM                               [hashcat 3000] [john lm]
  MD2                              [hashcat -] [john md2]
  RIPEMD-128                       [hashcat -] [john ripemd-128]
  Haval-128                        [hashcat -] [john haval-128-4]
  Tiger-128                        [hashcat -] [john -]
  Snefru-128                       [hashcat -] [john snefru-128]
  double MD5                       [hashcat 2600] [john -]
```

Structured formats resolve to a single type:

```
$ hashid-rs '$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy'
  bcrypt                           [hashcat 3200] [john bcrypt]
```

Read one hash per line from a file or stdin:

```
$ hashid-rs --file hashes.txt
$ cat hashes.txt | hashid-rs
```

List only the candidates hashcat has a mode for with `--hashcat-only`, or
john has a format for with `--john-only`. With both, a candidate needs both:

```
$ hashid-rs --hashcat-only 5f4dcc3b5aa765d61d8327deb882cf99
  MD5                              [hashcat 0] [john raw-md5]
  NTLM                             [hashcat 1000] [john nt]
  MD4                              [hashcat 900] [john raw-md4]
  LM                               [hashcat 3000] [john lm]
  double MD5                       [hashcat 2600] [john -]
```

### Checking files from md5sum/cksum

Output from `md5sum`, `sha1sum`, `sha256sum` and the other `sha*sum` tools,
`b2sum` and `cksum` can be piped in as it is. In the GNU form
(`<hex>  <file>`, `<hex> *<file>`) and the tagged form of `--tag` and
`cksum -a` (`<ALG> (<file>) = <hex>`), the digest is identified, and each
report is headed by the digest and the file name:

```
$ sha1sum notes.txt 'my file.txt' | hashid-rs
[1] f572d396fae9206628714fb2ce00f72e94f2258f (notes.txt)
  SHA1                             [hashcat 100] [john raw-sha1]
  RIPEMD-160                       [hashcat 6000] [john ripemd-160]
  Tiger-160                        [hashcat -] [john -]
  Haval-160                        [hashcat -] [john -]
  MySQL 4.1+ (double SHA1)         [hashcat 300] [john mysql-sha1]
  double SHA1                      [hashcat 4500] [john -]

[2] 9591818c07e900db7e1e0bc4b884c945e6a61b24 (my file.txt)
  SHA1                             [hashcat 100] [john raw-sha1]
  ...
```

In the tagged form the tool names the algorithm. When the digest has that
algorithm's length, its candidate comes first, marked with the tag, and the
other candidates for the length follow:

```
$ echo Debian | cksum -a sha384 | hashid-rs
  SHA-384                          [hashcat 10800] [john raw-sha384] (tag SHA384)
  SHA3-384                         [hashcat 17500] [john -]
  Keccak-384                       [hashcat 17900] [john -]
```

With `--json`, such a report also has `"file"` (the file name, with escapes
such as `\n` undone) and, for the tagged form, `"tag"`; `"hash"` is the
digest. A line that is a hash on its own (`user:hash`, NetNTLM and so on) is
identified as it is, and so is a hash given as an argument. A file name's
trailing whitespace is not kept, since lines are read trimmed.

The longest line read is 65536 bytes. A longer line is reported on stderr and
skipped, and the rest of the input is still read.

JSON output:

![hashid-rs JSON output](docs/images/json.png)

Data goes to stdout and errors to stderr, so output is safe to pipe. Colors in
help follow `NO_COLOR`.

## Compared with the original

This is a clean-room reimplementation. It was written from public format specs,
not from the original [hashID](https://github.com/psypanda/hashID) source. The
comparison script runs both binaries on the same input as a black box:

```bash
make compare
```

On the cases in `scripts/compare.sh`, the original also recognizes the top type
hashid-rs reports for MD5, SHA1, SHA256, bcrypt and md5crypt (5 of 5).

Differences are intentional:

* hashid-rs prints one line per candidate with the hashcat mode and the john format name, plus `--json`. The original prints a longer list in its own format.
* hashid-rs identifies JWT, which the original reports as unknown.
* The candidate tables are independent, so wording and extra entries differ.

Side by side on the same SHA1 input:

| hashid-rs | hashid (original) |
|---|---|
| ![hashid-rs](docs/images/rs-sha1.png) | ![original hashid](docs/images/orig-sha1.png) |

## Documentation

The docs site at https://rangertaha.github.io/hashid-rs/ goes live once the
repository is public and Pages publishes. See also
[CONTRIBUTING.md](CONTRIBUTING.md) and the [CHANGELOG](CHANGELOG.md).

## TODO

* Confidence scoring beyond ordering
