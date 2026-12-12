# hashid-rs

Identifies the likely type of a hash. Takes input as an argument, from a file, or on stdin, and ranks the candidate types with their hashcat mode and John the Ripper format names.

The pattern table is written from public format specs. Ambiguous lengths return every candidate, most common first.

* Covers MD4/MD5/NTLM/LM, SHA1, SHA2, SHA3, RIPEMD, Whirlpool, CRC32, MySQL
* Covers bcrypt, scrypt, argon2, sha512crypt/sha256crypt/md5crypt, Apache apr1, phpass
* Covers Django, Cisco, Kerberos, NetNTLMv1/v2, JWT
* Flags base64-looking strings as encoding, not a hash
* JSON output with `--json`

## Requirements

* [Rust](https://www.rust-lang.org/tools/install) (edition 2024)

## Build

```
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
  Haval-128                        [hashcat -] [john -]
  Tiger-128                        [hashcat -] [john -]
  Snefru-128                       [hashcat -] [john -]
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

JSON output:

```
$ hashid-rs --json da39a3ee5e6b4b0d3255bfef95601890afd80709
[
  {
    "hash": "da39a3ee5e6b4b0d3255bfef95601890afd80709",
    "candidates": [
      {
        "name": "SHA1",
        "hashcat": 100,
        "john": "raw-sha1"
      },
      ...
    ]
  }
]
```

## TODO

* More salted and structured application formats
* Confidence scoring beyond ordering
* Optional filtering by hashcat or john availability
