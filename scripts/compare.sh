#!/usr/bin/env bash
# Black-box comparison with the original hashid. Runs both binaries on the same
# inputs and shows the output. The two tools print in different formats, so this
# checks that the original also recognizes our top candidate, rather than doing
# a raw diff. Never reads the original's source or data files.
set -u

RS="${RS_BIN:-./target/release/hashid-rs}"
ORIG="${ORIG_BIN:-hashid}"

if ! command -v "$ORIG" >/dev/null 2>&1; then
    echo "original hashid not found, skipping comparison"
    exit 0
fi
if [ ! -x "$RS" ]; then
    echo "build the release binary first: cargo build --release"
    exit 1
fi

agree=0
total=0

# label  hash  our-top-type  keyword-the-original-should-also-list
run_case() {
    local label="$1" hash="$2" top="$3" keyword="$4"
    total=$((total + 1))
    local o r ours
    o="$("$ORIG" "$hash" 2>/dev/null)"
    r="$("$RS" "$hash" 2>/dev/null)"
    ours="$(printf '%s\n' "$r" | head -1 | sed 's/^ *//; s/ *\[.*//')"
    echo "=== $label ==="
    echo "-- hashid-rs"
    printf '%s\n' "$r" | head -3
    if [ "$ours" != "$top" ]; then
        echo "hashid-rs top type is '$ours', expected '$top'  [differs]"
    elif printf '%s\n' "$o" | grep -qi "$keyword"; then
        echo "original also lists: $keyword  [agree]"
        agree=$((agree + 1))
    else
        echo "original does not list: $keyword  [differs]"
    fi
    echo
}

run_case "MD5"    "5f4dcc3b5aa765d61d8327deb882cf99"                               "MD5"     "MD5"
run_case "SHA1"   "da39a3ee5e6b4b0d3255bfef95601890afd80709"                       "SHA1"    "SHA-1"
run_case "SHA256" "$(printf 'a%.0s' {1..64})"                                      "SHA-256" "SHA-256"
run_case "bcrypt" '$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy'   "bcrypt"  "bcrypt"
run_case "md5crypt" '$1$O3JMY.Tw$AdLnLjQ/5jXF9.MTp3gHv/' "md5crypt \$1\$, MD5 (Unix)" "MD5 Crypt"

echo "agreed on top type: $agree / $total"
echo
echo "Notes on intentional differences:"
echo "  - hashid-rs prints one line per candidate with the hashcat mode and the"
echo "    john format name, plus --json. The original prints a longer list."
echo "  - hashid-rs identifies JWT, which the original reports as unknown."
echo "  - the candidate tables are independent, so wording and extra entries differ."
