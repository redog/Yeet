#!/usr/bin/env bash
# yeet-lib.sh — shared SSH key validation for Yeet
#
# Source from yeet.sh and yeet-audit.sh. No side effects on source.
# Portable to macOS bash 3.2 / BSD userland.
#
# Convention: yeet_validate_priv writes findings to STDOUT, one "FAIL: ..." line
# each, and signals pass/fail through its RETURN CODE. Callers must branch on the
# return code, never on whether output was produced — stray warnings from tr,
# grep or ssh-keygen are not findings.

YEET_OPENSSH_HDR='-----BEGIN OPENSSH PRIVATE KEY-----'

# Read the cipher name from an openssh-key-v1 blob.
# Layout: 15-byte magic "openssh-key-v1\0", uint32 length, ciphername.
# Prints the cipher name ("none" when unencrypted), or nothing if not parseable.
# Uses od+awk rather than tr: BSD tr aborts with "Illegal byte sequence" on
# binary input under a UTF-8 locale.
yeet_privkey_cipher() {
    LC_ALL=C sed -e '1d' -e '$d' "$1" 2>/dev/null | LC_ALL=C tr -d '\r\n' \
        | openssl base64 -d -A 2>/dev/null \
        | od -An -v -tu1 -N 64 2>/dev/null \
        | awk '{ for (i = 1; i <= NF; i++) b[++n] = $i }
               END {
                   if (n < 20) exit
                   len = b[16]*16777216 + b[17]*65536 + b[18]*256 + b[19]
                   if (len < 1 || len > 32 || n < 19 + len) exit
                   s = ""
                   for (i = 20; i < 20 + len; i++) s = s sprintf("%c", b[i])
                   print s
               }'
}

# True if the file's last byte is a newline.
yeet_has_trailing_nl() {
    [ -s "$1" ] || return 1
    [ "$(tail -c 1 "$1" | od -An -c | LC_ALL=C tr -d ' \t')" = '\n' ]
}

# Emit the canonical, vault-safe form of a private key file to stdout.
# On success: OpenSSH format, LF endings, exactly one trailing newline.
# Returns 2 if the key is encrypted or otherwise unreadable.
yeet_canonicalize_priv() {
    local src="$1" tmp rc
    tmp=$(mktemp "${TMPDIR:-/tmp}/yeet.XXXXXX") || return 1
    chmod 600 "$tmp"
    LC_ALL=C tr -d '\r' < "$src" > "$tmp"
    # ssh-keygen cannot read a PEM whose footer lacks a trailing newline, so
    # restore it first — otherwise common corruption looks unrepairable.
    yeet_has_trailing_nl "$tmp" || printf '\n' >> "$tmp"
    # -p rewrites in current OpenSSH format regardless of input format.
    # -P "" supplies the old passphrase non-interactively, so encrypted keys
    # fail fast instead of blocking on a prompt inside a script.
    if ! ssh-keygen -p -f "$tmp" -N "" -P "" >/dev/null 2>&1; then
        rm -f "$tmp"
        return 2
    fi
    cat "$tmp"
    rc=$?
    rm -f "$tmp"
    return $rc
}

# Validate a private key file for storage in the Bitwarden vault.
# Usage: yeet_validate_priv <privkey_file> [pubkey_file]
# Findings go to stdout as "FAIL: ..." lines. Returns 0 only if all checks pass.
yeet_validate_priv() {
    local f="$1" pub="${2:-}" errs=0 header cipher derived stored

    if [ ! -s "$f" ]; then
        echo "FAIL: empty or missing private key"
        return 1
    fi

    header=$(head -1 "$f" | LC_ALL=C tr -d '\r')
    if [ "$header" != "$YEET_OPENSSH_HDR" ]; then
        echo "FAIL: not OpenSSH format (header: ${header:-<empty>})"
        errs=1
    fi

    if LC_ALL=C grep -q $'\r' "$f" 2>/dev/null; then
        echo "FAIL: contains CR bytes (CRLF line endings)"
        errs=1
    fi

    yeet_has_trailing_nl "$f" || { echo "FAIL: missing trailing newline"; errs=1; }

    # The agent cannot prompt for a key passphrase, so an encrypted key is
    # unusable once stored — the vault is the thing protecting it.
    if [ "$header" = "$YEET_OPENSSH_HDR" ]; then
        cipher=$(yeet_privkey_cipher "$f")
        if [ -n "$cipher" ] && [ "$cipher" != "none" ]; then
            echo "FAIL: passphrase-encrypted (cipher: $cipher)"
            errs=1
        fi
    fi

    if ! derived=$(ssh-keygen -y -P "" -f "$f" 2>&1); then
        # ssh-keygen error text can carry a CR that mangles caller formatting.
        echo "FAIL: unparseable by ssh-keygen ($(printf '%s' "${derived%%$'\n'*}" | LC_ALL=C tr -d '\r'))"
        return 1
    fi

    # Compare type + blob only; the comment field is free-form and irrelevant.
    if [ -n "$pub" ] && [ -s "$pub" ]; then
        stored=$(head -1 "$pub" | LC_ALL=C tr -d '\r' | awk '{print $1" "$2}')
        if [ "$(printf '%s' "$derived" | head -1 | awk '{print $1" "$2}')" != "$stored" ]; then
            echo "FAIL: stored public key does not match the private key"
            errs=1
        fi
    fi

    return $errs
}

# Gate an upload. Takes key material as strings (as the scripts hold it just
# before handing it to jq/bw) and refuses anything the agent cannot parse.
# Usage: yeet_guard_upload "$private_key" "$public_key"
yeet_guard_upload() {
    local priv_s="$1" pub_s="${2:-}" d out rc
    d=$(mktemp -d "${TMPDIR:-/tmp}/yeet-guard.XXXXXX") || return 1
    chmod 700 "$d"
    printf '%s' "$priv_s" > "$d/priv"
    printf '%s' "$pub_s"  > "$d/pub"
    chmod 600 "$d/priv" "$d/pub"
    out=$(yeet_validate_priv "$d/priv" "$d/pub" 2>/dev/null)
    rc=$?
    rm -rf "$d"
    if [ $rc -ne 0 ]; then
        printf '%s\n' "$out" >&2
        echo "Refusing to upload: this key would wedge the Bitwarden SSH agent." >&2
    fi
    return $rc
}
