#!/usr/bin/env bash
# yeet-audit.sh — inventory every SSH key in the Bitwarden vault, report which
# ones the Bitwarden SSH agent cannot parse, and optionally repair them.
#
#   ./yeet-audit.sh            # read-only report (default)
#   ./yeet-audit.sh --fix      # repair what can be repaired, after backing up
#
# A single malformed sshKey.privateKey wedges the agent for every key, so this
# reports on all of them rather than stopping at the first failure.

set -uo pipefail

FIX=0
[ "${1:-}" = "--fix" ] && FIX=1

SELF_DIR=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=yeet-lib.sh
. "$SELF_DIR/yeet-lib.sh"

for c in bw jq ssh-keygen openssl; do
    command -v "$c" >/dev/null 2>&1 || { echo "Error: '$c' not found in PATH." >&2; exit 1; }
done

if ! bw status 2>/dev/null | grep -q '"status":"unlocked"'; then
    echo "Error: vault is locked or logged out. Run 'bw unlock' and export BW_SESSION." >&2
    exit 1
fi

WORK=$(mktemp -d "${TMPDIR:-/tmp}/yeet-audit.XXXXXX") || exit 1
chmod 700 "$WORK"
trap 'rm -rf "$WORK"' EXIT INT TERM

BACKUP="./yeet-backup-$(date +%Y%m%d-%H%M%S)"

echo "Syncing vault..."
bw sync >/dev/null 2>&1 || echo "Warning: sync failed; working from cache." >&2

bw list items 2>/dev/null | jq -c '.[] | select(.type == 5) | {id, name}' > "$WORK/items"

TOTAL=$(wc -l < "$WORK/items" | tr -d ' ')
if [ "$TOTAL" -eq 0 ]; then
    echo "No SSH key items (type 5) found in the vault."
    exit 0
fi

echo "Found $TOTAL SSH key item(s)."
echo

BAD=0
FIXED=0
UNFIXABLE=0

while IFS= read -r row; do
    id=$(printf '%s' "$row"   | jq -r '.id')
    name=$(printf '%s' "$row" | jq -r '.name')

    item="$WORK/item.json"
    bw get item "$id" > "$item" 2>/dev/null

    priv="$WORK/priv"; pub="$WORK/pub"
    # -j, not -r: jq -r appends a newline the stored value may not have had,
    # which would mask exactly the corruption we are hunting for.
    jq -j '.sshKey.privateKey // empty' "$item" > "$priv"
    jq -j '.sshKey.publicKey  // empty' "$item" > "$pub"
    chmod 600 "$priv" "$pub"

    # Branch on the return code, never on whether output appeared: warnings
    # from the underlying tools are not findings about the key.
    findings=$(yeet_validate_priv "$priv" "$pub" 2>/dev/null)
    if [ $? -eq 0 ]; then
        printf '  [ OK ]   %s\n' "$name"
        continue
    fi

    BAD=$((BAD + 1))
    printf '  [FAIL]   %s\n' "$name"
    printf '%s\n' "$findings" | LC_ALL=C tr -d '\r' | sed 's/^/           /' 

    if [ "$FIX" -eq 0 ]; then
        continue
    fi

    mkdir -p "$BACKUP" && chmod 700 "$BACKUP"
    safe=$(printf '%s' "$name" | tr -c 'A-Za-z0-9._-' '_')
    cp "$item" "$BACKUP/$safe.json"
    chmod 600 "$BACKUP/$safe.json"

    if ! yeet_canonicalize_priv "$priv" > "$WORK/fixed" 2>/dev/null; then
        printf '           -> cannot repair automatically (encrypted or corrupt beyond recovery)\n'
        UNFIXABLE=$((UNFIXABLE + 1))
        continue
    fi
    chmod 600 "$WORK/fixed"

    if ! yeet_validate_priv "$WORK/fixed" >/dev/null 2>&1; then
        printf '           -> repair did not produce a valid key; left untouched\n'
        UNFIXABLE=$((UNFIXABLE + 1))
        continue
    fi

    # Regenerate public key and fingerprint so all three fields agree.
    newpub=$(ssh-keygen -y -P "" -f "$WORK/fixed" 2>/dev/null)
    newfp=$(ssh-keygen -lf "$WORK/fixed" 2>/dev/null | awk '{print $2}')

    if jq --rawfile pk "$WORK/fixed" \
          --arg pub "$newpub" \
          --arg fp  "$newfp" \
          '.sshKey.privateKey = $pk
           | .sshKey.publicKey = ($pub + "\n")
           | .sshKey.keyFingerprint = $fp' "$item" \
       | bw encode | bw edit item "$id" >/dev/null 2>&1; then
        printf '           -> repaired (backup: %s/%s.json)\n' "$BACKUP" "$safe"
        FIXED=$((FIXED + 1))
    else
        printf '           -> bw edit failed; vault unchanged\n'
        UNFIXABLE=$((UNFIXABLE + 1))
    fi
done < "$WORK/items"

echo
echo "----------------------------------------"
printf 'Checked: %s   Failed: %s\n' "$TOTAL" "$BAD"
if [ "$FIX" -eq 1 ]; then
    printf 'Repaired: %s   Needs manual attention: %s\n' "$FIXED" "$UNFIXABLE"
    [ "$FIXED" -gt 0 ] && echo "Backups written to $BACKUP (contains private keys — delete when satisfied)."
    [ "$FIXED" -gt 0 ] && echo "Now run 'bw sync', then fully quit and relaunch the Bitwarden desktop app."
elif [ "$BAD" -gt 0 ]; then
    echo "Re-run with --fix to repair. Nothing has been modified."
fi

[ "$BAD" -eq 0 ]
