#!/usr/bin/env bash
# Sign the release checksum file.
#
#   packaging/release/sign-release.sh [output-dir]
#
# Signs dist/SHA256SUMS with an OpenPGP key and writes dist/SHA256SUMS.asc
# (an ASCII-armoured detached signature). The signing key is chosen from
# MIMEFENCE_GPG_KEY (a key id, fingerprint or user id); it defaults to the
# MIMEFence release key. The matching public key is published as KEYS.
set -euo pipefail

dir=${1:-dist}
root=$(cd "$(dirname "$0")/../.." && pwd)
if [ ! -f "$dir/SHA256SUMS" ]; then
    echo "sign-release: $dir/SHA256SUMS not found" >&2
    exit 2
fi

key=${MIMEFENCE_GPG_KEY:-mark.tamis@touchflows.com}
if ! gpg --batch --list-secret-keys "$key" >/dev/null 2>&1; then
    echo "sign-release: no secret key for $key" >&2
    exit 2
fi

gpg --batch --yes --local-user "$key" --armor --detach-sign \
    --output "$dir/SHA256SUMS.asc" "$dir/SHA256SUMS"

echo "signed: $dir/SHA256SUMS.asc"
