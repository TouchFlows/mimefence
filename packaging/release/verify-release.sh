#!/usr/bin/env bash
# Verify a signed release.
#
#   packaging/release/verify-release.sh [output-dir]
#
# Imports the committed MIMEFence public key (KEYS by default, or the file
# named by MIMEFENCE_RELEASE_PUBLIC_KEY), checks that its fingerprint matches
# MIMEFENCE_RELEASE_KEY_FINGERPRINT, verifies SHA256SUMS.asc, and then runs
# sha256sum -c on SHA256SUMS. Needs gpg and sha256sum.
set -euo pipefail

dir=${1:-dist}
root=$(cd "$(dirname "$0")/../.." && pwd)
pub=${MIMEFENCE_RELEASE_PUBLIC_KEY:-$root/KEYS}
expected=${MIMEFENCE_RELEASE_KEY_FINGERPRINT:-7DDA4726E566D58BAED77CB656548D6CE1F3E2CC}

if [ ! -f "$dir/SHA256SUMS" ]; then
    echo "verify-release: $dir/SHA256SUMS not found" >&2
    exit 2
fi
if [ ! -f "$dir/SHA256SUMS.asc" ]; then
    echo "verify-release: $dir/SHA256SUMS.asc not found" >&2
    exit 2
fi
if [ ! -f "$pub" ]; then
    echo "verify-release: public key $pub not found" >&2
    exit 2
fi

keyring=$(mktemp -d)
trap 'rm -rf "$keyring"' EXIT
chmod 700 "$keyring"

gpg --batch --homedir "$keyring" --import "$pub" >/dev/null 2>&1

actual=$(gpg --batch --homedir "$keyring" --list-keys --with-colons 2>/dev/null \
    | awk -F: '/^fpr:/ { print $10; exit }')
if [ -z "$actual" ]; then
    echo "verify-release: no key imported from $pub" >&2
    exit 2
fi
if [ "$actual" != "$expected" ]; then
    echo "verify-release: key fingerprint $actual does not match $expected" >&2
    exit 1
fi

gpg --batch --homedir "$keyring" --verify "$dir/SHA256SUMS.asc" "$dir/SHA256SUMS"
(cd "$dir" && sha256sum -c SHA256SUMS)

echo "OK: release signature and checksums verified"
