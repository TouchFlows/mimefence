#!/usr/bin/env bash
# Check that a release can be signed and verified.
#
#   packaging/release/signed-release-check.sh vX.Y.Z
#
# Builds the packages, signs SHA256SUMS with an ephemeral key and verifies
# the signature and checksums. Needs gpg, go, dpkg-deb and GNU tar.
set -euo pipefail

tag=${1:?usage: signed-release-check.sh vX.Y.Z}
root=$(cd "$(dirname "$0")/../.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

"$root/packaging/release/build.sh" "$tag" "$work/dist" > "$work/build.log"

export GNUPGHOME="$work/gnupg"
mkdir -m 700 "$GNUPGHOME"
gpg --batch --pinentry-mode loopback --passphrase '' \
    --quick-gen-key "MIMEFence Test <test@example.com>" default default >/dev/null 2>&1

keyid=$(gpg --list-secret-keys --with-colons | awk -F: '/^sec:/ { print $5; exit }')
fingerprint=$(gpg --list-keys --with-colons "$keyid" | awk -F: '/^fpr:/ { print $10; exit }')
gpg --armor --export "$keyid" > "$work/test.pub"

MIMEFENCE_GPG_KEY="$keyid" "$root/packaging/release/sign-release.sh" "$work/dist"
MIMEFENCE_RELEASE_PUBLIC_KEY="$work/test.pub" \
MIMEFENCE_RELEASE_KEY_FINGERPRINT="$fingerprint" \
    "$root/packaging/release/verify-release.sh" "$work/dist"

echo "OK: release signature verifies"
