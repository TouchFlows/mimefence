#!/usr/bin/env bash
# Check that the release packages are reproducible.
#
#   packaging/release/reproducible-check.sh vX.Y.Z
#
# Builds the packages twice: once from this tree and once from a copy at a
# different path with new file times and a different time zone. Both builds
# must write the same SHA256SUMS. Needs the same tools as build.sh.
set -euo pipefail

tag=${1:?usage: reproducible-check.sh vX.Y.Z}
root=$(cd "$(dirname "$0")/../.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

cp -a "$root/." "$work/repo/"
rm -rf "$work/repo/dist"
find "$work/repo" -exec touch -h {} +

"$root/packaging/release/build.sh" "$tag" "$work/first" > "$work/first.log"
(cd "$work/repo" && TZ=Pacific/Auckland packaging/release/build.sh "$tag" "$work/second" > "$work/second.log")

if ! diff -u "$work/first/SHA256SUMS" "$work/second/SHA256SUMS"; then
    echo "reproducible-check: FAILED, the two builds differ" >&2
    exit 1
fi
echo "OK: the two builds have the same SHA256SUMS"
