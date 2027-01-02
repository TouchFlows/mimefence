#!/usr/bin/env bash
# Check that the project, the Go standard library and every Go module that
# ends up in the mimefence binary use an allowed licence.
#
#   packaging/release/licence-check.sh             check all licences
#   packaging/release/licence-check.sh --id FILE   print one SPDX id
#   packaging/release/licence-check.sh --modules   list module licences
#   packaging/release/licence-check.sh --external  list external components
#
# --modules prints one tab-separated line per Go module:
#   MODULE  VERSION  LICENCE_FILE  LICENCE_ID
# --external prints the rows of external-components.tsv.
set -euo pipefail

allowed="Apache-2.0 MIT BSD-2-Clause BSD-3-Clause ISC 0BSD"
scriptdir=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$scriptdir/../.." && pwd)

detect() {
    local file=$1
    if grep -qi "Apache License" "$file" && grep -qi "Version 2.0" "$file"; then
        echo "Apache-2.0"
    elif grep -qi "GNU AFFERO GENERAL PUBLIC LICENSE" "$file"; then
        echo "AGPL-3.0"
    elif grep -qi "GNU LESSER GENERAL PUBLIC LICENSE" "$file"; then
        echo "LGPL"
    elif grep -qi "GNU GENERAL PUBLIC LICENSE" "$file"; then
        echo "GPL"
    elif grep -qi "Mozilla Public License" "$file"; then
        echo "MPL-2.0"
    elif grep -qi "Permission is hereby granted, free of charge" "$file"; then
        echo "MIT"
    elif grep -qi "Redistribution and use in source and binary forms" "$file"; then
        if grep -qi "Neither the name" "$file"; then
            echo "BSD-3-Clause"
        else
            echo "BSD-2-Clause"
        fi
    elif grep -qi "Permission to use, copy, modify, and/or distribute" "$file"; then
        if grep -qi "provided that the above copyright notice" "$file"; then
            echo "ISC"
        else
            echo "0BSD"
        fi
    elif grep -qiE '^license: *"?apache-2\.0"? *$' "$file"; then
        # Model card front matter, for example HuggingFace README.md.
        echo "Apache-2.0"
    else
        echo "unknown"
    fi
}

find_license() {
    local dir=$1 f
    for f in LICENSE LICENSE.txt LICENSE.md LICENSE-MIT COPYING COPYING.txt; do
        if [ -f "$dir/$f" ]; then
            echo "$dir/$f"
            return 0
        fi
    done
    return 1
}

module_rows() {
    go list -deps -f '{{with .Module}}{{if not .Main}}{{.Path}} {{.Version}} {{if .Replace}}{{.Replace.Dir}}{{else}}{{.Dir}}{{end}}{{end}}{{end}}' ./cmd/mimefence |
        sort -u | while read -r mod ver dir; do
            lic=$(find_license "$dir") || {
                echo "licence-check: $mod $ver: no licence file in $dir" >&2
                return 1
            }
            printf '%s\t%s\t%s\t%s\n' "$mod" "$ver" "$lic" "$(detect "$lic")"
        done
}

external_rows() {
    local type name version lic purl
    while IFS=$'\t' read -r type name version lic purl; do
        case "$type" in ""|'#'*) continue ;; esac
        if [ -z "$name" ] || [ -z "$version" ] || [ -z "$lic" ]; then
            echo "licence-check: bad row in external-components.tsv: $type $name $version $lic" >&2
            return 1
        fi
        printf '%s\t%s\t%s\t%s\t%s\n' "$type" "$name" "$version" "$lic" "$purl"
    done < "$scriptdir/external-components.tsv"
}

if [ "${1:-}" = "--id" ]; then
    [ -f "${2:?usage: licence-check.sh --id LICENSE_FILE}" ] || exit 2
    detect "$2"
    exit 0
fi

cd "$root"

if [ "${1:-}" = "--modules" ]; then
    module_rows
    exit 0
fi

if [ "${1:-}" = "--external" ]; then
    external_rows
    exit 0
fi

fail=0
check() {
    local name=$1 id=$2
    printf '%-42s %s\n' "$name" "$id"
    case " $allowed " in
        *" $id "*) ;;
        *)
            echo "licence-check: $name: licence $id is not allowed" >&2
            fail=1
            ;;
    esac
}

lic=$(find_license .) || {
    echo "licence-check: no LICENSE file in $root" >&2
    exit 1
}
check "github.com/TouchFlows/mimefence" "$(detect "$lic")"
check "Go standard library" "$(detect "$(go env GOROOT)/LICENSE")"

rows=$(module_rows)
while IFS=$'\t' read -r mod ver _licfile id; do
    [ -n "$mod" ] || continue
    check "$mod $ver" "$id"
done <<<"$rows"

rows=$(external_rows)
while IFS=$'\t' read -r _type name version id _purl; do
    [ -n "$name" ] || continue
    check "$name $version" "$id"
done <<<"$rows"

if [ "$fail" -ne 0 ]; then
    echo "licence-check: FAILED" >&2
    exit 1
fi
echo "OK: all licences are allowed"
