#!/usr/bin/env bash
# Write a CycloneDX 1.5 SBOM for the mimefence binary.
#
#   packaging/release/sbom.sh VERSION OUTPUT
#
# The output is deterministic: the timestamp comes from SOURCE_DATE_EPOCH (or
# the last commit date) and the components are sorted by name.
set -euo pipefail

version=${1:?usage: sbom.sh VERSION OUTPUT}
out=${2:?usage: sbom.sh VERSION OUTPUT}

root=$(cd "$(dirname "$0")/../.." && pwd)
check=$(cd "$(dirname "$0")" && pwd)/licence-check.sh
cd "$root"

json_string() {
    local s=$1
    s=${s//\\/\\\\}
    s=${s//\"/\\\"}
    printf '%s' "$s"
}

epoch=${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct)}
timestamp=$(date -u -d "@$epoch" +%Y-%m-%dT%H:%M:%SZ)
govers=$(go env GOVERSION | sed 's/^go//')
project_lic=$("$check" --id LICENSE)
main_ref="pkg:golang/github.com/TouchFlows/mimefence@$(json_string "$version")"

components=""
add_component() {
    [ -z "$components" ] || components+=","$'\n'
    components+=$1
}

add_component "    {
      \"type\": \"library\",
      \"bom-ref\": \"go-stdlib\",
      \"name\": \"Go standard library\",
      \"version\": \"$(json_string "$govers")\",
      \"licenses\": [ { \"license\": { \"id\": \"BSD-3-Clause\" } } ]
    }"

depends="\"go-stdlib\""
rows=$("$check" --modules)
while IFS=$'\t' read -r mod ver _licfile lic; do
    [ -n "$mod" ] || continue
    ref="pkg:golang/$(json_string "$mod")@$(json_string "$ver")"
    depends="$depends, \"$ref\""
    add_component "    {
      \"type\": \"library\",
      \"bom-ref\": \"$ref\",
      \"name\": \"$(json_string "$mod")\",
      \"version\": \"$(json_string "$ver")\",
      \"purl\": \"$ref\",
      \"licenses\": [ { \"license\": { \"id\": \"$(json_string "$lic")\" } } ]
    }"
done <<<"$rows"

rows=$("$check" --external)
while IFS=$'\t' read -r type name ver lic purl; do
    [ -n "$name" ] || continue
    ref=${purl:-"$name@$ver"}
    depends="$depends, \"$(json_string "$ref")\""
    purl_line=""
    if [ -n "$purl" ]; then
        purl_line="      \"purl\": \"$(json_string "$purl")\","$'\n'
    fi
    add_component "    {
      \"type\": \"$(json_string "$type")\",
      \"bom-ref\": \"$(json_string "$ref")\",
      \"name\": \"$(json_string "$name")\",
      \"version\": \"$(json_string "$ver")\",
${purl_line}      \"licenses\": [ { \"license\": { \"id\": \"$(json_string "$lic")\" } } ]
    }"
done <<<"$rows"

mkdir -p "$(dirname "$out")"
cat > "$out" <<EOF
{
  "bomFormat": "CycloneDX",
  "specVersion": "1.5",
  "version": 1,
  "metadata": {
    "timestamp": "$timestamp",
    "tools": {
      "components": [
        {
          "type": "application",
          "name": "mimefence-sbom",
          "version": "$(json_string "$version")"
        }
      ]
    },
    "component": {
      "type": "application",
      "bom-ref": "$main_ref",
      "name": "mimefence",
      "version": "$(json_string "$version")",
      "purl": "$main_ref",
      "licenses": [ { "license": { "id": "$(json_string "$project_lic")" } } ]
    }
  },
  "components": [
$components
  ],
  "dependencies": [
    {
      "ref": "$main_ref",
      "dependsOn": [ $depends ]
    }
  ]
}
EOF

echo "sbom: wrote $out"
