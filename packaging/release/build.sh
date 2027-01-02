#!/usr/bin/env bash
# Build the release archives, Debian packages and checksums.
#
#   packaging/release/build.sh v0.1.0 [output-dir]
#
# Needs Go, dpkg-deb and GNU tar. The binaries are built without CGO, so they
# do not include the optional ONNX classifier. The script checks the licences
# of the project and its Go modules and writes a CycloneDX SBOM. The same
# commit, version and toolchain give the same package files.
set -euo pipefail

tag=${1:?usage: build.sh vX.Y.Z [output-dir]}
if [[ ! $tag =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$ ]]; then
    echo "build.sh: bad version $tag, expected vX.Y.Z or vX.Y.Z-suffix" >&2
    exit 2
fi
version=${tag#v}
# Debian sorts 0.1.0~rc1 before 0.1.0.
deb_version=${version/-/\~}

root=$(cd "$(dirname "$0")/../.." && pwd)
out=${2:-$root/dist}
mkdir -p "$out"
out=$(cd "$out" && pwd)
cd "$root"

if [ -n "$(ls -A "$out")" ]; then
    echo "build.sh: $out is not empty" >&2
    exit 2
fi

commit=$(git rev-parse --short=12 HEAD)
SOURCE_DATE_EPOCH=$(git log -1 --format=%ct)
export SOURCE_DATE_EPOCH
date=$(date -u -d "@$SOURCE_DATE_EPOCH" +%Y-%m-%dT%H:%M:%SZ)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
umask 022

packaging/release/licence-check.sh
sbom=mimefence_${version}.cdx.json
packaging/release/sbom.sh "$version" "$work/$sbom"

# The binary contains the Go runtime and golang.org/x/text, whose licences
# require their notices to travel with it.
{
    echo "MIMEFence is licensed under Apache-2.0. The binary also contains:"
    printf '\n== The Go standard library and runtime ==\n\n'
    cat "$(go env GOROOT)/LICENSE"
    packaging/release/licence-check.sh --modules |
        while IFS=$'\t' read -r mod ver licfile _; do
            printf '\n== %s %s ==\n\n' "$mod" "$ver"
            cat "$licfile"
        done
} > "$work/THIRD_PARTY_LICENSES"

for arch in amd64 arm64; do
    name=mimefence_${version}_linux_${arch}
    dir=$work/$name
    mkdir -p "$dir"
    # buildvcs=false keeps the binary independent of the git state; the
    # version, commit and date come from the ldflags above.
    CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -trimpath -buildvcs=false \
        -ldflags "-s -w -X main.buildVersion=$version -X main.buildCommit=$commit -X main.buildDate=$date" \
        -o "$dir/mimefence" ./cmd/mimefence

    # Archive: binary, config, docs and the packaging files for a manual install.
    cp LICENSE README.md SECURITY.md "$work/THIRD_PARTY_LICENSES" "$work/$sbom" "$dir/"
    mkdir -p "$dir/configs" "$dir/docs" "$dir/packaging"
    cp packaging/release/mimefence.json "$dir/configs/"
    cp docs/milter.md docs/scan.md docs/report.md docs/features.md docs/user-guide.md \
        docs/architecture.md docs/threat-model.md docs/model-provenance.md docs/benchmark-method.md "$dir/docs/"
    cp -r packaging/systemd packaging/logrotate packaging/postfix packaging/dovecot packaging/grafana packaging/prometheus "$dir/packaging/"
    find "$dir" -name .gitkeep -delete
    tar --sort=name --owner=0 --group=0 --numeric-owner --mtime="@$SOURCE_DATE_EPOCH" \
        -C "$work" -cf - "$name" | gzip -n > "$out/$name.tar.gz"

    # Debian package.
    deb=$work/deb-$arch
    doc=$deb/usr/share/doc/mimefence
    install -D -m 0755 "$dir/mimefence" "$deb/usr/bin/mimefence"
    install -D -m 0644 packaging/release/mimefence.json "$deb/etc/mimefence/mimefence.json"
    install -D -m 0644 packaging/logrotate/mimefence-audit "$deb/etc/logrotate.d/mimefence-audit"
    install -D -m 0644 packaging/systemd/mimefence.conf "$deb/usr/lib/sysusers.d/mimefence.conf"
    install -D -m 0644 packaging/systemd/mimefence-milter.tmpfiles.conf "$deb/usr/lib/tmpfiles.d/mimefence-milter.conf"
    install -d "$deb/usr/lib/systemd/system"
    sed 's|/usr/local/bin/mimefence|/usr/bin/mimefence|' packaging/systemd/mimefence-milter.service \
        > "$deb/usr/lib/systemd/system/mimefence-milter.service"
    install -d "$doc"
    cat LICENSE "$work/THIRD_PARTY_LICENSES" > "$doc/copyright"
    install -m 0644 README.md docs/milter.md docs/scan.md docs/report.md docs/features.md docs/user-guide.md \
        docs/architecture.md docs/threat-model.md docs/model-provenance.md docs/benchmark-method.md "$doc/"
    install -m 0644 "$work/$sbom" "$doc/"
    install -D -m 0644 packaging/postfix/mimefence.cf "$doc/examples/mimefence.cf"
    install -D -m 0644 packaging/dovecot/mimefence-quarantine.sieve "$doc/examples/mimefence-quarantine.sieve"
    install -d "$deb/DEBIAN"
    install -m 0755 packaging/deb/postinst packaging/deb/prerm packaging/deb/postrm "$deb/DEBIAN/"
    printf '%s\n' /etc/logrotate.d/mimefence-audit /etc/mimefence/mimefence.json > "$deb/DEBIAN/conffiles"
    cat > "$deb/DEBIAN/control" <<CONTROL
Package: mimefence
Version: $deb_version
Architecture: $arch
Maintainer: TouchFlows <contact@touchflows.com>
Installed-Size: $(du -sk --exclude=DEBIAN "$deb" | cut -f1)
Depends: postfix, systemd
Recommends: logrotate
Section: mail
Priority: optional
Homepage: https://github.com/TouchFlows/mimefence
Description: mail filter that detects prompt injection aimed at AI assistants
 MIMEFence scans incoming email on a Postfix server for hidden instructions
 meant to manipulate an AI assistant that later reads the message.
 .
 It runs as a Milter in shadow mode by default and never changes delivery
 until an operator enables quarantine or enforce mode.
CONTROL
    find "$deb" -exec touch -h -d "@$SOURCE_DATE_EPOCH" {} +
    dpkg-deb --root-owner-group -Zxz --build "$deb" "$out/mimefence_${deb_version}_${arch}.deb" > /dev/null
done

# GitHub renames "~" in uploaded files, so keep it out of file names.
for f in "$out"/*~*; do
    [ -e "$f" ] || continue
    mv "$f" "${f//\~/-}"
done

cp "$work/$sbom" "$out/$sbom"
(cd "$out" && sha256sum -- *.tar.gz *.deb *.cdx.json > SHA256SUMS)
ls -l "$out"
