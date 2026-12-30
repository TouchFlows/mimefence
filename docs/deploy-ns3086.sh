#!/usr/bin/env bash
# Build the Milter binary from a git ref and install it on ns3086.
#
# The deploy tool's Go preset only handles Docker containers; MIMEFence runs
# as a native systemd service on ns3086. Run this script on a machine that
# has SSH access to the NS3086 host alias and has Go installed.
#
# Usage:
#   ./docs/deploy-ns3086.sh                 # deploy origin/main
#   ./docs/deploy-ns3086.sh <git-ref>       # deploy a specific commit or tag
#
# Environment:
#   HOST   SSH host alias or user@host (default: NS3086)

set -euo pipefail

ref="${1:-origin/main}"
host="${HOST:-NS3086}"
onnx_version="1.30.0"
onnx_sha256="a5ed5a3cac51fbb2e90da632ae43d19212faaa20e76484e62bcb7c23ddb3b3fd"
onnx_url="https://github.com/microsoft/onnxruntime/releases/download/v${onnx_version}/onnxruntime-linux-x64-${onnx_version}.tgz"

repo_dir="$(cd "$(dirname "$0")/.." && pwd)"
want_rev="$(git -C "$repo_dir" rev-parse --verify "${ref}^{commit}")"
tmpdir="$(mktemp -d)"
worktree="$tmpdir/src"
onnx_dir="${XDG_CACHE_HOME:-$HOME/.cache}/mimefence-deploy/onnxruntime-${onnx_version}"

cleanup() {
    git -C "$repo_dir" worktree remove --force "$worktree" >/dev/null 2>&1 || true
    rm -rf "$tmpdir"
}
trap cleanup EXIT

git -C "$repo_dir" worktree add --detach "$worktree" "$want_rev" >/dev/null

if [ ! -f "$onnx_dir/include/onnxruntime_c_api.h" ]; then
    mkdir -p "$onnx_dir"
    curl -fsSL -o "$tmpdir/onnxruntime.tgz" "$onnx_url"
    echo "${onnx_sha256}  $tmpdir/onnxruntime.tgz" | sha256sum -c -
    tar -xzf "$tmpdir/onnxruntime.tgz" --strip-components=1 -C "$onnx_dir"
fi

echo "Building mimefence at ${want_rev}"
(
    cd "$worktree"
    CGO_ENABLED=1 \
    CGO_CFLAGS="-I${onnx_dir}/include" \
    CGO_LDFLAGS="-L${onnx_dir}/lib -lonnxruntime" \
        go build -tags onnx -trimpath -o "$tmpdir/mimefence" ./cmd/mimefence
)

if ! go version -m "$tmpdir/mimefence" | grep -q "vcs.revision=${want_rev}"; then
    echo "built binary does not report revision ${want_rev}" >&2
    exit 1
fi

sha256sum "$tmpdir/mimefence"

remote_tmp="/tmp/mimefence-deploy-$$"
scp -q "$tmpdir/mimefence" "${host}:${remote_tmp}"

ssh "$host" "set -euo pipefail
stamp=\$(date -u +%Y%m%d-%H%M%S)
sudo -n cp -p /usr/local/bin/mimefence /usr/local/bin/mimefence.bak-\${stamp}
sudo -n install -D -m 0755 ${remote_tmp} /usr/local/bin/mimefence.new
sudo -n mv -f /usr/local/bin/mimefence.new /usr/local/bin/mimefence
rm -f ${remote_tmp}
sudo -n systemctl restart mimefence-milter.service
systemctl is-active --quiet mimefence-milter.service
sleep 1
sudo -n mimefence health
sudo -n strings /usr/local/bin/mimefence | grep -m1 'vcs.revision=${want_rev}' || true
sudo -n journalctl -u mimefence-milter.service -n 5 --no-pager | grep 'listening on'
"
