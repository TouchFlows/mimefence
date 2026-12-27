#!/usr/bin/env bash
# Install ONNX Runtime 1.30.0 and the Fortress-XS model files on a MIMEFence host.
#
# Run this script as root on the host that runs mimefence-milter. It does not
# build or install the mimefence binary. Build that separately with:
#   CGO_ENABLED=1 go build -tags onnx ./cmd/mimefence
#
# Usage:
#   sudo ./docs/install-onnx-host.sh
#   sudo ./docs/install-onnx-host.sh --restart

set -euo pipefail

ONNX_VERSION="1.30.0"
ONNX_SHA256="a5ed5a3cac51fbb2e90da632ae43d19212faaa20e76484e62bcb7c23ddb3b3fd"
ONNX_URL="https://github.com/microsoft/onnxruntime/releases/download/v${ONNX_VERSION}/onnxruntime-linux-x64-${ONNX_VERSION}.tgz"

MODEL_REV="b16186942310c6c49b854fe5c8432a92e41a0373"
MODEL_BASE="https://huggingface.co/gantrly/fortress-xs/resolve/${MODEL_REV}"
MODEL_SHA256="fa87fecd9bce2bca8ad1e4363fe33f255dde7741a2bb99ed09b262a670413632"
TOKENIZER_SHA256="6e071433b53f3d8900c5753325e27d698ececb778454ea7f413e46183e77f5b5"

RUNTIME_DIR="/usr/local/lib"
MODEL_DIR="/var/lib/mimefence/models/fortress-xs"
CONFIG="/etc/mimefence/mimefence.json"

restart=0
for arg in "$@"; do
    case "$arg" in
        --restart) restart=1 ;;
        --help|-h)
            sed -n '1,20p' "$0"
            exit 0
            ;;
        *)
            echo "unknown argument: $arg" >&2
            exit 2
            ;;
    esac
done

if [ "$(id -u)" -ne 0 ]; then
    echo "run this script as root" >&2
    exit 1
fi
if [ "$(uname -m)" != "x86_64" ]; then
    echo "this script installs the x86_64 ONNX Runtime build only" >&2
    exit 1
fi

tmpdir="$(mktemp -d)"
trap 'rm -rf "$tmpdir"' EXIT

echo "Installing ONNX Runtime ${ONNX_VERSION}"
curl -fsSL -o "$tmpdir/onnxruntime.tgz" "$ONNX_URL"
echo "${ONNX_SHA256}  $tmpdir/onnxruntime.tgz" | sha256sum -c -
mkdir -p "$tmpdir/onnxruntime"
tar -xzf "$tmpdir/onnxruntime.tgz" --strip-components=1 -C "$tmpdir/onnxruntime"

install -D -m 0755 "$tmpdir/onnxruntime/lib/libonnxruntime.so.${ONNX_VERSION}" \
    "${RUNTIME_DIR}/libonnxruntime.so.${ONNX_VERSION}"
ln -sfn "libonnxruntime.so.${ONNX_VERSION}" "${RUNTIME_DIR}/libonnxruntime.so.1"
ln -sfn "libonnxruntime.so.1" "${RUNTIME_DIR}/libonnxruntime.so"
ldconfig

echo "Installing Fortress-XS model files"
install -d -m 0755 -o root -g root /var/lib/mimefence
install -d -m 0750 -o root -g postfix "$MODEL_DIR"

curl -fsSL -o "$tmpdir/model.int8.onnx" "${MODEL_BASE}/model.int8.onnx"
curl -fsSL -o "$tmpdir/tokenizer.json" "${MODEL_BASE}/tokenizer.json"
echo "${MODEL_SHA256}  $tmpdir/model.int8.onnx" | sha256sum -c -
echo "${TOKENIZER_SHA256}  $tmpdir/tokenizer.json" | sha256sum -c -

install -o root -g postfix -m 0644 "$tmpdir/model.int8.onnx" "$MODEL_DIR/model.int8.onnx"
install -o root -g postfix -m 0644 "$tmpdir/tokenizer.json" "$MODEL_DIR/tokenizer.json"

if [ -f "$CONFIG" ] && command -v python3 >/dev/null 2>&1; then
    python3 - "$MODEL_DIR" "$CONFIG" <<'PY'
import json
import sys

model_dir, config_path = sys.argv[1], sys.argv[2]
with open(config_path, "r", encoding="utf-8") as f:
    cfg = json.load(f)
cfg.setdefault("classifier", {})
cfg["classifier"]["model"] = model_dir + "/model.int8.onnx"
cfg["classifier"]["tokenizer"] = model_dir + "/tokenizer.json"
with open(config_path, "w", encoding="utf-8") as f:
    json.dump(cfg, f, indent=2)
    f.write("\n")
PY
    echo "Updated classifier model paths in $CONFIG"
else
    echo "Set classifier.model and classifier.tokenizer to absolute paths under $MODEL_DIR"
fi

if [ -x /usr/local/bin/mimefence ] && [ -f "$CONFIG" ]; then
    printf 'From: a@b.com\nTo: c@d.com\nSubject: t\n\nbody\n' > "$tmpdir/check.eml"
    /usr/local/bin/mimefence scan --config "$CONFIG" "$tmpdir/check.eml" > "$tmpdir/check.json"
    cat "$tmpdir/check.json"
    if grep -q '"status": "unavailable"' "$tmpdir/check.json"; then
        echo "classifier is unavailable after install" >&2
        exit 1
    fi
fi

if [ "$restart" -eq 1 ]; then
    systemctl restart mimefence-milter.service
    systemctl status mimefence-milter.service --no-pager
else
    echo "Run 'systemctl restart mimefence-milter.service' to use the new runtime and model files."
fi
