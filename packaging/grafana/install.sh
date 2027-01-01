#!/usr/bin/env bash
# Install Grafana file provisioning and the MIMEFence dashboard.
#
# Run this as root on the Grafana host after Grafana is installed:
#   sudo packaging/grafana/install.sh
#
# The dashboard JSON is packaging/prometheus/mimefence-dashboard.json. This
# script installs the provider YAML and a copy of the JSON into the Grafana
# provisioning paths. Grafana loads the dashboard within its 30-second update
# interval; reload provisioning to load it at once.
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
    echo "run this script as root" >&2
    exit 1
fi

repo="$(cd "$(dirname "$0")/../.." && pwd)"
provider_src="$repo/packaging/grafana/mimefence.yml"
dashboard_src="$repo/packaging/prometheus/mimefence-dashboard.json"
provider_dir="/etc/grafana/provisioning/dashboards"
provider_dst="$provider_dir/mimefence.yml"
dashboard_dir="/var/lib/grafana/dashboards/mimefence"

for path in "$provider_src" "$dashboard_src"; do
    if [ ! -f "$path" ]; then
        echo "missing $path" >&2
        exit 1
    fi
done

if ! getent passwd grafana >/dev/null || ! getent group grafana >/dev/null; then
    echo "grafana user or group not found; install Grafana first" >&2
    exit 1
fi

install -d -m 0755 "$provider_dir"
install -o root -g grafana -m 0640 "$provider_src" "$provider_dst"
install -d -o grafana -g grafana -m 0755 "$dashboard_dir"
install -o grafana -g grafana -m 0644 "$dashboard_src" "$dashboard_dir/mimefence-dashboard.json"

echo "Installed $provider_dst"
echo "Installed $dashboard_dir/mimefence-dashboard.json"
echo "Reload Grafana dashboard provisioning (POST /api/admin/provisioning/dashboards/reload) or wait up to 30 seconds."
