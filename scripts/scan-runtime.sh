#!/usr/bin/env bash
# Scan the local Linux runner image before any deployment credentials are issued.
set -euo pipefail
[[ $# == 1 && $1 =~ ^lambda:sha-[a-f0-9]{40}$ ]] || exit 2
image_id=$(docker image inspect --format '{{.Id}}' "$1")
[[ "$image_id" =~ ^sha256:[a-f0-9]{64}$ ]] || exit 2
work=$(mktemp -d)
trap 'rm -f "$work/trivy.tar.gz" "$work/trivy"; rmdir "$work"' EXIT
cd "$work"
curl -fsSL --max-time 120 https://github.com/aquasecurity/trivy/releases/download/v0.77.0/trivy_0.77.0_Linux-64bit.tar.gz -o trivy.tar.gz
echo "c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6  trivy.tar.gz" | sha256sum -c -
tar -xzf trivy.tar.gz trivy
scan=(./trivy image --image-src docker --scanners vuln --ignorefile /dev/null --timeout 12m)
# Report every severity and enforce the same gate as the release candidate.
"${scan[@]}" "$image_id"
"${scan[@]}" --skip-db-update --severity HIGH,CRITICAL --exit-code 1 "$image_id"
