#!/usr/bin/env bash
set -euo pipefail

# Pinned-digest real dual-core (Mihomo + Sing-Box reF1nd) live E2E suite.
# Runs independently of the offline hermetic `validate` CI job.

REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

ARCH="$(uname -m)"
case "$ARCH" in
  x86_64|amd64)
    MIHOMO_URL="https://github.com/MetaCubeX/mihomo/releases/download/v1.19.36/mihomo-linux-amd64-v1-v1.19.36.gz"
    MIHOMO_SHA256="5777e4707c64d3b49767509e052783345353d676df04652c50ac4795526f2f0d"
    SINGBOX_URL="https://github.com/reF1nd/sing-box-releases/releases/download/v1.14.12-reF1nd/sing-box-1.14.12-reF1nd-linux-amd64-purego.tar.gz"
    SINGBOX_SHA256="1adefebb30c9ed02fb94fa6c887921c29a2cf5df842289a9965ea8f20de61f1e"
    ;;
  *)
    echo "error: unsupported arch $ARCH for run-dual-core-live-e2e.sh (expected x86_64)" >&2
    exit 1
    ;;
esac

echo "=== [1/3] Downloading & verifying pinned Mihomo v1.19.36 and Sing-Box v1.14.12-reF1nd ==="
curl -fsSL -o "$WORK/mihomo.gz" "$MIHOMO_URL"
echo "$MIHOMO_SHA256  $WORK/mihomo.gz" | sha256sum -c -
gzip -dc "$WORK/mihomo.gz" > "$WORK/mihomo"
chmod 0755 "$WORK/mihomo"
"$WORK/mihomo" -v

curl -fsSL -o "$WORK/singbox.tar.gz" "$SINGBOX_URL"
echo "$SINGBOX_SHA256  $WORK/singbox.tar.gz" | sha256sum -c -
mkdir -p "$WORK/sb-extract"
tar -xzf "$WORK/singbox.tar.gz" -C "$WORK/sb-extract"
SINGBOX_BIN="$(find "$WORK/sb-extract" -type f -name sing-box | head -n 1)"
test -n "$SINGBOX_BIN"
chmod 0755 "$SINGBOX_BIN"
"$SINGBOX_BIN" version

echo "=== [2/3] Building msf CLI binary ==="
cd "$REPO_ROOT"
go build -o "$WORK/msf" ./cmd/msf

echo "=== [3/3] Running real dual-core live E2E suite (-race) ==="
# Compile the -race test binary as the unprivileged runner, then execute it
# with CAP_NET_ADMIN/root (when not already root) so Sing-Box tproxy-in can
# bind IP_TRANSPARENT sockets on 0.0.0.0:7896.
CGO_ENABLED=1 go test -race -c -o "$WORK/server-race.test" ./internal/server
if [[ "$(id -u)" -eq 0 ]]; then
  MSF_TEST_DUAL_CORE_LIVE=1 \
  MSF_TEST_MIHOMO_BIN="$WORK/mihomo" \
  MSF_TEST_SINGBOX_BIN="$SINGBOX_BIN" \
  MSF_TEST_MSF_BIN="$WORK/msf" \
  "$WORK/server-race.test" -test.v -test.timeout=5m -test.run '^TestAudit080Remediation'
else
  sudo \
    MSF_TEST_DUAL_CORE_LIVE=1 \
    MSF_TEST_MIHOMO_BIN="$WORK/mihomo" \
    MSF_TEST_SINGBOX_BIN="$SINGBOX_BIN" \
    MSF_TEST_MSF_BIN="$WORK/msf" \
    "$WORK/server-race.test" -test.v -test.timeout=5m -test.run '^TestAudit080Remediation'
fi
