#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT_DIR}"

if [ -f go.sum ]; then
  echo "error: go.sum must not exist (zero external Go dependencies required)" >&2
  exit 1
fi

EXT_MODS="$(awk '
  /^require \(/ { inblock = 1; next }
  inblock && /^\)/ { inblock = 0; next }
  inblock && NF >= 2 && $1 !~ /^\/\// { n++ }
  /^require [^(]/ { n++ }
  END { print n + 0 }
' go.mod)"
echo "External Go module dependencies: ${EXT_MODS}"

tmp_dir="$(mktemp -d)"
trap 'rm -rf "$tmp_dir"' EXIT

echo "=== C99 Edge Signer ==="
${CC:-cc} -std=c99 -Os -s -Wall -Wextra -Werror -Wformat=2 -fPIE -pie -fstack-protector-strong -D_FORTIFY_SOURCE=3 -Wl,-z,relro,-z,now -o "$tmp_dir/bole-ring-nano" ./guest/ring-nano/main.c -lcrypto
echo "bole-ring-nano size: $(wc -c < "$tmp_dir/bole-ring-nano") bytes"
"$tmp_dir/bole-ring-nano" selftest

echo "=== Go Benchmarks ==="
go test -run='^$' -bench='^Benchmark' -benchmem -benchtime=200ms ./internal/log ./internal/ring ./internal/tree

echo "=== Clean-Room Backend Readiness ==="
if [ -e /dev/kvm ] && [ -r /dev/kvm ] && [ -w /dev/kvm ]; then
  echo "/dev/kvm: available"
else
  echo "/dev/kvm: unavailable"
fi
if command -v cloud-hypervisor >/dev/null 2>&1; then
  echo "cloud-hypervisor: $(command -v cloud-hypervisor)"
else
  echo "cloud-hypervisor: unavailable"
fi
ROOTFS_PROBE=""
if [ -n "${BOLE_CONTAINER_ROOTFS:-}" ] && [ -x "${BOLE_CONTAINER_ROOTFS}/bin/sh" ]; then
  ROOTFS_PROBE="${BOLE_CONTAINER_ROOTFS}"
else
  for candidate in "/usr/share/aionos/container-rootfs" "${HOME}/aionos-images/container-rootfs"; do
    if [ -x "${candidate}/bin/sh" ]; then
      ROOTFS_PROBE="${candidate}"
      break
    fi
  done
fi
if [ -n "${ROOTFS_PROBE}" ]; then
  echo "isolated container rootfs: ${ROOTFS_PROBE}"
else
  echo "isolated container rootfs: unavailable (set BOLE_CONTAINER_ROOTFS)"
fi

echo "=== Reproduction Commands ==="
echo "Linux pivot_root container: go test -race -v ./internal/box"
echo "KVM MicroVM checks:"
echo "  go test -race -v ./internal/box -run 'TestMicroVM'"
echo "  go test -race -v ./internal/daemon -run 'TestHasMicroVM'"
