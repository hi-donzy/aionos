#!/usr/bin/env bash
set -euo pipefail

# Builds an Alpine Linux developer MicroVM rootfs (git + nodejs + npm + python3 + curl + bash)
# with static guest-vsockd (exec:5000, pty:5001, zero-trust egress tunnel:8080).
# Usage: sudo ./scripts/build-dev-rootfs.sh [output-dir] [guest-vsockd-bin]

OUT_DIR="${1:-$HOME/agentvm-images}"
VSOCKD_BIN="${2:-$HOME/agentvm/bin/guest-vsockd}"
IMG_SIZE="${IMG_SIZE:-512M}"

if [ ! -x "$VSOCKD_BIN" ]; then
  echo "error: guest-vsockd binary not found at $VSOCKD_BIN (run 'make build-guest' first)" >&2
  exit 1
fi

mkdir -p "$OUT_DIR"
ROOTDIR="$OUT_DIR/dev-rootdir"
TARBALL="$OUT_DIR/alpine-minirootfs.tar.gz"

ALPINE_MIRROR="${ALPINE_MIRROR:-https://dl-cdn.alpinelinux.org/alpine}"

if [ ! -f "$TARBALL" ]; then
  ALPINE_FILE=$(curl -fsSL "${ALPINE_MIRROR%/}/latest-stable/releases/x86_64/" | grep -oE 'alpine-minirootfs-[0-9.]+-x86_64\.tar\.gz' | head -n 1)
  echo "[build-dev-rootfs] Downloading $ALPINE_FILE ..."
  curl -fsSL -o "$TARBALL" "${ALPINE_MIRROR%/}/latest-stable/releases/x86_64/${ALPINE_FILE}"
fi

rm -rf "$ROOTDIR"
mkdir -p "$ROOTDIR"
tar -xzf "$TARBALL" -C "$ROOTDIR"

if [ "$ALPINE_MIRROR" != "https://dl-cdn.alpinelinux.org/alpine" ]; then
  sed -i -E "s|https?://(dl-)?cdn\.alpinelinux\.org/alpine|${ALPINE_MIRROR%/}|g" "$ROOTDIR/etc/apk/repositories"
fi
cp /etc/resolv.conf "$ROOTDIR/etc/resolv.conf"
mount --bind /dev "$ROOTDIR/dev"
trap 'umount "$ROOTDIR/dev" 2>/dev/null || true' EXIT
chroot "$ROOTDIR" /sbin/apk add --no-cache git nodejs npm python3 curl bash ca-certificates
umount "$ROOTDIR/dev"
rm -f "$ROOTDIR/etc/resolv.conf"

# Install static guest-vsockd, built-in minimal agent (if built), and PID 1 /init.
cp "$VSOCKD_BIN" "$ROOTDIR/sbin/guest-vsockd"
chmod +x "$ROOTDIR/sbin/guest-vsockd"
if [ -f "$HOME/agentvm/agent/dist/mini-agent.mjs" ]; then
  mkdir -p "$ROOTDIR/usr/local/bin"
  cp "$HOME/agentvm/agent/dist/mini-agent.mjs" "$ROOTDIR/usr/local/bin/mini-agent.mjs"
fi
mkdir -p "$ROOTDIR/workspace" "$ROOTDIR/dev/pts"

cat > "$ROOTDIR/init" << 'EOF'
#!/bin/sh
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev 2>/dev/null || true
mkdir -p /dev/pts /workspace
mount -t devpts devpts /dev/pts 2>/dev/null || true
ifconfig lo 127.0.0.1 up 2>/dev/null || ip link set lo up 2>/dev/null || true
mount -t virtiofs workspace /workspace || echo "WARN: virtiofs mount failed"
echo "AGENTVM_GUEST_READY"
exec /sbin/guest-vsockd
EOF
chmod +x "$ROOTDIR/init"

OUT_IMG="$OUT_DIR/dev-rootfs.img"
rm -f "$OUT_IMG"
truncate -s "$IMG_SIZE" "$OUT_IMG"
/usr/sbin/mkfs.ext4 -q -d "$ROOTDIR" "$OUT_IMG"
rm -rf "$ROOTDIR"

echo "[build-dev-rootfs] Built $OUT_IMG ($IMG_SIZE)"
ls -lh "$OUT_IMG"
