#!/usr/bin/env bash
set -euo pipefail

# Builds the immutable, dual-partition bootable AionOS Linux 2.0 Appliance image (Tier 4: AionOS Distro).
#   - Partition 1 (Read-Only):  aionos-2.0-ro.img  (Bole Kernel + embedded container-rootfs + PID 1 /sbin/aios-init)
#   - Partition 2 (Persistent): /dev/vdb -> /var/lib/aionos (Tree Base, Log ledger, WAL, PQC keys, API token)
# Upgrading AionOS replaces ONLY the read-only system image with zero loss of durable state.
# Usage: sudo ./scripts/build-aios-distro.sh [output-ro-img] [agentvm-dir]

OUT_IMG="${1:-$HOME/agentvm-images/aionos-ro.img}"
BOLE_DIR="${2:-$(pwd)}"
IMG_SIZE="${IMG_SIZE:-180M}"
TARBALL="${TARBALL:-$(dirname "$OUT_IMG")/alpine-minirootfs.tar.gz}"

for bin in boled bole-shim bole-ring; do
  if [ ! -x "$BOLE_DIR/bin/$bin" ]; then
    echo "error: missing $BOLE_DIR/bin/$bin (run 'make build-go' first)" >&2
    exit 1
  fi
done

if [ ! -f "$TARBALL" ]; then
  echo "error: alpine minirootfs tarball not found at $TARBALL" >&2
  exit 1
fi

WORKDIR="$(mktemp -d /tmp/aionos-distro-build-XXXXXX)"
ROOTDIR="$WORKDIR/root"
mkdir -p "$ROOTDIR"

cleanup() {
  umount -l "$ROOTDIR/dev" 2>/dev/null || true
  umount -l "$ROOTDIR/proc" 2>/dev/null || true
  rm -rf "$WORKDIR"
}
trap cleanup EXIT

echo "[build-aionos-distro] Extracting minimal Alpine base into $ROOTDIR ..."
tar -xzf "$TARBALL" -C "$ROOTDIR"

# Install minimal runtime utilities inside clean chroot (optional ALPINE_MIRROR override; default upstream HTTPS)
if [ -n "${ALPINE_MIRROR:-}" ]; then
  sed -i -E "s|https?://(dl-)?cdn\.alpinelinux\.org/alpine|${ALPINE_MIRROR%/}|g" "$ROOTDIR/etc/apk/repositories"
fi
mount --bind /dev "$ROOTDIR/dev"
mount -t proc proc "$ROOTDIR/proc"
cp /etc/resolv.conf "$ROOTDIR/etc/resolv.conf"
chroot "$ROOTDIR" /sbin/apk add --no-cache ca-certificates iproute2 util-linux e2fsprogs curl bash jq
rm -f "$ROOTDIR/etc/resolv.conf"
umount "$ROOTDIR/dev"
umount "$ROOTDIR/proc"

# Embed immutable read-only container-rootfs for <20ms pivot_root Box & air-gapped Judge inside AionOS
mkdir -p "$ROOTDIR/usr/share/aionos/container-rootfs"
tar -xzf "$TARBALL" -C "$ROOTDIR/usr/share/aionos/container-rootfs"
mkdir -p "$ROOTDIR/usr/share/aionos/container-rootfs/workspace" \
         "$ROOTDIR/usr/share/aionos/container-rootfs/proc" \
         "$ROOTDIR/usr/share/aionos/container-rootfs/dev" \
         "$ROOTDIR/usr/share/aionos/container-rootfs/tmp"

# Install immutable AionOS / Bole Kernel binaries
mkdir -p "$ROOTDIR/usr/local/bin" "$ROOTDIR/etc/aionos" "$ROOTDIR/var/lib/aionos" "$ROOTDIR/tmp" "$ROOTDIR/run" "$ROOTDIR/dev/pts"
cp "$BOLE_DIR/bin/boled" "$ROOTDIR/usr/local/bin/boled"
cp "$BOLE_DIR/bin/bole-shim" "$ROOTDIR/usr/local/bin/bole-shim"
cp "$BOLE_DIR/bin/bole-ring" "$ROOTDIR/usr/local/bin/bole-ring"
chmod 0755 "$ROOTDIR/usr/local/bin/boled" "$ROOTDIR/usr/local/bin/bole-shim" "$ROOTDIR/usr/local/bin/bole-ring"
ln -sf boled "$ROOTDIR/usr/local/bin/agentvmd"
ln -sf bole-shim "$ROOTDIR/usr/local/bin/aios-shim"
ln -sf bole-ring "$ROOTDIR/usr/local/bin/aios-ring"

if command -v cloud-hypervisor >/dev/null 2>&1; then
  cp "$(command -v cloud-hypervisor)" "$ROOTDIR/usr/local/bin/cloud-hypervisor"
  chmod 0755 "$ROOTDIR/usr/local/bin/cloud-hypervisor"
fi

# Stamp OS identity
cat > "$ROOTDIR/etc/os-release" << 'EOF'
NAME="AionOS Linux"
ID=aionos
VERSION="2.0.0 (Bole Kernel)"
PRETTY_NAME="AionOS Linux 2.0.0 · Bole Kernel (Ring · Core · Gate · Box · Judge · Tree · Log)"
EOF
echo "aionos-bole" > "$ROOTDIR/etc/hostname"

# Native PID 1 Supervisor: mounts immutable RO root + persistent /dev/vdb -> /var/lib/aionos + launches Bole Kernel
cat > "$ROOTDIR/sbin/aios-init" << 'EOF'
#!/bin/sh
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev 2>/dev/null || true
mount -t tmpfs tmpfs /tmp
mount -t tmpfs tmpfs /run
mkdir -p /dev/pts /run/aionos-ephemeral
mount -t devpts devpts /dev/pts 2>/dev/null || true

hostname aionos-bole 2>/dev/null || true
ip link set lo up 2>/dev/null || true

DATA_DIR="/run/aionos-ephemeral"
PERSISTENT="false"
if [ -b /dev/vdb ]; then
  if ! mount -t ext4 /dev/vdb /var/lib/aionos 2>/dev/null; then
    echo "[aionos-init] Formatting fresh persistent data partition /dev/vdb (ext4) ..."
    mke2fs -q -t ext4 -F /dev/vdb
    mount -t ext4 /dev/vdb /var/lib/aionos
  fi
  DATA_DIR="/var/lib/aionos"
  PERSISTENT="true"
fi
mkdir -p "$DATA_DIR/demo-repo"
export HOME="$DATA_DIR"

echo "============================================================"
echo "  AionOS Linux 2.0.0 · Bole Kernel (PID 1 /sbin/aios-init)"
echo "  Modules    : Ring | Core | Gate | Box | Judge | Tree | Log"
echo "  RootFS     : Read-Only Immutable Image (Zero Host Mutation)"
echo "  Data Disk  : $DATA_DIR (persistent=$PERSISTENT)"
echo "============================================================"

# Launch Bole Kernel daemon natively
/usr/local/bin/boled \
  --listen 0.0.0.0:49983 \
  --memory "$DATA_DIR/dead-ends.json" \
  --key-file "$DATA_DIR/authority.key.json" \
  --token-file "$DATA_DIR/api.token" \
  --rootfs /usr/share/aionos/dev-rootfs.img \
  >/run/boled.log 2>&1 &
VMD_PID=$!

# Wait up to 8s for Spine /health readiness
READY=0
for i in $(seq 1 40); do
  if curl -fsS http://127.0.0.1:49983/health >/tmp/aionos_health.json 2>/dev/null; then
    READY=1
    break
  fi
  sleep 0.2
done

if [ "$READY" -eq 1 ]; then
  TOK="$(cat "$DATA_DIR/api.token" 2>/dev/null || true)"
  ARCH="$(curl -fsS -H "Authorization: Bearer $TOK" http://127.0.0.1:49983/v2/architecture 2>/dev/null || true)"
  KEY_ID="$(grep -oE 'keyID=[^ ]+' /run/boled.log | head -n 1 || true)"
  echo "AIONOS_DISTRO_READY=true"
  echo "AIONOS_PERSISTENT=$PERSISTENT"
  echo "AIONOS_PQC_$KEY_ID"
  echo "AIONOS_V2_ARCH=$ARCH"

  # Dual-boot persistence self-test hooks (Boot #1 writes Fact via pivot_root + Ring Seal; Boot #2 verifies Fact survives reboot)
  if grep -q "aios.persist_write=1" /proc/cmdline; then
    RING_JSON="$(/usr/local/bin/bole-ring init --key "$DATA_DIR/ring.key.json")"
    RING_ID="$(echo "$RING_JSON" | sed -n 's/.*"ring_id": *"\([^"]*\)".*/\1/p')"
    curl -fsS -X POST http://127.0.0.1:49983/v2/rings \
      -H "Authorization: Bearer $TOK" -H "Content-Type: application/json" -d "$RING_JSON" >/dev/null
    EV="$(curl -fsS -X POST http://127.0.0.1:49983/v2/evolve \
      -H "Authorization: Bearer $TOK" -H "Content-Type: application/json" \
      -d "{\"repo_dir\":\"$DATA_DIR/demo-repo\",\"branch_id\":\"b-boot1\",\"command\":\"echo persisted-across-reboot > boot1.txt\",\"goal\":{\"id\":\"g-boot1\",\"objective\":\"persist test\",\"issued_by_ring\":\"$RING_ID\",\"high_risk\":false,\"quota\":{\"max_steps\":5,\"max_tokens\":1000,\"max_cost_micros\":1000,\"max_wall_time\":30000000000,\"max_disk_bytes\":10485760},\"rules\":{\"id\":\"r-boot1\",\"command\":\"test -f boot1.txt\"}}}")"
    echo "$EV" | jq -c .proof >/tmp/boot1_proof.json
    SEAL="$(/usr/local/bin/bole-ring seal --key "$DATA_DIR/ring.key.json" --proof /tmp/boot1_proof.json 2>/dev/null)"
    COL="$(curl -fsS -X POST http://127.0.0.1:49983/v2/collapse \
      -H "Authorization: Bearer $TOK" -H "Content-Type: application/json" \
      -d "{\"repo_dir\":\"$DATA_DIR/demo-repo\",\"branch_id\":\"b-boot1\",\"seal\":$SEAL}")"
    echo "AIONOS_BOOT1_COLLAPSE=$COL"
  fi
  if grep -q "aios.persist_verify=1" /proc/cmdline; then
    LOG_JSON="$(curl -fsS "http://127.0.0.1:49983/v2/log?repoDir=$DATA_DIR/demo-repo" -H "Authorization: Bearer $TOK")"
    echo "AIONOS_BOOT2_FILE=$(cat "$DATA_DIR/demo-repo/boot1.txt" 2>/dev/null || echo MISSING)"
    echo "AIONOS_BOOT2_LOG_COUNT=$(echo "$LOG_JSON" | grep -o '"entry_hash"' | wc -l)"
  fi
else
  echo "AIONOS_DISTRO_READY=false"
  cat /run/boled.log 2>/dev/null || true
fi

if grep -q "aios.selftest=1" /proc/cmdline; then
  kill "$VMD_PID" 2>/dev/null || true
  wait "$VMD_PID" 2>/dev/null || true
  sync
  if [ "$PERSISTENT" = "true" ]; then
    umount /var/lib/aionos 2>/dev/null || true
  fi
  echo "AIONOS_SELFTEST_COMPLETE"
  poweroff -f 2>/dev/null || reboot -f 2>/dev/null || exit 0
fi

wait "$VMD_PID"
exec /bin/sh
EOF
chmod 0755 "$ROOTDIR/sbin/aios-init"
ln -sf /sbin/aios-init "$ROOTDIR/init"

echo "[build-aionos-distro] Sealing immutable read-only AionOS 2.0 image ($IMG_SIZE) -> $OUT_IMG ..."
TMP_IMG="${OUT_IMG}.building"
rm -f "$TMP_IMG"
truncate -s "$IMG_SIZE" "$TMP_IMG"
mke2fs -q -t ext4 -d "$ROOTDIR" -F "$TMP_IMG"
e2fsck -fy "$TMP_IMG" >/dev/null 2>&1 || true
chmod 0444 "$TMP_IMG"
mv -f "$TMP_IMG" "$OUT_IMG"

ACTUAL_SIZE="$(du -h "$OUT_IMG" | awk '{print $1}')"
SHA="$(sha256sum "$OUT_IMG" | awk '{print $1}')"
echo "[build-aionos-distro] SEALED OK: $OUT_IMG (size=$ACTUAL_SIZE, sha256=$SHA)"
