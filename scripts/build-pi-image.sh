#!/usr/bin/env bash
set -euo pipefail

# Builds an immutable, secretless Tree.Image rootfs layer containing the open-source Pi coding agent
# (@earendil-works/pi-coding-agent) pre-wired to the zero-trust AF_VSOCK Gate (DeepSeek via PHANTOM_LLM_KEY).
# Runs inside a clean chroot with ZERO user files and ZERO real API keys.
# Usage: sudo ./scripts/build-pi-image.sh [base-rootfs-img] [output-img]

BASE_IMG="${1:-$HOME/agentvm-images/dev-rootfs.img}"
OUT_IMG="${2:-$HOME/agentvm-images/pi-agent.img}"
NPM_REGISTRY="${NPM_REGISTRY:-https://registry.npmmirror.com}"
IMG_SIZE="${IMG_SIZE:-896M}"

if [ ! -f "$BASE_IMG" ]; then
  echo "error: base image not found at $BASE_IMG" >&2
  exit 1
fi

WORKDIR="$(mktemp -d /tmp/aios-pi-build-XXXXXX)"
MNT_BASE="$WORKDIR/base"
ROOTDIR="$WORKDIR/root"
mkdir -p "$MNT_BASE" "$ROOTDIR"

cleanup() {
  umount -l "$ROOTDIR/dev" 2>/dev/null || true
  umount -l "$ROOTDIR/proc" 2>/dev/null || true
  umount -l "$MNT_BASE" 2>/dev/null || true
  rm -rf "$WORKDIR"
}
trap cleanup EXIT

echo "[build-pi-image] Extracting clean base layer from $BASE_IMG ..."
mount -o loop,ro "$BASE_IMG" "$MNT_BASE"
cp -a "$MNT_BASE/." "$ROOTDIR/"
umount "$MNT_BASE"

mount --bind /dev "$ROOTDIR/dev"
mount -t proc proc "$ROOTDIR/proc"
cp /etc/resolv.conf "$ROOTDIR/etc/resolv.conf"

echo "[build-pi-image] Installing @earendil-works/pi-coding-agent (--ignore-scripts, zero secrets) ..."
chroot "$ROOTDIR" /bin/sh -c "
  npm config set registry '$NPM_REGISTRY'
  npm install -g --ignore-scripts --no-audit --no-fund @earendil-works/pi-coding-agent
  npm cache clean --force
"

echo "[build-pi-image] Verifying installed Pi binary ..."
PI_VER="$(chroot "$ROOTDIR" /usr/bin/env pi --version 2>&1 || true)"
echo "[build-pi-image] pi --version -> $PI_VER"

# Remove build-time DNS config so sealed image has zero network config residue.
rm -f "$ROOTDIR/etc/resolv.conf"
umount "$ROOTDIR/dev"
umount "$ROOTDIR/proc"

# Install zero-secret DeepSeek provider blueprint pointing strictly to the loopback AF_VSOCK Gate.
mkdir -p "$ROOTDIR/etc/aios" "$ROOTDIR/root/.pi/agent"
cat > "$ROOTDIR/etc/aios/pi-models.json" << 'EOF'
{
  "providers": {
    "deepseek": {
      "baseUrl": "http://127.0.0.1:8080/https/api.deepseek.com",
      "api": "openai-completions",
      "apiKey": "PHANTOM_LLM_KEY",
      "models": [
        {
          "id": "deepseek-chat",
          "name": "DeepSeek Chat (Zero-Trust Gate)",
          "contextWindow": 64000,
          "maxTokens": 8192,
          "input": ["text"]
        },
        {
          "id": "deepseek-reasoner",
          "name": "DeepSeek Reasoner (Zero-Trust Gate)",
          "contextWindow": 64000,
          "maxTokens": 8192,
          "input": ["text"],
          "reasoning": true
        }
      ]
    }
  }
}
EOF
cp "$ROOTDIR/etc/aios/pi-models.json" "$ROOTDIR/root/.pi/agent/models.json"

# Ensure /init mounts writable tmpfs on /tmp and provisions /tmp/.pi/agent/models.json on every boot (since rootfs is ro).
if ! grep -q "pi-models.json" "$ROOTDIR/init"; then
  sed -i '/guest-vsockd/i mount -t tmpfs tmpfs /tmp 2>/dev/null || true\nmkdir -p /tmp/.pi/agent 2>/dev/null || true\ncp /etc/aios/pi-models.json /tmp/.pi/agent/models.json 2>/dev/null || true' "$ROOTDIR/init"
fi

echo "[build-pi-image] Sealing read-only ext4 Tree.Image ($IMG_SIZE) -> $OUT_IMG ..."
TMP_IMG="${OUT_IMG}.building"
rm -f "$TMP_IMG"
truncate -s "$IMG_SIZE" "$TMP_IMG"
mke2fs -q -t ext4 -d "$ROOTDIR" -F "$TMP_IMG"
e2fsck -fy "$TMP_IMG" >/dev/null 2>&1 || true
chmod 0444 "$TMP_IMG"
mv -f "$TMP_IMG" "$OUT_IMG"

SHA="$(sha256sum "$OUT_IMG" | awk '{print $1}')"
echo "[build-pi-image] SEALED OK: $OUT_IMG (sha256=$SHA)"
