#!/usr/bin/env bash
set -euo pipefail

export PATH="/usr/local/go/bin:${PATH}"

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT_DIR}"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

echo "=== [1/4] C99 ASan + UBSan Build & Verification ==="
gcc -std=c99 -O1 -g -Wall -Wextra -Werror -Wformat=2 \
  -fsanitize=address,undefined -fno-sanitize-recover=all \
  guest/ring-nano/main.c -lcrypto -o "${TMP_DIR}/bole-ring-nano-asan"

gcc -O1 -g -Wall -Wextra -Werror -Wformat=2 \
  -fsanitize=address,undefined -fno-sanitize-recover=all \
  guest/vsockd/main.c -o "${TMP_DIR}/guest-vsockd-asan"

"${TMP_DIR}/bole-ring-nano-asan" selftest
KEY_FILE="${TMP_DIR}/ring.key"
"${TMP_DIR}/bole-ring-nano-asan" init "${KEY_FILE}" "asan-ring"
KEY_MODE="$(stat -c '%a' "${KEY_FILE}")"
if [ "${KEY_MODE}" != "600" ]; then
  echo "FAIL: expected keyfile mode 600, got ${KEY_MODE}" >&2
  exit 1
fi
"${TMP_DIR}/bole-ring-nano-asan" pub "${KEY_FILE}" "asan-ring"
"${TMP_DIR}/bole-ring-nano-asan" tag "watch-mic" "1" "audit-sensor-payload"
if setsid --wait "${TMP_DIR}/bole-ring-nano-asan" seal "${KEY_FILE}" "r1" "base-01" "prop-01" "proof-sig-01" "policy-v3.1" "disp-01" "sum-01" </dev/null >"${TMP_DIR}/unattended.out" 2>"${TMP_DIR}/unattended.err"; then
  echo "FAIL: ring-nano signed without a controlling terminal" >&2
  exit 1
fi
test ! -s "${TMP_DIR}/unattended.out"
grep -Fx 'refusing unattended signing: /dev/tty unavailable' "${TMP_DIR}/unattended.err"
"${TMP_DIR}/bole-ring-nano-asan" seal --non-interactive-unsafe "${KEY_FILE}" "r1" "base-01" "prop-01" "proof-sig-01" "policy-v3.1" "disp-01" "sum-01"
echo "PASS: C99 ring-nano & vsockd clean under ASan + UBSan (keyfile chmod 600)"

echo "=== [2/4] Production C99 ELF Hardening & Binary Size Check ==="
mkdir -p bin
gcc -std=c99 -Os -Wall -Wextra -Werror -Wformat=2 \
  -fPIE -pie -fstack-protector-strong -D_FORTIFY_SOURCE=3 \
  -Wl,-z,relro,-z,now -s \
  guest/ring-nano/main.c -lcrypto -o bin/bole-ring-nano

gcc -Os -Wall -Wextra -Werror -Wformat=2 \
  -fPIE -pie -fstack-protector-strong -D_FORTIFY_SOURCE=3 \
  -Wl,-z,relro,-z,now -s \
  guest/vsockd/main.c -o bin/guest-vsockd

NANO_SIZE="$(stat -c '%s' bin/bole-ring-nano)"
if [ "${NANO_SIZE}" -ge 65536 ]; then
  echo "FAIL: bin/bole-ring-nano size ${NANO_SIZE} >= 65536 bytes" >&2
  exit 1
fi
echo "INFO: bin/bole-ring-nano size = ${NANO_SIZE} bytes (< 64 KB)"

check_elf_hardening() {
  local bin_path="$1"
  readelf -h "${bin_path}" | grep -q 'Type:[[:space:]]*DYN' || { echo "FAIL: ${bin_path} missing PIE (DYN)" >&2; exit 1; }
  readelf -l "${bin_path}" | grep -q 'GNU_RELRO' || { echo "FAIL: ${bin_path} missing GNU_RELRO" >&2; exit 1; }
  readelf -d "${bin_path}" | grep -Eq 'BIND_NOW|\(FLAGS_1\).*NOW' || { echo "FAIL: ${bin_path} missing BIND_NOW/NOW" >&2; exit 1; }
  echo "PASS: ELF hardening verified (PIE + FULL RELRO + BIND_NOW) on ${bin_path}"
}
check_elf_hardening bin/bole-ring-nano
check_elf_hardening bin/guest-vsockd
./bin/bole-ring-nano selftest
gcc -std=c99 -Wall -Wextra -Werror -Wformat=2 guest/ring-nano/seed_test.c \
  -lcrypto -o "$TMP_DIR/seed-test"
printf '%062dzz' 11 >"$TMP_DIR/partial.key"
"$TMP_DIR/seed-test" "$TMP_DIR/partial.key"

fields=(r1 base proposal proof policy display summary approval)
invalid=($'\033[2J\033[H' $'\n' $'\177' $'\200' $'\237' '|' '"' '\')
for i in "${!fields[@]}"; do
  args=("${fields[@]}")
  args[i]+="${invalid[i]}"
  rc=0
  bin/bole-ring-nano seal --non-interactive-unsafe "$KEY_FILE" "${args[@]}" \
    >"$TMP_DIR/invalid.out" 2>"$TMP_DIR/invalid.err" || rc=$?
  test "$rc" -eq 1
  test ! -s "$TMP_DIR/invalid.out"
  grep -Fxq 'invalid seal argument' "$TMP_DIR/invalid.err"
done
echo "PASS: malformed seed cleared and unsafe seal arguments rejected"

echo "=== [3/4] Go Vet & Race Tests ==="
go vet ./...
go test -race -count=1 ./internal/... ./cmd/...

echo "=== [4/4] Fuzz Smoke Tests ==="
go test -run='^$' -fuzz=FuzzVerifySeal -fuzztime=3s ./internal/ring
go test -run='^$' -fuzz=FuzzHybridPQCVerify -fuzztime=3s ./internal/pqc
go test -run='^$' -fuzz=FuzzLogReplay -fuzztime=3s ./internal/log
go test -run='^$' -fuzz=FuzzWALRecovery -fuzztime=3s ./internal/wal
go test -run='^$' -fuzz=FuzzCheckOrthogonal -fuzztime=3s ./internal/tree

echo "=== ALL SECURITY CHECKS PASSED ==="
