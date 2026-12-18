/*
 * bole-ring-nano: C99 Sovereign Edge Ring CLI (AionOS / Bole Kernel).
 * Uses OpenSSL 3 libcrypto EVP for SHA-256, CSPRNG, and RFC 8032 Ed25519.
 * Private key remains local to this device (0600 keyfile, cleansed after use).
 */
#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>

typedef uint8_t u8;

/* --- Hex Helpers --- */
static void to_hex(const u8 *in, size_t n, char *out) {
    static const char H[] = "0123456789abcdef";
    for (size_t i = 0; i < n; i++) {
        out[2 * i] = H[in[i] >> 4];
        out[2 * i + 1] = H[in[i] & 15];
    }
    out[2 * n] = '\0';
}

static int hex_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int from_hex(const char *hex, u8 *out, size_t n) {
    for (size_t i = 0; i < n; i++) {
        int hi = hex_val(hex[2 * i]), lo = hex_val(hex[2 * i + 1]);
        if (hi < 0 || lo < 0) return -1;
        out[i] = (u8)((hi << 4) | lo);
    }
    return 0;
}

/* --- OpenSSL 3 libcrypto EVP Helpers --- */
static int sha256_evp(u8 out[32], const u8 *msg, size_t len) {
    size_t outlen = 32;
    if (EVP_Q_digest(NULL, "SHA256", NULL, msg, len, out, &outlen) != 1 || outlen != 32) {
        return -1;
    }
    return 0;
}

static int ed25519_pubkey_evp(u8 pub[32], const u8 seed[32]) {
    EVP_PKEY *pkey = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, NULL, seed, 32);
    if (!pkey) return -1;
    size_t publen = 32;
    int ok = EVP_PKEY_get_raw_public_key(pkey, pub, &publen);
    EVP_PKEY_free(pkey);
    return (ok == 1 && publen == 32) ? 0 : -1;
}

static int ed25519_sign_evp(u8 sig[64], const u8 *msg, size_t mlen, const u8 seed[32]) {
    EVP_PKEY *pkey = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, NULL, seed, 32);
    if (!pkey) return -1;
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (!ctx) {
        EVP_PKEY_free(pkey);
        return -1;
    }
    size_t siglen = 64;
    int rc = -1;
    if (EVP_DigestSignInit(ctx, NULL, NULL, NULL, pkey) == 1 &&
        EVP_DigestSign(ctx, sig, &siglen, msg, mlen) == 1 &&
        siglen == 64) {
        rc = 0;
    }
    EVP_MD_CTX_free(ctx);
    EVP_PKEY_free(pkey);
    return rc;
}

/* --- Key Storage & Ring Protocol Helpers --- */
static int derive_ring_id(const u8 pub[32], char ring_id[20]) {
    u8 h[32];
    char hex[13];
    if (sha256_evp(h, pub, 32) != 0) return -1;
    to_hex(h, 6, hex);
    snprintf(ring_id, 20, "ring-%.12s", hex);
    return 0;
}

static int load_seed(const char *path, u8 seed[32]) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) {
        OPENSSL_cleanse(seed, 32);
        return -1;
    }
    char buf[128];
    memset(buf, 0, sizeof(buf));
    size_t total = 0;
    while (total < sizeof(buf) - 1) {
        ssize_t n = read(fd, buf + total, sizeof(buf) - 1 - total);
        if (n < 0) {
            if (errno == EINTR) continue;
            close(fd);
            OPENSSL_cleanse(buf, sizeof(buf));
            OPENSSL_cleanse(seed, 32);
            return -1;
        }
        if (n == 0) break;
        total += (size_t)n;
    }
    close(fd);
    int rc = (total >= 64) ? from_hex(buf, seed, 32) : -1;
    if (rc != 0) OPENSSL_cleanse(seed, 32);
    OPENSSL_cleanse(buf, sizeof(buf));
    return rc;
}

static int save_seed(const char *path, const u8 seed[32]) {
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (fd < 0) return -1;
    if (fchmod(fd, 0600) != 0) {
        close(fd);
        return -1;
    }
    char hex[66];
    to_hex(seed, 32, hex);
    hex[64] = '\n';
    hex[65] = '\0';

    size_t off = 0;
    while (off < 65) {
        ssize_t n = write(fd, hex + off, 65 - off);
        if (n < 0) {
            if (errno == EINTR) continue;
            OPENSSL_cleanse(hex, sizeof(hex));
            close(fd);
            return -1;
        }
        off += (size_t)n;
    }
    OPENSSL_cleanse(hex, sizeof(hex));
    return close(fd) == 0 ? 0 : -1;
}

static int cmd_selftest(void) {
    /* RFC 8032 Section 7.1 Test Vector 1 (empty message) */
    const char *seed_hex = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
    const char *want_pub = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
    const char *want_sig = "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
                           "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b";
    u8 seed[32], pub[32], sig[64];
    char pub_hex[65], sig_hex[129];
    if (from_hex(seed_hex, seed, 32) != 0) return 1;
    if (ed25519_pubkey_evp(pub, seed) != 0 ||
        ed25519_sign_evp(sig, (const u8 *)"", 0, seed) != 0) {
        OPENSSL_cleanse(seed, sizeof(seed));
        fprintf(stderr, "RFC 8032 selftest EVP error\n");
        return 1;
    }
    OPENSSL_cleanse(seed, sizeof(seed));
    to_hex(pub, 32, pub_hex);
    to_hex(sig, 64, sig_hex);
    if (strcmp(pub_hex, want_pub) != 0 || strcmp(sig_hex, want_sig) != 0) {
        fprintf(stderr, "RFC 8032 selftest FAILED\npub=%s\nsig=%s\n", pub_hex, sig_hex);
        return 1;
    }
    printf("RFC8032_VECTOR1_PASS pub=%s\n", pub_hex);
    return 0;
}

static int print_identity(const u8 pub[32], const char *label) {
    char ring_id[20], pub_hex[65];
    if (derive_ring_id(pub, ring_id) != 0) return -1;
    to_hex(pub, 32, pub_hex);
    printf("{\"ring_id\":\"%s\",\"device_label\":\"%s\",\"public_key_hex\":\"%s\"}\n",
           ring_id, label, pub_hex);
    return 0;
}

static int confirmed(int tty) {
    char line[16];
    size_t used = 0;
    int invalid = 0;
    for (;;) {
        char ch;
        ssize_t n = read(tty, &ch, 1);
        if (n < 0 && errno == EINTR) continue;
        if (n != 1) return 0;
        if (ch == '\n') break;
        if (ch == '\0' || used == sizeof(line) - 1) {
            invalid = 1; /* Drain the rest of this line before rejecting it. */
        } else {
            line[used++] = ch;
        }
    }
    if (used && line[used - 1] == '\r') used--;
    line[used] = '\0';
    return !invalid && strcmp(line, "YES") == 0;
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "Usage: bole-ring-nano <selftest|init|pub|tag|seal> ...\n");
        return 2;
    }
    if (strcmp(argv[1], "selftest") == 0) {
        return cmd_selftest();
    }
    if (strcmp(argv[1], "init") == 0 && argc >= 3) {
        u8 seed[32], pub[32];
        const char *label = argc >= 4 ? argv[3] : "wearable-c99-nano";
        struct stat st;
        if (lstat(argv[2], &st) == 0) {
            if (load_seed(argv[2], seed) != 0) {
                OPENSSL_cleanse(seed, sizeof(seed));
                fprintf(stderr, "existing keyfile %s is unreadable or malformed\n", argv[2]);
                return 1;
            }
        } else if (errno == ENOENT) {
            if (RAND_bytes(seed, 32) != 1 || save_seed(argv[2], seed) != 0) {
                OPENSSL_cleanse(seed, sizeof(seed));
                fprintf(stderr, "failed creating key %s\n", argv[2]);
                return 1;
            }
        } else {
            fprintf(stderr, "failed checking key %s: %s\n", argv[2], strerror(errno));
            return 1;
        }
        int rc = ed25519_pubkey_evp(pub, seed);
        OPENSSL_cleanse(seed, sizeof(seed));
        if (rc != 0 || print_identity(pub, label) != 0) {
            fprintf(stderr, "failed deriving public key\n");
            return 1;
        }
        return 0;
    }
    if (strcmp(argv[1], "pub") == 0 && argc >= 3) {
        u8 seed[32], pub[32];
        const char *label = argc >= 4 ? argv[3] : "wearable-c99-nano";
        if (load_seed(argv[2], seed) != 0) {
            fprintf(stderr, "cannot read key %s\n", argv[2]);
            return 1;
        }
        int rc = ed25519_pubkey_evp(pub, seed);
        OPENSSL_cleanse(seed, sizeof(seed));
        if (rc != 0 || print_identity(pub, label) != 0) {
            fprintf(stderr, "failed deriving public key\n");
            return 1;
        }
        return 0;
    }
    if (strcmp(argv[1], "tag") == 0 && argc >= 5) {
        u8 h[32];
        char hex[65];
        if (sha256_evp(h, (const u8 *)argv[4], strlen(argv[4])) != 0) {
            fprintf(stderr, "sha256 failed\n");
            return 1;
        }
        to_hex(h, 32, hex);
        printf("{\"source\":\"%s\",\"taint_level\":%d,\"provenance_sha256\":\"%s\"}\n",
               argv[2], atoi(argv[3]), hex);
        return 0;
    }
    if (strcmp(argv[1], "seal") == 0) {
        int unsafe = argc > 2 && strcmp(argv[2], "--non-interactive-unsafe") == 0;
        if (argc < 10 + unsafe) {
            fprintf(stderr, "incomplete seal arguments\n");
            return 2;
        }
        argv += unsafe;
        argc -= unsafe;
        /* seal <keyfile> <revision> <base> <proposal_digest> <proof_sig_hex> <policy_version> <display_digest> <summary_digest> [approval_id] [ttl_sec] */
        u8 seed[32], pub[32], sig[64];
        if (load_seed(argv[2], seed) != 0) {
            fprintf(stderr, "cannot read key %s\n", argv[2]);
            return 1;
        }
        for (int i = 3; i <= 10 && i < argc; i++) {
            for (const u8 *p = (const u8 *)argv[i]; *p; p++) {
                u8 c = *p;
                if (c < 0x20 || c == 0x7f || (c >= 0x80 && c <= 0x9f) ||
                    c == '|' || c == '"' || c == '\\') {
                    OPENSSL_cleanse(seed, sizeof(seed));
                    fprintf(stderr, "invalid seal argument\n");
                    return 1;
                }
            }
        }
        if (ed25519_pubkey_evp(pub, seed) != 0) {
            OPENSSL_cleanse(seed, sizeof(seed));
            fprintf(stderr, "failed deriving public key\n");
            return 1;
        }
        char ring_id[20], sig_hex[129], payload[2048], ts[32], exp_ts[32], apv_buf[32];
        if (derive_ring_id(pub, ring_id) != 0) {
            OPENSSL_cleanse(seed, sizeof(seed));
            fprintf(stderr, "failed deriving ring_id\n");
            return 1;
        }
        const char *approval_id = NULL;
        if (argc >= 11 && argv[10][0] != '\0') {
            approval_id = argv[10];
        } else {
            u8 rnd[8];
            char rnd_hex[17];
            if (RAND_bytes(rnd, sizeof(rnd)) != 1) {
                OPENSSL_cleanse(seed, sizeof(seed));
                fprintf(stderr, "RAND_bytes failed\n");
                return 1;
            }
            to_hex(rnd, sizeof(rnd), rnd_hex);
            snprintf(apv_buf, sizeof(apv_buf), "apv-%s", rnd_hex);
            approval_id = apv_buf;
        }
        long long ttl_sec = 300;
        if (argc >= 12) {
            if (argv[11][0] == '\0') {
                OPENSSL_cleanse(seed, sizeof(seed));
                fprintf(stderr, "invalid empty ttl\n");
                return 1;
            }
            errno = 0;
            char *end = NULL;
            ttl_sec = strtoll(argv[11], &end, 10);
            if (errno == ERANGE || end == argv[11] || *end != '\0' || ttl_sec < 0) {
                OPENSSL_cleanse(seed, sizeof(seed));
                fprintf(stderr, "invalid ttl %s\n", argv[11]);
                return 1;
            }
        }
        const long long max_ttl_sec = 315360000LL; /* 10 years */
        if (ttl_sec > max_ttl_sec) {
            OPENSSL_cleanse(seed, sizeof(seed));
            fprintf(stderr, "ttl exceeds maximum bound\n");
            return 1;
        }
        time_t now = time(NULL);
        if (now == (time_t)-1) {
            OPENSSL_cleanse(seed, sizeof(seed));
            fprintf(stderr, "time() failed\n");
            return 1;
        }
        long long max_time = (sizeof(time_t) == 4) ? (long long)INT32_MAX : (long long)INT64_MAX;
        if ((long long)now > max_time - ttl_sec) {
            OPENSSL_cleanse(seed, sizeof(seed));
            fprintf(stderr, "ttl overflows time_t\n");
            return 1;
        }
        time_t exp_time = now + (time_t)ttl_sec;
        int plen = snprintf(payload, sizeof(payload),
                            "aios-ring-seal-v3|%s|%s|%s|%s|%s|%s|%s|%s|%lld",
                            ring_id, argv[3], argv[4], argv[5], argv[6],
                            argv[7], argv[8], approval_id, (long long)exp_time);
        if (plen <= 0 || (size_t)plen >= sizeof(payload)) {
            OPENSSL_cleanse(seed, sizeof(seed));
            fprintf(stderr, "payload too large\n");
            return 1;
        }
        if (!unsafe) {
            int tty = open("/dev/tty", O_RDWR | O_NOCTTY);
            if (tty < 0) {
                OPENSSL_cleanse(seed, sizeof(seed));
                fprintf(stderr, "refusing unattended signing: /dev/tty unavailable\n");
                return 1;
            }
            int written = dprintf(tty,
                "ring_id=%s\nrevision=%s\nbase=%s\nproposal_digest=%s\nproof_sig_hex=%s\n"
                "policy_version=%s\ndisplay_digest=%s\nsummary_digest=%s\napproval_id=%s\nttl_sec=%lld\n"
                "Type YES to sign this Ring Seal: ",
                ring_id, argv[3], argv[4], argv[5], argv[6], argv[7], argv[8], argv[9],
                approval_id, ttl_sec);
            int approved = written > 0 && confirmed(tty);
            close(tty);
            if (!approved) {
                OPENSSL_cleanse(seed, sizeof(seed));
                fprintf(stderr, "Ring Seal signing aborted\n");
                return 1;
            }
        }
        int sret = ed25519_sign_evp(sig, (const u8 *)payload, (size_t)plen, seed);
        OPENSSL_cleanse(seed, sizeof(seed));
        if (sret != 0) {
            fprintf(stderr, "ed25519 sign failed\n");
            return 1;
        }
        to_hex(sig, 64, sig_hex);

        struct tm utc_now, utc_exp;
        if (gmtime_r(&now, &utc_now) == NULL || gmtime_r(&exp_time, &utc_exp) == NULL) {
            fprintf(stderr, "gmtime_r failed\n");
            return 1;
        }
        if (strftime(ts, sizeof(ts), "%Y-%m-%dT%H:%M:%SZ", &utc_now) == 0 ||
            strftime(exp_ts, sizeof(exp_ts), "%Y-%m-%dT%H:%M:%SZ", &utc_exp) == 0) {
            fprintf(stderr, "strftime failed\n");
            return 1;
        }
        printf("{\"ring_id\":\"%s\",\"revision\":\"%s\",\"base\":\"%s\",\"proposal_digest\":\"%s\","
               "\"proof_sig_hex\":\"%s\",\"policy_version\":\"%s\",\"display_digest\":\"%s\","
               "\"summary_digest\":\"%s\",\"approval_id\":\"%s\",\"expires_at\":\"%s\","
               "\"signature_hex\":\"%s\",\"sealed_at\":\"%s\"}\n",
               ring_id, argv[3], argv[4], argv[5], argv[6], argv[7], argv[8], argv[9],
               approval_id, exp_ts, sig_hex, ts);
        return 0;
    }
    fprintf(stderr, "Invalid arguments\n");
    return 2;
}
