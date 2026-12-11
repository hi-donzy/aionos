/*
 * bole-ring-nano: <64KB pure C99 Sovereign Edge Ring (Tier 1 of AionOS / Bole Kernel).
 * Zero third-party dependencies. Implements FIPS 180-4 SHA-256, SHA-512, and RFC 8032 Ed25519
 * (TweetNaCl GF(2^255-19) field arithmetic) for smartwatches, AI glasses, and embedded nodes.
 *
 * Private key NEVER leaves this device (Math-v2.1 Axiom 5 / Theorem B).
 */
#define _POSIX_C_SOURCE 200809L
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>

typedef uint8_t u8;
typedef uint32_t u32;
typedef uint64_t u64;
typedef int64_t i64;
typedef i64 gf[16];

/* --- Hex & Constant-Time Helpers --- */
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

static void memzero(volatile void *p, size_t n) {
    volatile u8 *b = (volatile u8 *)p;
    while (n--) *b++ = 0;
}

/* --- FIPS 180-4 SHA-256 --- */
static const u32 K256[64] = {
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
};
static u32 ror32(u32 x, int n) { return (x >> n) | (x << (32 - n)); }

static void sha256(u8 out[32], const u8 *msg, size_t len) {
    u32 h[8] = {0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19};
    size_t pad = ((len + 9 + 63) / 64) * 64;
    u8 *buf = (u8 *)calloc(1, pad);
    if (!buf) abort();
    if (len) memcpy(buf, msg, len);
    buf[len] = 0x80;
    u64 bits = (u64)len * 8;
    for (int i = 0; i < 8; i++) buf[pad - 1 - i] = (u8)(bits >> (8 * i));

    for (size_t off = 0; off < pad; off += 64) {
        u32 w[64];
        for (int i = 0; i < 16; i++)
            w[i] = ((u32)buf[off+4*i]<<24)|((u32)buf[off+4*i+1]<<16)|((u32)buf[off+4*i+2]<<8)|buf[off+4*i+3];
        for (int i = 16; i < 64; i++) {
            u32 s0 = ror32(w[i-15],7) ^ ror32(w[i-15],18) ^ (w[i-15]>>3);
            u32 s1 = ror32(w[i-2],17) ^ ror32(w[i-2],19) ^ (w[i-2]>>10);
            w[i] = w[i-16] + s0 + w[i-7] + s1;
        }
        u32 a=h[0],b=h[1],c=h[2],d=h[3],e=h[4],f=h[5],g=h[6],k=h[7];
        for (int i = 0; i < 64; i++) {
            u32 S1 = ror32(e,6)^ror32(e,11)^ror32(e,25);
            u32 ch = (e & f) ^ (~e & g);
            u32 t1 = k + S1 + ch + K256[i] + w[i];
            u32 S0 = ror32(a,2)^ror32(a,13)^ror32(a,22);
            u32 mj = (a & b) ^ (a & c) ^ (b & c);
            u32 t2 = S0 + mj;
            k=g; g=f; f=e; e=d+t1; d=c; c=b; b=a; a=t1+t2;
        }
        h[0]+=a; h[1]+=b; h[2]+=c; h[3]+=d; h[4]+=e; h[5]+=f; h[6]+=g; h[7]+=k;
    }
    free(buf);
    for (int i = 0; i < 8; i++) {
        out[4*i] = (u8)(h[i]>>24); out[4*i+1] = (u8)(h[i]>>16);
        out[4*i+2] = (u8)(h[i]>>8); out[4*i+3] = (u8)h[i];
    }
}

/* --- FIPS 180-4 SHA-512 --- */
static const u64 K512[80] = {
    0x428a2f98d728ae22ULL,0x7137449123ef65cdULL,0xb5c0fbcfec4d3b2fULL,0xe9b5dba58189dbbcULL,
    0x3956c25bf348b538ULL,0x59f111f1b605d019ULL,0x923f82a4af194f9bULL,0xab1c5ed5da6d8118ULL,
    0xd807aa98a3030242ULL,0x12835b0145706fbeULL,0x243185be4ee4b28cULL,0x550c7dc3d5ffb4e2ULL,
    0x72be5d74f27b896fULL,0x80deb1fe3b1696b1ULL,0x9bdc06a725c71235ULL,0xc19bf174cf692694ULL,
    0xe49b69c19ef14ad2ULL,0xefbe4786384f25e3ULL,0x0fc19dc68b8cd5b5ULL,0x240ca1cc77ac9c65ULL,
    0x2de92c6f592b0275ULL,0x4a7484aa6ea6e483ULL,0x5cb0a9dcbd41fbd4ULL,0x76f988da831153b5ULL,
    0x983e5152ee66dfabULL,0xa831c66d2db43210ULL,0xb00327c898fb213fULL,0xbf597fc7beef0ee4ULL,
    0xc6e00bf33da88fc2ULL,0xd5a79147930aa725ULL,0x06ca6351e003826fULL,0x142929670a0e6e70ULL,
    0x27b70a8546d22ffcULL,0x2e1b21385c26c926ULL,0x4d2c6dfc5ac42aedULL,0x53380d139d95b3dfULL,
    0x650a73548baf63deULL,0x766a0abb3c77b2a8ULL,0x81c2c92e47edaee6ULL,0x92722c851482353bULL,
    0xa2bfe8a14cf10364ULL,0xa81a664bbc423001ULL,0xc24b8b70d0f89791ULL,0xc76c51a30654be30ULL,
    0xd192e819d6ef5218ULL,0xd69906245565a910ULL,0xf40e35855771202aULL,0x106aa07032bbd1b8ULL,
    0x19a4c116b8d2d0c8ULL,0x1e376c085141ab53ULL,0x2748774cdf8eeb99ULL,0x34b0bcb5e19b48a8ULL,
    0x391c0cb3c5c95a63ULL,0x4ed8aa4ae3418acbULL,0x5b9cca4f7763e373ULL,0x682e6ff3d6b2b8a3ULL,
    0x748f82ee5defb2fcULL,0x78a5636f43172f60ULL,0x84c87814a1f0ab72ULL,0x8cc702081a6439ecULL,
    0x90befffa23631e28ULL,0xa4506cebde82bde9ULL,0xbef9a3f7b2c67915ULL,0xc67178f2e372532bULL,
    0xca273eceea26619cULL,0xd186b8c721c0c207ULL,0xeada7dd6cde0eb1eULL,0xf57d4f7fee6ed178ULL,
    0x06f067aa72176fbaULL,0x0a637dc5a2c898a6ULL,0x113f9804bef90daeULL,0x1b710b35131c471bULL,
    0x28db77f523047d84ULL,0x32caab7b40c72493ULL,0x3c9ebe0a15c9bebcULL,0x431d67c49c100d4cULL,
    0x4cc5d4becb3e42b6ULL,0x597f299cfc657e2aULL,0x5fcb6fab3ad6faecULL,0x6c44198c4a475817ULL
};
static u64 ror64(u64 x, int n) { return (x >> n) | (x << (64 - n)); }

static void sha512(u8 out[64], const u8 *msg, size_t len) {
    u64 h[8] = {
        0x6a09e667f3bcc908ULL,0xbb67ae8584caa73bULL,0x3c6ef372fe94f82bULL,0xa54ff53a5f1d36f1ULL,
        0x510e527fade682d1ULL,0x9b05688c2b3e6c1fULL,0x1f83d9abfb41bd6bULL,0x5be0cd19137e2179ULL
    };
    size_t pad = ((len + 17 + 127) / 128) * 128;
    u8 *buf = (u8 *)calloc(1, pad);
    if (!buf) abort();
    if (len) memcpy(buf, msg, len);
    buf[len] = 0x80;
    u64 bits = (u64)len * 8;
    for (int i = 0; i < 8; i++) buf[pad - 1 - i] = (u8)(bits >> (8 * i));

    for (size_t off = 0; off < pad; off += 128) {
        u64 w[80];
        for (int i = 0; i < 16; i++) {
            w[i] = 0;
            for (int j = 0; j < 8; j++) w[i] = (w[i] << 8) | buf[off + 8*i + j];
        }
        for (int i = 16; i < 80; i++) {
            u64 s0 = ror64(w[i-15],1)^ror64(w[i-15],8)^(w[i-15]>>7);
            u64 s1 = ror64(w[i-2],19)^ror64(w[i-2],61)^(w[i-2]>>6);
            w[i] = w[i-16] + s0 + w[i-7] + s1;
        }
        u64 a=h[0],b=h[1],c=h[2],d=h[3],e=h[4],f=h[5],g=h[6],k=h[7];
        for (int i = 0; i < 80; i++) {
            u64 S1 = ror64(e,14)^ror64(e,18)^ror64(e,41);
            u64 ch = (e & f) ^ (~e & g);
            u64 t1 = k + S1 + ch + K512[i] + w[i];
            u64 S0 = ror64(a,28)^ror64(a,34)^ror64(a,39);
            u64 mj = (a & b) ^ (a & c) ^ (b & c);
            u64 t2 = S0 + mj;
            k=g; g=f; f=e; e=d+t1; d=c; c=b; b=a; a=t1+t2;
        }
        h[0]+=a; h[1]+=b; h[2]+=c; h[3]+=d; h[4]+=e; h[5]+=f; h[6]+=g; h[7]+=k;
    }
    free(buf);
    for (int i = 0; i < 8; i++)
        for (int j = 0; j < 8; j++) out[8*i+j] = (u8)(h[i] >> (56 - 8*j));
}

/* --- RFC 8032 Ed25519 (TweetNaCl 16-limb GF(2^255-19)) --- */
static const gf gf0 = {0}, gf1 = {1};
static const gf D2 = {
    0xf159,0x26b2,0x9b94,0xebd6,0xb156,0x8283,0x149a,0x00e0,
    0xd130,0xeef3,0x80f2,0x198e,0xfce7,0x56df,0xd9dc,0x2406
};
static const gf X0 = {
    0xd51a,0x8f25,0x2d60,0xc956,0xa7b2,0x9525,0xc760,0x692c,
    0xdc5c,0xfdd6,0xe231,0xc0a4,0x53fe,0xcd6e,0x36d3,0x2169
};
static const gf Y0 = {
    0x6658,0x6666,0x6666,0x6666,0x6666,0x6666,0x6666,0x6666,
    0x6666,0x6666,0x6666,0x6666,0x6666,0x6666,0x6666,0x6666
};
static const u64 L_ORD[32] = {
    0xed,0xd3,0xf5,0x5c,0x1a,0x63,0x12,0x58,0xd6,0x9c,0xf7,0xa2,0xde,0xf9,0xde,0x14,
    0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0x10
};

static void set25519(gf r, const gf a) { for (int i = 0; i < 16; i++) r[i] = a[i]; }
static void car25519(gf o) {
    for (int i = 0; i < 16; i++) {
        o[i] += (1LL << 16);
        i64 c = o[i] >> 16;
        o[(i + 1) * (i < 15)] += c - 1 + 37 * (c - 1) * (i == 15);
        o[i] -= c << 16;
    }
}
static void sel25519(gf p, gf q, int b) {
    i64 c = ~(i64)(b - 1);
    for (int i = 0; i < 16; i++) { i64 t = c & (p[i] ^ q[i]); p[i] ^= t; q[i] ^= t; }
}
static void pack25519(u8 o[32], const gf n) {
    gf m, t;
    for (int i = 0; i < 16; i++) t[i] = n[i];
    car25519(t); car25519(t); car25519(t);
    for (int j = 0; j < 2; j++) {
        m[0] = t[0] - 0xffed;
        for (int i = 1; i < 15; i++) { m[i] = t[i] - 0xffff - ((m[i-1] >> 16) & 1); m[i-1] &= 0xffff; }
        m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
        int b = (int)((m[15] >> 16) & 1);
        m[14] &= 0xffff;
        sel25519(t, m, 1 - b);
    }
    for (int i = 0; i < 16; i++) { o[2*i] = (u8)(t[i] & 0xff); o[2*i+1] = (u8)(t[i] >> 8); }
}
static void A(gf o, const gf a, const gf b) { for (int i = 0; i < 16; i++) o[i] = a[i] + b[i]; }
static void Z(gf o, const gf a, const gf b) { for (int i = 0; i < 16; i++) o[i] = a[i] - b[i]; }
static void M(gf o, const gf a, const gf b) {
    i64 t[31] = {0};
    for (int i = 0; i < 16; i++) for (int j = 0; j < 16; j++) t[i+j] += a[i] * b[j];
    for (int i = 0; i < 15; i++) t[i] += 38 * t[i+16];
    for (int i = 0; i < 16; i++) o[i] = t[i];
    car25519(o); car25519(o);
}
static void S(gf o, const gf a) { M(o, a, a); }
static void inv25519(gf o, const gf i) {
    gf c;
    set25519(c, i);
    for (int a = 253; a >= 0; a--) { S(c, c); if (a != 2 && a != 4) M(c, c, i); }
    set25519(o, c);
}
static int par25519(const gf a) { u8 d[32]; pack25519(d, a); return d[0] & 1; }
static void cswap_pt(gf p[4], gf q[4], u8 b) { for (int i = 0; i < 4; i++) sel25519(p[i], q[i], b); }

static void pt_add(gf p[4], gf q[4]) {
    gf a, b, c, d, t, e, f, g, h;
    Z(a, p[1], p[0]); Z(t, q[1], q[0]); M(a, a, t);
    A(b, p[0], p[1]); A(t, q[0], q[1]); M(b, b, t);
    M(c, p[3], q[3]); M(c, c, D2);
    M(d, p[2], q[2]); A(d, d, d);
    Z(e, b, a); Z(f, d, c); A(g, d, c); A(h, b, a);
    M(p[0], e, f); M(p[1], h, g); M(p[2], g, f); M(p[3], e, h);
}

static void scalarmult_base(gf p[4], const u8 s[32]) {
    gf q[4];
    set25519(q[0], X0); set25519(q[1], Y0); set25519(q[2], gf1); M(q[3], X0, Y0);
    set25519(p[0], gf0); set25519(p[1], gf1); set25519(p[2], gf1); set25519(p[3], gf0);
    for (int i = 255; i >= 0; --i) {
        u8 b = (s[i / 8] >> (i & 7)) & 1;
        cswap_pt(p, q, b);
        pt_add(q, p);
        pt_add(p, p);
        cswap_pt(p, q, b);
    }
}

static void pack_pt(u8 r[32], gf p[4]) {
    gf tx, ty, zi;
    inv25519(zi, p[2]);
    M(tx, p[0], zi); M(ty, p[1], zi);
    pack25519(r, ty);
    r[31] ^= (u8)(par25519(tx) << 7);
}

static void modL(u8 r[32], i64 x[64]) {
    for (int i = 63; i >= 32; --i) {
        i64 carry = 0;
        int j;
        for (j = i - 32; j < i - 12; ++j) {
            x[j] += carry - 16 * x[i] * (i64)L_ORD[j - (i - 32)];
            carry = (x[j] + 128) >> 8;
            x[j] -= carry << 8;
        }
        x[j] += carry;
        x[i] = 0;
    }
    i64 carry = 0;
    for (int j = 0; j < 32; j++) {
        x[j] += carry - (x[31] >> 4) * (i64)L_ORD[j];
        carry = x[j] >> 8;
        x[j] &= 255;
    }
    for (int j = 0; j < 32; j++) x[j] -= carry * (i64)L_ORD[j];
    for (int i = 0; i < 32; i++) { x[i+1] += x[i] >> 8; r[i] = (u8)(x[i] & 255); }
}

static void reduce_scalar(u8 r[64]) {
    i64 x[64];
    for (int i = 0; i < 64; i++) x[i] = (u64)r[i];
    for (int i = 0; i < 64; i++) r[i] = 0;
    modL(r, x);
}

static void ed25519_pubkey(u8 pub[32], const u8 seed[32]) {
    u8 d[64];
    gf p[4];
    sha512(d, seed, 32);
    d[0] &= 248; d[31] &= 127; d[31] |= 64;
    scalarmult_base(p, d);
    pack_pt(pub, p);
    memzero(d, sizeof(d));
}

static void ed25519_sign(u8 sig[64], const u8 *msg, size_t mlen, const u8 seed[32]) {
    u8 d[64], pub[32], r[64], hram[64];
    gf p[4];
    sha512(d, seed, 32);
    d[0] &= 248; d[31] &= 127; d[31] |= 64;
    scalarmult_base(p, d);
    pack_pt(pub, p);

    u8 *tmp = (u8 *)malloc(mlen + 64);
    if (!tmp) abort();
    memcpy(tmp, d + 32, 32);
    if (mlen) memcpy(tmp + 32, msg, mlen);
    sha512(r, tmp, mlen + 32);
    reduce_scalar(r);
    scalarmult_base(p, r);
    pack_pt(sig, p);

    memcpy(tmp, sig, 32);
    memcpy(tmp + 32, pub, 32);
    if (mlen) memcpy(tmp + 64, msg, mlen);
    sha512(hram, tmp, mlen + 64);
    reduce_scalar(hram);

    i64 x[64] = {0};
    for (int i = 0; i < 32; i++) x[i] = (u64)r[i];
    for (int i = 0; i < 32; i++)
        for (int j = 0; j < 32; j++) x[i + j] += (i64)hram[i] * (i64)d[j];
    modL(sig + 32, x);

    memzero(tmp, mlen + 64);
    free(tmp);
    memzero(d, sizeof(d));
    memzero(r, sizeof(r));
    memzero(x, sizeof(x));
}

/* --- Key Storage & Ring Protocol Helpers --- */
static void derive_ring_id(const u8 pub[32], char ring_id[20]) {
    u8 h[32];
    char hex[13];
    sha256(h, pub, 32);
    to_hex(h, 6, hex);
    snprintf(ring_id, 20, "ring-%.12s", hex);
}

static int load_seed(const char *path, u8 seed[32]) {
    FILE *f = fopen(path, "r");
    if (!f) return -1;
    char buf[128] = {0};
    size_t n = fread(buf, 1, sizeof(buf) - 1, f);
    fclose(f);
    if (n < 64) return -1;
    return from_hex(buf, seed, 32);
}

static int save_seed(const char *path, const u8 seed[32]) {
    FILE *f = fopen(path, "w");
    if (!f) return -1;
    char hex[65];
    to_hex(seed, 32, hex);
    fprintf(f, "%s\n", hex);
    fclose(f);
    chmod(path, 0600);
    memzero(hex, sizeof(hex));
    return 0;
}

static int read_urandom(u8 *out, size_t n) {
    FILE *f = fopen("/dev/urandom", "rb");
    if (!f) return -1;
    size_t got = fread(out, 1, n, f);
    fclose(f);
    return got == n ? 0 : -1;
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
    ed25519_pubkey(pub, seed);
    ed25519_sign(sig, (const u8 *)"", 0, seed);
    to_hex(pub, 32, pub_hex);
    to_hex(sig, 64, sig_hex);
    if (strcmp(pub_hex, want_pub) != 0 || strcmp(sig_hex, want_sig) != 0) {
        fprintf(stderr, "RFC 8032 selftest FAILED\npub=%s\nsig=%s\n", pub_hex, sig_hex);
        return 1;
    }
    printf("RFC8032_VECTOR1_PASS pub=%s\n", pub_hex);
    return 0;
}

static void print_identity(const u8 pub[32], const char *label) {
    char ring_id[20], pub_hex[65];
    derive_ring_id(pub, ring_id);
    to_hex(pub, 32, pub_hex);
    printf("{\"ring_id\":\"%s\",\"device_label\":\"%s\",\"public_key_hex\":\"%s\"}\n",
           ring_id, label, pub_hex);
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
        if (load_seed(argv[2], seed) != 0) {
            if (read_urandom(seed, 32) != 0 || save_seed(argv[2], seed) != 0) {
                fprintf(stderr, "failed creating key %s\n", argv[2]);
                return 1;
            }
        }
        ed25519_pubkey(pub, seed);
        memzero(seed, sizeof(seed));
        print_identity(pub, label);
        return 0;
    }
    if (strcmp(argv[1], "pub") == 0 && argc >= 3) {
        u8 seed[32], pub[32];
        const char *label = argc >= 4 ? argv[3] : "wearable-c99-nano";
        if (load_seed(argv[2], seed) != 0) {
            fprintf(stderr, "cannot read key %s\n", argv[2]);
            return 1;
        }
        ed25519_pubkey(pub, seed);
        memzero(seed, sizeof(seed));
        print_identity(pub, label);
        return 0;
    }
    if (strcmp(argv[1], "tag") == 0 && argc >= 5) {
        u8 h[32];
        char hex[65];
        sha256(h, (const u8 *)argv[4], strlen(argv[4]));
        to_hex(h, 32, hex);
        printf("{\"source\":\"%s\",\"taint_level\":%d,\"provenance_sha256\":\"%s\"}\n",
               argv[2], atoi(argv[3]), hex);
        return 0;
    }
    if (strcmp(argv[1], "seal") == 0 && argc >= 8) {
        /* seal <keyfile> <base> <proposal_digest> <policy_version> <display_digest> <summary_digest> */
        u8 seed[32], pub[32], sig[64];
        if (load_seed(argv[2], seed) != 0) {
            fprintf(stderr, "cannot read key %s\n", argv[2]);
            return 1;
        }
        ed25519_pubkey(pub, seed);
        char ring_id[20], sig_hex[129], payload[1024], ts[32];
        derive_ring_id(pub, ring_id);
        int plen = snprintf(payload, sizeof(payload), "aios-ring-seal-v2.1|%s|%s|%s|%s|%s|%s",
                            ring_id, argv[3], argv[4], argv[5], argv[6], argv[7]);
        if (plen <= 0 || (size_t)plen >= sizeof(payload)) {
            memzero(seed, sizeof(seed));
            fprintf(stderr, "payload too large\n");
            return 1;
        }
        ed25519_sign(sig, (const u8 *)payload, (size_t)plen, seed);
        memzero(seed, sizeof(seed));
        to_hex(sig, 64, sig_hex);

        time_t now = time(NULL);
        struct tm utc;
        gmtime_r(&now, &utc);
        strftime(ts, sizeof(ts), "%Y-%m-%dT%H:%M:%SZ", &utc);
        printf("{\"ring_id\":\"%s\",\"base\":\"%s\",\"proposal_digest\":\"%s\","
               "\"policy_version\":\"%s\",\"display_digest\":\"%s\",\"summary_digest\":\"%s\","
               "\"signature_hex\":\"%s\",\"sealed_at\":\"%s\"}\n",
               ring_id, argv[3], argv[4], argv[5], argv[6], argv[7], sig_hex, ts);
        return 0;
    }
    fprintf(stderr, "Invalid arguments\n");
    return 2;
}
