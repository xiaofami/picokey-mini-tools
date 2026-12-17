/*
 * picokey-pin-audit.c - offline, read-only numeric PIN audit for a local
 * 2 MiB Pico FIDO backup image (owned/synthetic backups only).
 *
 * Single-file C11 implementation, no external dependencies:
 *   - embedded SHA-256 (with midstate continuation)
 *   - HMAC-SHA256 (precomputed ipad/opad midstates)
 *   - HKDF-SHA256 (single-block expand, len = 32)
 *   - standard IEEE CRC-32
 *   - pthread worker shards + C11 atomics progress/stop
 *
 * Only reads the supplied backup image; never writes files or talks to a
 * device/network. Output on stdout is only the found PIN, which is sensitive.
 */

#define _POSIX_C_SOURCE 200809L

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

/*
 * Optional SHA-NI backend: x86_64 with target-attribute capable compiler
 * (GCC/Clang) and <immintrin.h>. Disabled at compile time by
 * -DPIN_AUDIT_DISABLE_SHANI, and never compiled on non-x86 targets.
 */
#if !defined(PIN_AUDIT_DISABLE_SHANI) && defined(__x86_64__) && \
    (defined(__GNUC__) || defined(__clang__))
#if defined(__has_include)
#if __has_include(<immintrin.h>)
#define PIN_AUDIT_HAVE_SHANI 1
#endif
#else
#define PIN_AUDIT_HAVE_SHANI 1
#endif
#endif

#ifdef PIN_AUDIT_HAVE_SHANI
#include <cpuid.h>
#include <immintrin.h>
#endif

#define PIN_AUDIT_VERSION "0.1.0"

/* ------------------------------------------------------------------------- */
/* Flash image layout (physical addresses in the RP2040 XIP window).         */
/* ------------------------------------------------------------------------- */

#define FLASH_BASE 0x10000000u
#define FLASH_SIZE (2u * 1024u * 1024u)
#define PHY_MARKER_OFFSET 0x100000u
#define PHY_MARKER_SIZE 24u
#define DATA_POOL_START (FLASH_BASE + FLASH_SIZE / 2u) /* 0x10100000 */
/* end_data_pool = start_rom_pool - 8 = 0x101fbfec for a 2 MiB image */
#define DATA_POOL_SENTINEL (FLASH_BASE + FLASH_SIZE - 12u - 0x4000u - 8u)
#define EF_PIN_FID 0x1080u
#define EF_PIN_PAYLOAD_SIZE 35u

/* Fixed KDF constants; DEVICE/ROOT includes an explicit trailing NUL. */
static const uint8_t KDF_SALT_NO_OTP[6] = {'N', 'O', '-', 'O', 'T', 'P'};
static const uint8_t KDF_INFO_DEVICE_ROOT[12] = {
    'D', 'E', 'V', 'I', 'C', 'E', '/', 'R', 'O', 'O', 'T', 0x00};
static const uint8_t KDF_INFO_PIN_VERIFY[10] = {
    'P', 'I', 'N', '/', 'V', 'E', 'R', 'I', 'F', 'Y'};

/* ------------------------------------------------------------------------- */
/* SHA-256 core                                                              */
/* ------------------------------------------------------------------------- */

static const uint32_t SHA256_IV[8] = {
    0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
    0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u};

static const uint32_t SHA256_K[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u,
    0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
    0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
    0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
    0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
    0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u,
    0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u,
    0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
    0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u};

static uint32_t rotr32(uint32_t x, unsigned n) {
    return (x >> n) | (x << (32u - n));
}

/* Portable scalar SHA-256 compression function; always correct fallback. */
static void sha256_compress_scalar(uint32_t state[8], const uint8_t block[64]) {
    uint32_t w[64];
    for (size_t i = 0; i < 16; i++) {
        w[i] = ((uint32_t)block[4 * i] << 24) |
               ((uint32_t)block[4 * i + 1] << 16) |
               ((uint32_t)block[4 * i + 2] << 8) |
               (uint32_t)block[4 * i + 3];
    }
    for (size_t i = 16; i < 64; i++) {
        uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^
                      (w[i - 15] >> 3);
        uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^
                      (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }

    uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
    uint32_t e = state[4], f = state[5], g = state[6], h = state[7];

    for (size_t i = 0; i < 64; i++) {
        uint32_t s1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = h + s1 + ch + SHA256_K[i] + w[i];
        uint32_t s0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = s0 + maj;

        h = g;
        g = f;
        f = e;
        e = d + t1;
        d = c;
        c = b;
        b = a;
        a = t1 + t2;
    }

    state[0] += a;
    state[1] += b;
    state[2] += c;
    state[3] += d;
    state[4] += e;
    state[5] += f;
    state[6] += g;
    state[7] += h;
}

#ifdef PIN_AUDIT_HAVE_SHANI
static int sha256_shani_enabled = 0;

/*
 * Runtime SHA-NI capability detection.
 *
 * Prefer __builtin_cpu_supports("sha") where the compiler supports that
 * feature string (Clang). GCC 9/10 reject __builtin_cpu_supports("sha") at
 * compile time ("parameter to builtin not valid: sha"), and their libgcc
 * CPU detector treats Hygon ("HygonGenuine") as an unknown vendor, leaving
 * every __builtin_cpu_supports query at 0 even when CPUID reports SHA-NI.
 * The SHA-NI compression function was cross-checked against the scalar one
 * on this Hygon CPU, so fall back to direct CPUID feature bits (SSSE3,
 * SSE4.1, SHA) when the builtin is unavailable or reports no support. Any
 * detection failure keeps the scalar path.
 */
static int sha256_detect_shani(void) {
#if defined(__clang__)
    if (__builtin_cpu_supports("sha") &&
        __builtin_cpu_supports("sse4.1") &&
        __builtin_cpu_supports("ssse3")) {
        return 1;
    }
#endif
    unsigned int eax = 0, ebx = 0, ecx = 0, edx = 0;
    if (__get_cpuid_max(0, NULL) < 7u) {
        return 0;
    }
    if (!__get_cpuid(1, &eax, &ebx, &ecx, &edx)) {
        return 0;
    }
    const unsigned int required =
        (1u << 9) |  /* SSSE3 */
        (1u << 19);  /* SSE4.1 */
    if ((ecx & required) != required) {
        return 0;
    }
    if (!__get_cpuid_count(7, 0, &eax, &ebx, &ecx, &edx)) {
        return 0;
    }
    return (ebx & (1u << 29)) != 0; /* SHA extensions */
}

/*
 * SHA-256 compression using Intel SHA extensions (SHA-NI). Message words
 * enter big-endian and are byte-swapped with PSHUFB; state words use the
 * same host-order layout as sha256_compress_scalar, so midstate continuation
 * behaves identically.
 */
__attribute__((target("sha,sse4.1,ssse3")))
static void sha256_compress_shani(uint32_t state[8], const uint8_t data[64]) {
    __m128i STATE0, STATE1;
    __m128i MSG, TMP;
    __m128i MSG0, MSG1, MSG2, MSG3;
    __m128i ABEF_SAVE, CDGH_SAVE;
    const __m128i MASK =
        _mm_set_epi64x(0x0c0d0e0f08090a0bULL, 0x0405060700010203ULL);

    /* Load initial values */
    TMP = _mm_loadu_si128((const __m128i *)&state[0]);
    STATE1 = _mm_loadu_si128((const __m128i *)&state[4]);

    TMP = _mm_shuffle_epi32(TMP, 0xB1);          /* CDAB */
    STATE1 = _mm_shuffle_epi32(STATE1, 0x1B);    /* EFGH */
    STATE0 = _mm_alignr_epi8(TMP, STATE1, 8);    /* ABEF */
    STATE1 = _mm_blend_epi16(STATE1, TMP, 0xF0); /* CDGH */

    /* Save current state */
    ABEF_SAVE = STATE0;
    CDGH_SAVE = STATE1;

    /* Rounds 0-3 */
    MSG = _mm_loadu_si128((const __m128i *)(data + 0));
    MSG0 = _mm_shuffle_epi8(MSG, MASK);
    MSG = _mm_add_epi32(
        MSG0, _mm_set_epi64x(0xE9B5DBA5B5C0FBCFULL, 0x71374491428A2F98ULL));
    STATE1 = _mm_sha256rnds2_epu32(STATE1, STATE0, MSG);
    MSG = _mm_shuffle_epi32(MSG, 0x0E);
    STATE0 = _mm_sha256rnds2_epu32(STATE0, STATE1, MSG);

    /* Rounds 4-7 */
    MSG1 = _mm_loadu_si128((const __m128i *)(data + 16));
    MSG1 = _mm_shuffle_epi8(MSG1, MASK);
    MSG = _mm_add_epi32(
        MSG1, _mm_set_epi64x(0xAB1C5ED5923F82A4ULL, 0x59F111F13956C25BULL));
    STATE1 = _mm_sha256rnds2_epu32(STATE1, STATE0, MSG);
    MSG = _mm_shuffle_epi32(MSG, 0x0E);
    STATE0 = _mm_sha256rnds2_epu32(STATE0, STATE1, MSG);
    MSG0 = _mm_sha256msg1_epu32(MSG0, MSG1);

    /* Rounds 8-11 */
    MSG2 = _mm_loadu_si128((const __m128i *)(data + 32));
    MSG2 = _mm_shuffle_epi8(MSG2, MASK);
    MSG = _mm_add_epi32(
        MSG2, _mm_set_epi64x(0x550C7DC3243185BEULL, 0x12835B01D807AA98ULL));
    STATE1 = _mm_sha256rnds2_epu32(STATE1, STATE0, MSG);
    MSG = _mm_shuffle_epi32(MSG, 0x0E);
    STATE0 = _mm_sha256rnds2_epu32(STATE0, STATE1, MSG);
    MSG1 = _mm_sha256msg1_epu32(MSG1, MSG2);

    /* Rounds 12-15 */
    MSG3 = _mm_loadu_si128((const __m128i *)(data + 48));
    MSG3 = _mm_shuffle_epi8(MSG3, MASK);
    MSG = _mm_add_epi32(
        MSG3, _mm_set_epi64x(0xC19BF1749BDC06A7ULL, 0x80DEB1FE72BE5D74ULL));
    STATE1 = _mm_sha256rnds2_epu32(STATE1, STATE0, MSG);
    TMP = _mm_alignr_epi8(MSG3, MSG2, 4);
    MSG0 = _mm_add_epi32(MSG0, TMP);
    MSG0 = _mm_sha256msg2_epu32(MSG0, MSG3);
    MSG = _mm_shuffle_epi32(MSG, 0x0E);
    STATE0 = _mm_sha256rnds2_epu32(STATE0, STATE1, MSG);
    MSG2 = _mm_sha256msg1_epu32(MSG2, MSG3);

    /* Rounds 16-19 */
    MSG = _mm_add_epi32(
        MSG0, _mm_set_epi64x(0x240CA1CC0FC19DC6ULL, 0xEFBE4786E49B69C1ULL));
    STATE1 = _mm_sha256rnds2_epu32(STATE1, STATE0, MSG);
    TMP = _mm_alignr_epi8(MSG0, MSG3, 4);
    MSG1 = _mm_add_epi32(MSG1, TMP);
    MSG1 = _mm_sha256msg2_epu32(MSG1, MSG0);
    MSG = _mm_shuffle_epi32(MSG, 0x0E);
    STATE0 = _mm_sha256rnds2_epu32(STATE0, STATE1, MSG);
    MSG3 = _mm_sha256msg1_epu32(MSG3, MSG0);

    /* Rounds 20-23 */
    MSG = _mm_add_epi32(
        MSG1, _mm_set_epi64x(0x76F988DA5CB0A9DCULL, 0x4A7484AA2DE92C6FULL));
    STATE1 = _mm_sha256rnds2_epu32(STATE1, STATE0, MSG);
    TMP = _mm_alignr_epi8(MSG1, MSG0, 4);
    MSG2 = _mm_add_epi32(MSG2, TMP);
    MSG2 = _mm_sha256msg2_epu32(MSG2, MSG1);
    MSG = _mm_shuffle_epi32(MSG, 0x0E);
    STATE0 = _mm_sha256rnds2_epu32(STATE0, STATE1, MSG);
    MSG0 = _mm_sha256msg1_epu32(MSG0, MSG1);

    /* Rounds 24-27 */
    MSG = _mm_add_epi32(
        MSG2, _mm_set_epi64x(0xBF597FC7B00327C8ULL, 0xA831C66D983E5152ULL));
    STATE1 = _mm_sha256rnds2_epu32(STATE1, STATE0, MSG);
    TMP = _mm_alignr_epi8(MSG2, MSG1, 4);
    MSG3 = _mm_add_epi32(MSG3, TMP);
    MSG3 = _mm_sha256msg2_epu32(MSG3, MSG2);
    MSG = _mm_shuffle_epi32(MSG, 0x0E);
    STATE0 = _mm_sha256rnds2_epu32(STATE0, STATE1, MSG);
    MSG1 = _mm_sha256msg1_epu32(MSG1, MSG2);

    /* Rounds 28-31 */
    MSG = _mm_add_epi32(
        MSG3, _mm_set_epi64x(0x1429296706CA6351ULL, 0xD5A79147C6E00BF3ULL));
    STATE1 = _mm_sha256rnds2_epu32(STATE1, STATE0, MSG);
    TMP = _mm_alignr_epi8(MSG3, MSG2, 4);
    MSG0 = _mm_add_epi32(MSG0, TMP);
    MSG0 = _mm_sha256msg2_epu32(MSG0, MSG3);
    MSG = _mm_shuffle_epi32(MSG, 0x0E);
    STATE0 = _mm_sha256rnds2_epu32(STATE0, STATE1, MSG);
    MSG2 = _mm_sha256msg1_epu32(MSG2, MSG3);

    /* Rounds 32-35 */
    MSG = _mm_add_epi32(
        MSG0, _mm_set_epi64x(0x53380D134D2C6DFCULL, 0x2E1B213827B70A85ULL));
    STATE1 = _mm_sha256rnds2_epu32(STATE1, STATE0, MSG);
    TMP = _mm_alignr_epi8(MSG0, MSG3, 4);
    MSG1 = _mm_add_epi32(MSG1, TMP);
    MSG1 = _mm_sha256msg2_epu32(MSG1, MSG0);
    MSG = _mm_shuffle_epi32(MSG, 0x0E);
    STATE0 = _mm_sha256rnds2_epu32(STATE0, STATE1, MSG);
    MSG3 = _mm_sha256msg1_epu32(MSG3, MSG0);

    /* Rounds 36-39 */
    MSG = _mm_add_epi32(
        MSG1, _mm_set_epi64x(0x92722C8581C2C92EULL, 0x766A0ABB650A7354ULL));
    STATE1 = _mm_sha256rnds2_epu32(STATE1, STATE0, MSG);
    TMP = _mm_alignr_epi8(MSG1, MSG0, 4);
    MSG2 = _mm_add_epi32(MSG2, TMP);
    MSG2 = _mm_sha256msg2_epu32(MSG2, MSG1);
    MSG = _mm_shuffle_epi32(MSG, 0x0E);
    STATE0 = _mm_sha256rnds2_epu32(STATE0, STATE1, MSG);
    MSG0 = _mm_sha256msg1_epu32(MSG0, MSG1);

    /* Rounds 40-43 */
    MSG = _mm_add_epi32(
        MSG2, _mm_set_epi64x(0xC76C51A3C24B8B70ULL, 0xA81A664BA2BFE8A1ULL));
    STATE1 = _mm_sha256rnds2_epu32(STATE1, STATE0, MSG);
    TMP = _mm_alignr_epi8(MSG2, MSG1, 4);
    MSG3 = _mm_add_epi32(MSG3, TMP);
    MSG3 = _mm_sha256msg2_epu32(MSG3, MSG2);
    MSG = _mm_shuffle_epi32(MSG, 0x0E);
    STATE0 = _mm_sha256rnds2_epu32(STATE0, STATE1, MSG);
    MSG1 = _mm_sha256msg1_epu32(MSG1, MSG2);

    /* Rounds 44-47 */
    MSG = _mm_add_epi32(
        MSG3, _mm_set_epi64x(0x106AA070F40E3585ULL, 0xD6990624D192E819ULL));
    STATE1 = _mm_sha256rnds2_epu32(STATE1, STATE0, MSG);
    TMP = _mm_alignr_epi8(MSG3, MSG2, 4);
    MSG0 = _mm_add_epi32(MSG0, TMP);
    MSG0 = _mm_sha256msg2_epu32(MSG0, MSG3);
    MSG = _mm_shuffle_epi32(MSG, 0x0E);
    STATE0 = _mm_sha256rnds2_epu32(STATE0, STATE1, MSG);
    MSG2 = _mm_sha256msg1_epu32(MSG2, MSG3);

    /* Rounds 48-51 */
    MSG = _mm_add_epi32(
        MSG0, _mm_set_epi64x(0x34B0BCB52748774CULL, 0x1E376C0819A4C116ULL));
    STATE1 = _mm_sha256rnds2_epu32(STATE1, STATE0, MSG);
    TMP = _mm_alignr_epi8(MSG0, MSG3, 4);
    MSG1 = _mm_add_epi32(MSG1, TMP);
    MSG1 = _mm_sha256msg2_epu32(MSG1, MSG0);
    MSG = _mm_shuffle_epi32(MSG, 0x0E);
    STATE0 = _mm_sha256rnds2_epu32(STATE0, STATE1, MSG);
    MSG3 = _mm_sha256msg1_epu32(MSG3, MSG0);

    /* Rounds 52-55 */
    MSG = _mm_add_epi32(
        MSG1, _mm_set_epi64x(0x682E6FF35B9CCA4FULL, 0x4ED8AA4A391C0CB3ULL));
    STATE1 = _mm_sha256rnds2_epu32(STATE1, STATE0, MSG);
    TMP = _mm_alignr_epi8(MSG1, MSG0, 4);
    MSG2 = _mm_add_epi32(MSG2, TMP);
    MSG2 = _mm_sha256msg2_epu32(MSG2, MSG1);
    MSG = _mm_shuffle_epi32(MSG, 0x0E);
    STATE0 = _mm_sha256rnds2_epu32(STATE0, STATE1, MSG);

    /* Rounds 56-59 */
    MSG = _mm_add_epi32(
        MSG2, _mm_set_epi64x(0x8CC7020884C87814ULL, 0x78A5636F748F82EEULL));
    STATE1 = _mm_sha256rnds2_epu32(STATE1, STATE0, MSG);
    TMP = _mm_alignr_epi8(MSG2, MSG1, 4);
    MSG3 = _mm_add_epi32(MSG3, TMP);
    MSG3 = _mm_sha256msg2_epu32(MSG3, MSG2);
    MSG = _mm_shuffle_epi32(MSG, 0x0E);
    STATE0 = _mm_sha256rnds2_epu32(STATE0, STATE1, MSG);

    /* Rounds 60-63 */
    MSG = _mm_add_epi32(
        MSG3, _mm_set_epi64x(0xC67178F2BEF9A3F7ULL, 0xA4506CEB90BEFFFAULL));
    STATE1 = _mm_sha256rnds2_epu32(STATE1, STATE0, MSG);
    MSG = _mm_shuffle_epi32(MSG, 0x0E);
    STATE0 = _mm_sha256rnds2_epu32(STATE0, STATE1, MSG);

    /* Combine state */
    STATE0 = _mm_add_epi32(STATE0, ABEF_SAVE);
    STATE1 = _mm_add_epi32(STATE1, CDGH_SAVE);

    TMP = _mm_shuffle_epi32(STATE0, 0x1B);       /* FEBA */
    STATE1 = _mm_shuffle_epi32(STATE1, 0xB1);    /* DCHG */
    STATE0 = _mm_blend_epi16(TMP, STATE1, 0xF0); /* DCBA */
    STATE1 = _mm_alignr_epi8(STATE1, TMP, 8);    /* HGFE */

    _mm_storeu_si128((__m128i *)&state[0], STATE0);
    _mm_storeu_si128((__m128i *)&state[4], STATE1);
}
#endif /* PIN_AUDIT_HAVE_SHANI */

/* SHA-256 compression backend dispatch (selected once at startup). */
static void sha256_compress(uint32_t state[8], const uint8_t block[64]) {
#ifdef PIN_AUDIT_HAVE_SHANI
    if (sha256_shani_enabled) {
        sha256_compress_shani(state, block);
        return;
    }
#endif
    sha256_compress_scalar(state, block);
}

static void sha256_backend_init(void) {
#ifdef PIN_AUDIT_HAVE_SHANI
    sha256_shani_enabled = sha256_detect_shani();
#endif
}

static const char *sha256_backend_name(void) {
#ifdef PIN_AUDIT_HAVE_SHANI
    return sha256_shani_enabled ? "sha-ni" : "scalar";
#else
    return "scalar";
#endif
}

static void store_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

static void store_be64(uint8_t *p, uint64_t v) {
    for (unsigned i = 0; i < 8; i++) {
        p[i] = (uint8_t)(v >> (56u - 8u * i));
    }
}

static void store_state_be(const uint32_t state[8], uint8_t out[32]) {
    for (size_t i = 0; i < 8; i++) {
        store_be32(out + 4 * i, state[i]);
    }
}

/* Streaming SHA-256 context; supports continuation from a midstate. */
typedef struct {
    uint32_t state[8];
    uint64_t total; /* bytes of message absorbed so far (excludes padding) */
    uint8_t buf[64];
    size_t buflen;
} sha256_ctx;

static void sha256_init(sha256_ctx *ctx) {
    memcpy(ctx->state, SHA256_IV, sizeof(ctx->state));
    ctx->total = 0;
    ctx->buflen = 0;
}

/* Continue from a compressed midstate after bytes_consumed message bytes. */
static void sha256_midstate_init(sha256_ctx *ctx, const uint32_t midstate[8],
                                 uint64_t bytes_consumed) {
    memcpy(ctx->state, midstate, sizeof(ctx->state));
    ctx->total = bytes_consumed;
    ctx->buflen = 0;
}

static void sha256_update(sha256_ctx *ctx, const uint8_t *data, size_t len) {
    ctx->total += (uint64_t)len;
    while (len > 0) {
        size_t space = sizeof(ctx->buf) - ctx->buflen;
        size_t take = len < space ? len : space;
        memcpy(ctx->buf + ctx->buflen, data, take);
        ctx->buflen += take;
        data += take;
        len -= take;
        if (ctx->buflen == sizeof(ctx->buf)) {
            sha256_compress(ctx->state, ctx->buf);
            ctx->buflen = 0;
        }
    }
}

static void sha256_final(sha256_ctx *ctx, uint8_t out[32]) {
    uint64_t bits = ctx->total * 8u;
    size_t i = ctx->buflen;
    ctx->buf[i++] = 0x80;
    if (i > 56) {
        memset(ctx->buf + i, 0, 64 - i);
        sha256_compress(ctx->state, ctx->buf);
        memset(ctx->buf, 0, 56);
    } else {
        memset(ctx->buf + i, 0, 56 - i);
    }
    store_be64(ctx->buf + 56, bits);
    sha256_compress(ctx->state, ctx->buf);
    store_state_be(ctx->state, out);
}

static void sha256_hash(const uint8_t *data, size_t len, uint8_t out[32]) {
    sha256_ctx ctx;
    sha256_init(&ctx);
    sha256_update(&ctx, data, len);
    sha256_final(&ctx, out);
}

/*
 * Finish a message whose final partial block fits in <= 55 bytes, starting
 * from midstate (or IV). total_bytes is the complete message length including
 * any already-compressed 64-byte blocks and this final fragment.
 */
static void sha256_finish_short(uint32_t state[8], const uint8_t *data,
                                size_t len, uint64_t total_bytes,
                                uint8_t out[32]) {
    uint8_t block[64];
    memset(block, 0, sizeof(block));
    memcpy(block, data, len);
    block[len] = 0x80;
    store_be64(block + 56, total_bytes * 8u);
    sha256_compress(state, block);
    store_state_be(state, out);
}

/* ------------------------------------------------------------------------- */
/* HMAC-SHA256 / HKDF-SHA256                                                 */
/* ------------------------------------------------------------------------- */

typedef struct {
    uint32_t istate[8]; /* state after compressing the 64-byte ipad block */
    uint32_t ostate[8]; /* state after compressing the 64-byte opad block */
} hmac_mid;

static void hmac_pad_blocks(const uint8_t *key, size_t key_len,
                            uint8_t ipad[64], uint8_t opad[64]) {
    uint8_t k[64];
    memset(k, 0, sizeof(k));
    if (key_len > 64) {
        sha256_hash(key, key_len, k);
    } else {
        memcpy(k, key, key_len);
    }
    for (size_t i = 0; i < 64; i++) {
        ipad[i] = (uint8_t)(k[i] ^ 0x36u);
        opad[i] = (uint8_t)(k[i] ^ 0x5cu);
    }
}

static void hmac_mid_init(hmac_mid *m, const uint8_t *key, size_t key_len) {
    uint8_t ipad[64], opad[64];
    hmac_pad_blocks(key, key_len, ipad, opad);
    memcpy(m->istate, SHA256_IV, sizeof(m->istate));
    sha256_compress(m->istate, ipad);
    memcpy(m->ostate, SHA256_IV, sizeof(m->ostate));
    sha256_compress(m->ostate, opad);
}

/* Generic HMAC over an arbitrary-length message using a precomputed midstate. */
static void hmac_mid_update(const hmac_mid *m, const uint8_t *msg, size_t len,
                            uint8_t out[32]) {
    uint8_t inner[32];
    sha256_ctx ctx;
    sha256_midstate_init(&ctx, m->istate, 64);
    sha256_update(&ctx, msg, len);
    sha256_final(&ctx, inner);

    sha256_midstate_init(&ctx, m->ostate, 64);
    sha256_update(&ctx, inner, 32);
    sha256_final(&ctx, out);
}

/*
 * Fast HMAC for messages <= 55 bytes: exactly two compression calls after
 * the precomputed ipad/opad midstates (one inner block, one outer block).
 */
static void hmac_mid_short(const hmac_mid *m, const uint8_t *msg, size_t len,
                           uint8_t out[32]) {
    uint32_t st[8];
    uint8_t inner[32];
    memcpy(st, m->istate, sizeof(st));
    sha256_finish_short(st, msg, len, 64u + (uint64_t)len, inner);
    memcpy(st, m->ostate, sizeof(st));
    sha256_finish_short(st, inner, 32, 64u + 32u, out);
}

static void hmac_sha256(const uint8_t *key, size_t key_len, const uint8_t *msg,
                        size_t msg_len, uint8_t out[32]) {
    hmac_mid m;
    hmac_mid_init(&m, key, key_len);
    hmac_mid_update(&m, msg, msg_len, out);
}

/*
 * HKDF-SHA256 with output length 32: PRK = HMAC(salt, ikm),
 * OKM = HMAC(PRK, info || 0x01). Returns -1 if info is too long for the
 * single-block helper buffer (all callers use short fixed info strings).
 */
static int hkdf_sha256_len32(const uint8_t *salt, size_t salt_len,
                             const uint8_t *ikm, size_t ikm_len,
                             const uint8_t *info, size_t info_len,
                             uint8_t out[32]) {
    uint8_t prk[32];
    uint8_t msg[64];
    if (info_len > sizeof(msg) - 1) {
        return -1;
    }
    hmac_sha256(salt, salt_len, ikm, ikm_len, prk);
    memcpy(msg, info, info_len);
    msg[info_len] = 0x01;
    hmac_sha256(prk, 32, msg, info_len + 1, out);
    return 0;
}

/* ------------------------------------------------------------------------- */
/* CRC-32 (IEEE 802.3, reflected polynomial 0xEDB88320)                      */
/* ------------------------------------------------------------------------- */

static uint32_t crc32_ieee(const uint8_t *data, size_t len) {
    uint32_t crc = 0xffffffffu;
    for (size_t i = 0; i < len; i++) {
        crc ^= data[i];
        for (unsigned b = 0; b < 8; b++) {
            crc = (crc >> 1) ^ ((crc & 1u) ? 0xedb88320u : 0u);
        }
    }
    return crc ^ 0xffffffffu;
}

/* ------------------------------------------------------------------------- */
/* Backup image parsing                                                      */
/* ------------------------------------------------------------------------- */

static uint16_t rd_le16(const uint8_t *p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t rd_le32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static int err_msg(const char *msg) {
    fprintf(stderr, "error: %s\n", msg);
    return -1;
}

typedef struct {
    size_t pin_len;
    uint8_t serial_hash[32];
    uint8_t kbase[32];
    uint8_t verifier[32];
} backup_info;

static int parse_image(const uint8_t *img, backup_info *out) {
    const uint8_t *marker = img + PHY_MARKER_OFFSET;
    if (memcmp(marker, "SYEKOCIP", 8) != 0) {
        return err_msg("invalid phy marker magic");
    }
    if (rd_le16(marker + 8) != 1u) {
        return err_msg("unsupported phy marker version");
    }
    if (rd_le32(marker + 20) != crc32_ieee(marker, 20)) {
        return err_msg("phy marker CRC mismatch");
    }

    uint8_t serial_hash[32];
    uint8_t kbase[32];
    sha256_hash(marker + 12, 8, serial_hash);
    if (hkdf_sha256_len32(KDF_SALT_NO_OTP, sizeof(KDF_SALT_NO_OTP),
                          serial_hash, sizeof(serial_hash),
                          KDF_INFO_DEVICE_ROOT, sizeof(KDF_INFO_DEVICE_ROOT),
                          kbase) != 0) {
        return err_msg("key derivation failed");
    }

    const uint8_t *sentinel = img + (DATA_POOL_SENTINEL - FLASH_BASE);
    uint32_t ptr = rd_le32(sentinel);
    const uint64_t max_records =
        (uint64_t)(DATA_POOL_SENTINEL - DATA_POOL_START) / 12u + 1u;
    int found = 0;

    for (uint64_t n = 0; ptr != 0; n++) {
        if (n >= max_records) {
            return err_msg("data pool record chain too long or cyclic");
        }
        if (ptr < DATA_POOL_START || ptr >= DATA_POOL_SENTINEL) {
            return err_msg("record pointer out of data pool range");
        }
        uint64_t avail = (uint64_t)(DATA_POOL_SENTINEL - ptr);
        if (avail < 12u) {
            return err_msg("record header out of data pool range");
        }
        const uint8_t *rec = img + (ptr - FLASH_BASE);
        uint32_t next = rd_le32(rec);
        uint16_t fid = rd_le16(rec + 8);
        uint16_t len16 = rd_le16(rec + 10);

        size_t hdr = 12;
        uint64_t plen = len16;
        size_t payload_off = 12;
        if (len16 == 0xffffu) {
            if (avail < 16u) {
                return err_msg("extended record header out of data pool range");
            }
            hdr = 16;
            plen = (uint64_t)rd_le32(rec + 12);
            payload_off = 16;
        }
        if (plen > avail - hdr) {
            return err_msg("record payload out of data pool range");
        }
        if (fid == EF_PIN_FID) {
            if (plen != EF_PIN_PAYLOAD_SIZE) {
                if (plen == 34u) {
                    return err_msg("legacy 34-byte EF_PIN format is not supported");
                }
                return err_msg("unsupported EF_PIN payload length");
            }
            const uint8_t *payload = rec + payload_off;
            if (payload[2] != 1u) {
                return err_msg("unsupported EF_PIN format version");
            }
            uint8_t pin_len = payload[1];
            if (pin_len < 1u || pin_len > 18u) {
                return err_msg("EF_PIN PIN length out of range");
            }
            out->pin_len = (size_t)pin_len;
            memcpy(out->serial_hash, serial_hash, sizeof(serial_hash));
            memcpy(out->kbase, kbase, sizeof(kbase));
            memcpy(out->verifier, payload + 3, 32);
            found = 1;
            break;
        }
        ptr = next;
    }

    if (!found) {
        return err_msg("EF_PIN record not found in data pool");
    }
    return 0;
}

static int load_backup(const char *path, backup_info *out) {
    /* Read-only open; never create or modify the backup file. */
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        fprintf(stderr, "error: cannot open backup file: %s\n", strerror(errno));
        return -1;
    }
    struct stat st;
    if (fstat(fd, &st) != 0) {
        fprintf(stderr, "error: cannot stat backup file: %s\n", strerror(errno));
        close(fd);
        return -1;
    }
    if (!S_ISREG(st.st_mode)) {
        err_msg("backup path is not a regular file");
        close(fd);
        return -1;
    }
    if (st.st_size != (off_t)FLASH_SIZE) {
        err_msg("backup file must be exactly 2 MiB");
        close(fd);
        return -1;
    }
    void *map = mmap(NULL, (size_t)FLASH_SIZE, PROT_READ, MAP_PRIVATE, fd, 0);
    if (map == MAP_FAILED) {
        fprintf(stderr, "error: cannot map backup file: %s\n", strerror(errno));
        close(fd);
        return -1;
    }
    close(fd);
    int rc = parse_image((const uint8_t *)map, out);
    munmap(map, (size_t)FLASH_SIZE);
    return rc;
}

/* ------------------------------------------------------------------------- */
/* Candidate verification                                                    */
/* ------------------------------------------------------------------------- */

typedef struct {
    size_t pin_len;
    uint8_t expected[32];
    hmac_mid kbase_mid;
    hmac_mid serial_mid;
} search_ctx;

static int ct_equal(const uint8_t *a, const uint8_t *b, size_t n) {
    volatile uint8_t diff = 0;
    for (size_t i = 0; i < n; i++) {
        diff = (uint8_t)(diff | (a[i] ^ b[i]));
    }
    return diff == 0;
}

/*
 * Full per-candidate KDF chain (9 SHA-256 compressions per candidate):
 *   pin16    = SHA256(pin)[:16]
 *   kver     = HMAC(kbase, pin16)
 *   prk      = HMAC(serial_hash, kver)          (HKDF extract)
 *   verifier = HMAC(prk, "PIN/VERIFY" || 0x01)  (HKDF expand, len 32)
 */
static int verify_candidate(const search_ctx *ctx, const uint8_t *pin) {
    uint8_t digest[32];
    uint8_t pin16[16];
    uint8_t kver[32];
    uint8_t prk[32];
    uint8_t t1[sizeof(KDF_INFO_PIN_VERIFY) + 1];
    uint8_t verifier[32];

    uint32_t state[8];
    memcpy(state, SHA256_IV, sizeof(state));
    sha256_finish_short(state, pin, ctx->pin_len, (uint64_t)ctx->pin_len,
                        digest);
    memcpy(pin16, digest, sizeof(pin16));

    hmac_mid_short(&ctx->kbase_mid, pin16, sizeof(pin16), kver);
    hmac_mid_short(&ctx->serial_mid, kver, sizeof(kver), prk);

    memcpy(t1, KDF_INFO_PIN_VERIFY, sizeof(KDF_INFO_PIN_VERIFY));
    t1[sizeof(KDF_INFO_PIN_VERIFY)] = 0x01;
    hmac_mid expand_mid;
    hmac_mid_init(&expand_mid, prk, sizeof(prk));
    hmac_mid_short(&expand_mid, t1, sizeof(t1), verifier);

    return ct_equal(verifier, ctx->expected, sizeof(verifier));
}

/* ------------------------------------------------------------------------- */
/* Worker sharding / progress / CLI                                          */
/* ------------------------------------------------------------------------- */

typedef struct {
    const search_ctx *crypto;
    size_t pin_len;
    uint64_t shard_start;
    uint64_t count;
    _Atomic uint64_t *progress;
    _Atomic int *stop;
    _Atomic int *finished;
    _Atomic int *found_claimed;
    _Atomic uint64_t *found_index;
} worker_arg;

static void init_pin_digits(uint8_t digits[18], size_t len, uint64_t value) {
    for (size_t i = len; i-- > 0;) {
        digits[i] = (uint8_t)('0' + (value % 10u));
        value /= 10u;
    }
}

static void increment_pin_digits(uint8_t digits[18], size_t len) {
    for (size_t i = len; i-- > 0;) {
        if (digits[i] < (uint8_t)'9') {
            digits[i]++;
            break;
        }
        digits[i] = (uint8_t)'0';
    }
}

#define PROGRESS_BATCH 256u

static void *worker_main(void *opaque) {
    worker_arg *a = (worker_arg *)opaque;
    uint8_t pin[18];
    init_pin_digits(pin, a->pin_len, a->shard_start);

    uint64_t local_done = 0;
    uint64_t batch = 0;

    for (uint64_t i = 0; i < a->count; i++) {
        if (verify_candidate(a->crypto, pin)) {
            int expected = 0;
            if (atomic_compare_exchange_strong_explicit(
                    a->found_claimed, &expected, 1, memory_order_relaxed,
                    memory_order_relaxed)) {
                atomic_store_explicit(a->found_index, a->shard_start + i,
                                      memory_order_relaxed);
            }
            local_done++;
            atomic_store_explicit(a->stop, 1, memory_order_release);
            break;
        }
        local_done++;
        if (i + 1 < a->count) {
            increment_pin_digits(pin, a->pin_len);
        }
        if (++batch >= PROGRESS_BATCH) {
            if (local_done != 0) {
                atomic_fetch_add_explicit(a->progress, local_done,
                                          memory_order_relaxed);
                local_done = 0;
            }
            batch = 0;
            if (atomic_load_explicit(a->stop, memory_order_relaxed) != 0) {
                break;
            }
        }
    }

    if (local_done != 0) {
        atomic_fetch_add_explicit(a->progress, local_done, memory_order_relaxed);
    }
    atomic_fetch_add_explicit(a->finished, 1, memory_order_release);
    return NULL;
}

static double now_seconds(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0.0;
    }
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1000000000.0;
}

static void print_progress(double start_s, double now_s, uint64_t done,
                           uint64_t total) {
    double elapsed = now_s - start_s;
    if (elapsed < 0.0) {
        elapsed = 0.0;
    }
    double rate = elapsed > 0.0 ? (double)done / elapsed : 0.0;
    uint64_t left = done < total ? total - done : 0;
    double eta = rate > 0.0 ? (double)left / rate : 0.0;
    double pct = total > 0 ? 100.0 * (double)done / (double)total : 100.0;
    fprintf(stderr,
            "progress: %" PRIu64 "/%" PRIu64 " (%.2f%%) rate: %.1f pins/s "
            "elapsed: %.2fs eta: %.2fs\n",
            done, total, pct, rate, elapsed, eta);
    fflush(stderr);
}

typedef struct {
    int help;
    int version;
    int quiet;
    int threads_set;
    unsigned threads;
    int start_set;
    int end_set;
    uint64_t start;
    uint64_t end;
    const char *path;
} cli_opts;

static int parse_u64(const char *s, uint64_t *out) {
    if (s == NULL || *s == '\0') {
        return -1;
    }
    uint64_t value = 0;
    for (const char *p = s; *p != '\0'; p++) {
        if (*p < '0' || *p > '9') {
            return -1;
        }
        uint64_t digit = (uint64_t)(*p - '0');
        if (value > (UINT64_MAX - digit) / 10u) {
            return -1;
        }
        value = value * 10u + digit;
    }
    *out = value;
    return 0;
}

static void print_usage(FILE *f) {
    fputs("Usage: picokey-pin-audit [OPTIONS] BACKUP.bin\n"
          "\n"
          "Offline, read-only numeric PIN audit for a local 2 MiB Pico FIDO\n"
          "backup image (use only on owned or synthetic backups).\n"
          "\n"
          "Options:\n"
          "  --threads N   Worker threads, 1..256 (default: online CPUs)\n"
          "  --start N     First PIN index to test, inclusive (default: 0)\n"
          "  --end N       Last PIN index to test, inclusive\n"
          "                (default: 10^pin_length - 1)\n"
          "  --quiet       Suppress stderr progress and completion summary\n"
          "  --help        Show this help and exit\n"
          "  --version     Show version and SHA-256 backend, then exit\n"
          "\n"
          "Exit codes: 0 found, 1 error, 2 exhausted, 130 interrupted.\n",
          f);
}

/* Returns 0 to continue, 1 after help/version handled, -1 on error. */
static int parse_args(int argc, char **argv, cli_opts *o) {
    memset(o, 0, sizeof(*o));
    for (int i = 1; i < argc; i++) {
        const char *arg = argv[i];
        if (strcmp(arg, "--help") == 0) {
            o->help = 1;
        } else if (strcmp(arg, "--version") == 0) {
            o->version = 1;
        } else if (strcmp(arg, "--quiet") == 0) {
            o->quiet = 1;
        } else if (strcmp(arg, "--threads") == 0) {
            if (++i >= argc) {
                err_msg("missing value for --threads");
                return -1;
            }
            uint64_t value;
            if (parse_u64(argv[i], &value) != 0 || value < 1u || value > 256u) {
                err_msg("invalid value for --threads (expected 1..256)");
                return -1;
            }
            o->threads = (unsigned)value;
            o->threads_set = 1;
        } else if (strcmp(arg, "--start") == 0) {
            if (++i >= argc) {
                err_msg("missing value for --start");
                return -1;
            }
            if (parse_u64(argv[i], &o->start) != 0) {
                err_msg("invalid value for --start (expected unsigned decimal)");
                return -1;
            }
            o->start_set = 1;
        } else if (strcmp(arg, "--end") == 0) {
            if (++i >= argc) {
                err_msg("missing value for --end");
                return -1;
            }
            if (parse_u64(argv[i], &o->end) != 0) {
                err_msg("invalid value for --end (expected unsigned decimal)");
                return -1;
            }
            o->end_set = 1;
        } else if (arg[0] == '-' && arg[1] != '\0') {
            err_msg("unknown option");
            return -1;
        } else {
            if (o->path != NULL) {
                err_msg("too many backup file arguments");
                return -1;
            }
            o->path = arg;
        }
    }

    if (o->help) {
        print_usage(stdout);
        return 1;
    }
    if (o->version) {
        printf("picokey-pin-audit %s\nsha256: %s\n", PIN_AUDIT_VERSION,
               sha256_backend_name());
        return 1;
    }
    if (o->path == NULL) {
        err_msg("missing backup file argument");
        return -1;
    }
    return 0;
}

static unsigned default_thread_count(void) {
    long n = sysconf(_SC_NPROCESSORS_ONLN);
    if (n < 1) {
        n = 1;
    }
    if (n > 256) {
        n = 256;
    }
    return (unsigned)n;
}

static int run_search(const backup_info *info, uint64_t start, uint64_t end,
                      unsigned thread_count, int quiet) {
    search_ctx crypto;
    crypto.pin_len = info->pin_len;
    memcpy(crypto.expected, info->verifier, sizeof(crypto.expected));
    hmac_mid_init(&crypto.kbase_mid, info->kbase, sizeof(info->kbase));
    hmac_mid_init(&crypto.serial_mid, info->serial_hash,
                  sizeof(info->serial_hash));

    uint64_t total = end - start + 1u;
    if ((uint64_t)thread_count > total) {
        thread_count = (unsigned)total;
    }
    unsigned nthreads = thread_count;

    pthread_t *tids = calloc(nthreads, sizeof(*tids));
    worker_arg *args = calloc(nthreads, sizeof(*args));
    if (tids == NULL || args == NULL) {
        free(tids);
        free(args);
        fprintf(stderr, "error: out of memory\n");
        return -1;
    }

    _Atomic uint64_t progress;
    _Atomic uint64_t found_index;
    _Atomic int stop;
    _Atomic int finished;
    _Atomic int found_claimed;
    atomic_init(&progress, 0);
    atomic_init(&found_index, 0);
    atomic_init(&stop, 0);
    atomic_init(&finished, 0);
    atomic_init(&found_claimed, 0);

    uint64_t base = total / nthreads;
    uint64_t rem = total % nthreads;
    uint64_t cursor = start;
    for (unsigned i = 0; i < nthreads; i++) {
        uint64_t shard = base + (i < rem ? 1u : 0u);
        args[i].crypto = &crypto;
        args[i].pin_len = info->pin_len;
        args[i].shard_start = cursor;
        args[i].count = shard;
        args[i].progress = &progress;
        args[i].stop = &stop;
        args[i].finished = &finished;
        args[i].found_claimed = &found_claimed;
        args[i].found_index = &found_index;
        cursor += shard;
    }

    double start_s = now_seconds();
    unsigned created = 0;
    for (; created < nthreads; created++) {
        int rc = pthread_create(&tids[created], NULL, worker_main, &args[created]);
        if (rc != 0) {
            break;
        }
    }
    if (created < nthreads) {
        atomic_store_explicit(&stop, 1, memory_order_release);
        for (unsigned i = 0; i < created; i++) {
            pthread_join(tids[i], NULL);
        }
        free(tids);
        free(args);
        fprintf(stderr, "error: failed to create worker thread\n");
        return -1;
    }

    if (quiet) {
        for (unsigned i = 0; i < nthreads; i++) {
            pthread_join(tids[i], NULL);
        }
    } else {
        double last_print = start_s;
        const struct timespec poll_delay = {0, 50000000L}; /* 50 ms */
        for (;;) {
            if (atomic_load_explicit(&finished, memory_order_acquire) >=
                (int)nthreads) {
                break;
            }
            if (atomic_load_explicit(&stop, memory_order_acquire) != 0) {
                break;
            }
            double now = now_seconds();
            if (now - last_print >= 0.5) {
                print_progress(start_s, now,
                               atomic_load_explicit(&progress,
                                                    memory_order_relaxed),
                               total);
                last_print = now;
            }
            (void)nanosleep(&poll_delay, NULL);
        }
        for (unsigned i = 0; i < nthreads; i++) {
            pthread_join(tids[i], NULL);
        }
    }

    int found = atomic_load_explicit(&found_claimed, memory_order_relaxed) != 0;
    uint64_t done = atomic_load_explicit(&progress, memory_order_relaxed);
    double elapsed = now_seconds() - start_s;
    if (elapsed < 0.0) {
        elapsed = 0.0;
    }
    if (!quiet) {
        if (found) {
            fprintf(stderr, "done: %" PRIu64 " candidates, found, %.2fs\n",
                    done, elapsed);
        } else {
            fprintf(stderr,
                    "done: %" PRIu64 "/%" PRIu64 " candidates, not found, %.2fs\n",
                    done, total, elapsed);
        }
        fflush(stderr);
    }

    int exit_code;
    if (found) {
        uint64_t idx = atomic_load_explicit(&found_index, memory_order_relaxed);
        char pin_out[19];
        for (size_t i = info->pin_len; i-- > 0;) {
            pin_out[i] = (char)('0' + (idx % 10u));
            idx /= 10u;
        }
        pin_out[info->pin_len] = '\0';
        printf("FOUND PIN: %s\n", pin_out);
        fflush(stdout);
        exit_code = 0;
    } else {
        exit_code = 2;
    }

    free(tids);
    free(args);
    return exit_code;
}

int main(int argc, char **argv) {
    sha256_backend_init();
    cli_opts opts;
    int pr = parse_args(argc, argv, &opts);
    if (pr > 0) {
        return 0;
    }
    if (pr < 0) {
        return 1;
    }

    backup_info info;
    if (load_backup(opts.path, &info) != 0) {
        return 1;
    }

    uint64_t max_index = 0;
    for (size_t i = 0; i < info.pin_len; i++) {
        max_index = max_index * 10u + 9u;
    }
    uint64_t start = opts.start_set ? opts.start : 0;
    uint64_t end = opts.end_set ? opts.end : max_index;
    if (start > end) {
        err_msg("invalid range: --start must not exceed --end");
        return 1;
    }
    if (start > max_index || end > max_index) {
        err_msg("invalid range: bounds exceed the PIN search space");
        return 1;
    }

    unsigned threads = opts.threads_set ? opts.threads : default_thread_count();
    int rc = run_search(&info, start, end, threads, opts.quiet);
    if (rc < 0) {
        return 1;
    }
    return rc;
}
