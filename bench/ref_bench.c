/*
 * Reference ChaCha20 (RFC 8439) verification & throughput baseline:
 *   1. Scalar C (exact model of scalar/src/lib.rt)
 *   2. 4-block horizontal AVX2 (exact model of avx2/specs/Kernel.antt:
 *      vpshufb 16/8-bit rotates, vpshufd 0x39/0x4e/0x93 diagonal shuffles, zero spills)
 *   3. OpenSSL EVP_chacha20 (if linked with -lcrypto)
 */
#define _POSIX_C_SOURCE 200809L
#include <immintrin.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifdef HAVE_OPENSSL
#include <openssl/evp.h>
#endif

static inline uint32_t load_le32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static inline void store_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v);
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

static inline uint32_t rotl32(uint32_t x, int k) {
    return (x << k) | (x >> (32 - k));
}

#define QR(a, b, c, d)            \
    do {                          \
        a += b; d ^= a; d = rotl32(d, 16); \
        c += d; b ^= c; b = rotl32(b, 12); \
        a += b; d ^= a; d = rotl32(d, 8);  \
        c += d; b ^= c; b = rotl32(b, 7);  \
    } while (0)

static void chacha20_block_scalar(const uint8_t key[32], uint32_t counter,
                                  const uint8_t nonce[12], uint8_t out[64]) {
    uint32_t init[16] = {
        0x61707865u, 0x3320646eu, 0x79622d32u, 0x6b206574u,
        load_le32(key + 0),  load_le32(key + 4),
        load_le32(key + 8),  load_le32(key + 12),
        load_le32(key + 16), load_le32(key + 20),
        load_le32(key + 24), load_le32(key + 28),
        counter,
        load_le32(nonce + 0), load_le32(nonce + 4), load_le32(nonce + 8)
    };
    uint32_t s[16];
    memcpy(s, init, sizeof(s));
    for (int r = 0; r < 10; r++) {
        QR(s[0], s[4], s[8],  s[12]);
        QR(s[1], s[5], s[9],  s[13]);
        QR(s[2], s[6], s[10], s[14]);
        QR(s[3], s[7], s[11], s[15]);
        QR(s[0], s[5], s[10], s[15]);
        QR(s[1], s[6], s[11], s[12]);
        QR(s[2], s[7], s[8],  s[13]);
        QR(s[3], s[4], s[9],  s[14]);
    }
    for (int i = 0; i < 16; i++) {
        store_le32(out + 4 * i, s[i] + init[i]);
    }
}

static void chacha20_xor_scalar(const uint8_t key[32], uint32_t counter,
                                const uint8_t nonce[12], uint8_t *data, size_t len) {
    uint8_t ks[64];
    size_t off = 0;
    while (off < len) {
        chacha20_block_scalar(key, counter, nonce, ks);
        size_t chunk = (len - off < 64) ? (len - off) : 64;
        for (size_t i = 0; i < chunk; i++) {
            data[off + i] ^= ks[i];
        }
        off += chunk;
        counter += 1;
    }
}

/* 4-block interleaved horizontal AVX2 (256 bytes/iter, 16 YMM regs, zero spills). */
static void chacha20_xor_avx2_4x(const uint8_t key[32], uint32_t counter,
                                 const uint8_t nonce[12], uint8_t *data, size_t len) {
    const __m256i rot16 = _mm256_setr_epi8(
        2, 3, 0, 1,  6, 7, 4, 5,  10, 11, 8, 9,  14, 15, 12, 13,
        2, 3, 0, 1,  6, 7, 4, 5,  10, 11, 8, 9,  14, 15, 12, 13);
    const __m256i rot8 = _mm256_setr_epi8(
        3, 0, 1, 2,  7, 4, 5, 6,  11, 8, 9, 10,  15, 12, 13, 14,
        3, 0, 1, 2,  7, 4, 5, 6,  11, 8, 9, 10,  15, 12, 13, 14);
    const __m256i add2 = _mm256_setr_epi32(2, 0, 0, 0, 2, 0, 0, 0);
    const __m256i add4 = _mm256_setr_epi32(4, 0, 0, 0, 4, 0, 0, 0);

    __m128i r0_128 = _mm_setr_epi32(0x61707865, 0x3320646e, 0x79622d32, 0x6b206574);
    __m128i r1_128 = _mm_loadu_si128((const __m128i *)(key + 0));
    __m128i r2_128 = _mm_loadu_si128((const __m128i *)(key + 16));
    uint32_t n0 = load_le32(nonce + 0);
    uint32_t n1 = load_le32(nonce + 4);
    uint32_t n2 = load_le32(nonce + 8);

    __m256i init0 = _mm256_broadcastsi128_si256(r0_128);
    __m256i init1 = _mm256_broadcastsi128_si256(r1_128);
    __m256i init2 = _mm256_broadcastsi128_si256(r2_128);
    __m256i init3a = _mm256_setr_epi32(
        (int)counter, (int)n0, (int)n1, (int)n2,
        (int)(counter + 1u), (int)n0, (int)n1, (int)n2);

    size_t off = 0;
    while (off + 256 <= len) {
        __m256i init3b = _mm256_add_epi32(init3a, add2);

        __m256i a0 = init0, a1 = init1, a2 = init2, a3 = init3a;
        __m256i b0 = init0, b1 = init1, b2 = init2, b3 = init3b;

        for (int r = 0; r < 10; r++) {
            /* Column round on pair A (blocks c, c+1) and pair B (blocks c+2, c+3) */
            a0 = _mm256_add_epi32(a0, a1); b0 = _mm256_add_epi32(b0, b1);
            a3 = _mm256_xor_si256(a3, a0); b3 = _mm256_xor_si256(b3, b0);
            a3 = _mm256_shuffle_epi8(a3, rot16); b3 = _mm256_shuffle_epi8(b3, rot16);

            a2 = _mm256_add_epi32(a2, a3); b2 = _mm256_add_epi32(b2, b3);
            a1 = _mm256_xor_si256(a1, a2); b1 = _mm256_xor_si256(b1, b2);
            a1 = _mm256_or_si256(_mm256_slli_epi32(a1, 12), _mm256_srli_epi32(a1, 20));
            b1 = _mm256_or_si256(_mm256_slli_epi32(b1, 12), _mm256_srli_epi32(b1, 20));

            a0 = _mm256_add_epi32(a0, a1); b0 = _mm256_add_epi32(b0, b1);
            a3 = _mm256_xor_si256(a3, a0); b3 = _mm256_xor_si256(b3, b0);
            a3 = _mm256_shuffle_epi8(a3, rot8); b3 = _mm256_shuffle_epi8(b3, rot8);

            a2 = _mm256_add_epi32(a2, a3); b2 = _mm256_add_epi32(b2, b3);
            a1 = _mm256_xor_si256(a1, a2); b1 = _mm256_xor_si256(b1, b2);
            a1 = _mm256_or_si256(_mm256_slli_epi32(a1, 7), _mm256_srli_epi32(a1, 25));
            b1 = _mm256_or_si256(_mm256_slli_epi32(b1, 7), _mm256_srli_epi32(b1, 25));

            /* Diagonal shuffle */
            a1 = _mm256_shuffle_epi32(a1, 0x39); b1 = _mm256_shuffle_epi32(b1, 0x39);
            a2 = _mm256_shuffle_epi32(a2, 0x4e); b2 = _mm256_shuffle_epi32(b2, 0x4e);
            a3 = _mm256_shuffle_epi32(a3, 0x93); b3 = _mm256_shuffle_epi32(b3, 0x93);

            /* Diagonal round */
            a0 = _mm256_add_epi32(a0, a1); b0 = _mm256_add_epi32(b0, b1);
            a3 = _mm256_xor_si256(a3, a0); b3 = _mm256_xor_si256(b3, b0);
            a3 = _mm256_shuffle_epi8(a3, rot16); b3 = _mm256_shuffle_epi8(b3, rot16);

            a2 = _mm256_add_epi32(a2, a3); b2 = _mm256_add_epi32(b2, b3);
            a1 = _mm256_xor_si256(a1, a2); b1 = _mm256_xor_si256(b1, b2);
            a1 = _mm256_or_si256(_mm256_slli_epi32(a1, 12), _mm256_srli_epi32(a1, 20));
            b1 = _mm256_or_si256(_mm256_slli_epi32(b1, 12), _mm256_srli_epi32(b1, 20));

            a0 = _mm256_add_epi32(a0, a1); b0 = _mm256_add_epi32(b0, b1);
            a3 = _mm256_xor_si256(a3, a0); b3 = _mm256_xor_si256(b3, b0);
            a3 = _mm256_shuffle_epi8(a3, rot8); b3 = _mm256_shuffle_epi8(b3, rot8);

            a2 = _mm256_add_epi32(a2, a3); b2 = _mm256_add_epi32(b2, b3);
            a1 = _mm256_xor_si256(a1, a2); b1 = _mm256_xor_si256(b1, b2);
            a1 = _mm256_or_si256(_mm256_slli_epi32(a1, 7), _mm256_srli_epi32(a1, 25));
            b1 = _mm256_or_si256(_mm256_slli_epi32(b1, 7), _mm256_srli_epi32(b1, 25));

            /* Diagonal unshuffle */
            a1 = _mm256_shuffle_epi32(a1, 0x93); b1 = _mm256_shuffle_epi32(b1, 0x93);
            a2 = _mm256_shuffle_epi32(a2, 0x4e); b2 = _mm256_shuffle_epi32(b2, 0x4e);
            a3 = _mm256_shuffle_epi32(a3, 0x39); b3 = _mm256_shuffle_epi32(b3, 0x39);
        }

        a0 = _mm256_add_epi32(a0, init0);  b0 = _mm256_add_epi32(b0, init0);
        a1 = _mm256_add_epi32(a1, init1);  b1 = _mm256_add_epi32(b1, init1);
        a2 = _mm256_add_epi32(a2, init2);  b2 = _mm256_add_epi32(b2, init2);
        a3 = _mm256_add_epi32(a3, init3a); b3 = _mm256_add_epi32(b3, init3b);

        /* XOR 4 consecutive 64-byte blocks (block 0 = low A, block 1 = high A, block 2 = low B, block 3 = high B). */
        uint8_t *p = data + off;
        #define XOR128(ptr, vec) _mm_storeu_si128((__m128i *)(ptr), _mm_xor_si128(_mm_loadu_si128((const __m128i *)(ptr)), (vec)))
        XOR128(p +   0, _mm256_castsi256_si128(a0));
        XOR128(p +  16, _mm256_castsi256_si128(a1));
        XOR128(p +  32, _mm256_castsi256_si128(a2));
        XOR128(p +  48, _mm256_castsi256_si128(a3));
        XOR128(p +  64, _mm256_extracti128_si256(a0, 1));
        XOR128(p +  80, _mm256_extracti128_si256(a1, 1));
        XOR128(p +  96, _mm256_extracti128_si256(a2, 1));
        XOR128(p + 112, _mm256_extracti128_si256(a3, 1));
        XOR128(p + 128, _mm256_castsi256_si128(b0));
        XOR128(p + 144, _mm256_castsi256_si128(b1));
        XOR128(p + 160, _mm256_castsi256_si128(b2));
        XOR128(p + 176, _mm256_castsi256_si128(b3));
        XOR128(p + 192, _mm256_extracti128_si256(b0, 1));
        XOR128(p + 208, _mm256_extracti128_si256(b1, 1));
        XOR128(p + 224, _mm256_extracti128_si256(b2, 1));
        XOR128(p + 240, _mm256_extracti128_si256(b3, 1));
        #undef XOR128

        init3a = _mm256_add_epi32(init3a, add4);
        counter += 4u;
        off += 256;
    }

    if (off < len) {
        chacha20_xor_scalar(key, counter, nonce, data + off, len - off);
    }
}

static double now_sec(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}

int main(int argc, char **argv) {
    int check_only = (argc >= 2 && strcmp(argv[1], "--check-only") == 0);
    uint8_t key[32];
    for (int i = 0; i < 32; i++) key[i] = (uint8_t)i;
    uint8_t nonce[12] = {0, 0, 0, 0, 0, 0, 0, 0x4a, 0, 0, 0, 0};

    /* Verify scalar vs AVX2 4x across varied lengths including counter wrap. */
    for (size_t sz = 0; sz <= 1024; sz = (sz < 260 ? sz + 1 : sz + 37)) {
        uint8_t a[1024], b[1024];
        for (size_t i = 0; i < sz; i++) a[i] = b[i] = (uint8_t)(i * 73 + 19);
        uint32_t ctr = 0xfffffffeU;
        chacha20_xor_scalar(key, ctr, nonce, a, sz);
        chacha20_xor_avx2_4x(key, ctr, nonce, b, sz);
        if (memcmp(a, b, sz) != 0) {
            fprintf(stderr, "MISMATCH at size %zu\n", sz);
            return 1;
        }
    }
    printf("Self-check passed (0..1024 bytes, including u32 counter wrap).\n");
    if (check_only) {
        return 0;
    }

    const size_t buf_sz = 1024 * 1024;
    const int iters = 200;
    uint8_t *buf = aligned_alloc(64, buf_sz);
    memset(buf, 0x42, buf_sz);

    double t0 = now_sec();
    for (int i = 0; i < iters; i++) chacha20_xor_scalar(key, 1, nonce, buf, buf_sz);
    double t1 = now_sec();
    printf("C scalar:        %6.2f GiB/s (%.3fs for %d MiB)\n",
           ((double)iters / 1024.0) / (t1 - t0), t1 - t0, iters);

    double t2 = now_sec();
    for (int i = 0; i < iters; i++) chacha20_xor_avx2_4x(key, 1, nonce, buf, buf_sz);
    double t3 = now_sec();
    printf("C AVX2 4x:       %6.2f GiB/s (%.3fs for %d MiB)\n",
           ((double)iters / 1024.0) / (t3 - t2), t3 - t2, iters);

#ifdef HAVE_OPENSSL
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    uint8_t iv[16] = {1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x4a, 0, 0, 0, 0};
    int outl = 0;
    double t4 = now_sec();
    for (int i = 0; i < iters; i++) {
        EVP_EncryptInit_ex(ctx, EVP_chacha20(), NULL, key, iv);
        EVP_EncryptUpdate(ctx, buf, &outl, buf, (int)buf_sz);
    }
    double t5 = now_sec();
    printf("OpenSSL EVP:     %6.2f GiB/s (%.3fs for %d MiB)\n",
           ((double)iters / 1024.0) / (t5 - t4), t5 - t4, iters);

    /* OpenSSL EVP_chacha20_poly1305 seal and verify-then-decrypt open (200 MiB). */
    const uint8_t aad[12] = {
        0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3,
        0xc4, 0xc5, 0xc6, 0xc7
    };
    uint8_t tag[16], tag0[16], tag1[16];
    int finl = 0;
    uint8_t sink = 0;

    memset(buf, 0x42, buf_sz);
    double t6 = now_sec();
    for (int i = 0; i < iters; i++) {
        EVP_EncryptInit_ex(ctx, EVP_chacha20_poly1305(), NULL, key, nonce);
        EVP_EncryptUpdate(ctx, NULL, &outl, aad, (int)sizeof(aad));
        EVP_EncryptUpdate(ctx, buf, &outl, buf, (int)buf_sz);
        EVP_EncryptFinal_ex(ctx, buf + outl, &finl);
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, 16, tag);
        sink ^= tag[0];
    }
    double t7 = now_sec();
    printf("OpenSSL AEAD s:  %6.2f GiB/s (%.3fs for %d MiB, sink=%02x)\n",
           ((double)iters / 1024.0) / (t7 - t6), t7 - t6, iters, sink);

    /* Precompute alternating tags for B0 and B1 = E(B0) so every open verifies and decrypts. */
    memset(buf, 0x42, buf_sz);
    EVP_EncryptInit_ex(ctx, EVP_chacha20_poly1305(), NULL, key, nonce);
    EVP_EncryptUpdate(ctx, NULL, &outl, aad, (int)sizeof(aad));
    EVP_EncryptUpdate(ctx, buf, &outl, buf, (int)buf_sz);
    EVP_EncryptFinal_ex(ctx, buf + outl, &finl);
    EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, 16, tag1);

    EVP_EncryptInit_ex(ctx, EVP_chacha20_poly1305(), NULL, key, nonce);
    EVP_EncryptUpdate(ctx, NULL, &outl, aad, (int)sizeof(aad));
    EVP_EncryptUpdate(ctx, buf, &outl, buf, (int)buf_sz);
    EVP_EncryptFinal_ex(ctx, buf + outl, &finl);
    EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, 16, tag0);

    double t8 = now_sec();
    for (int i = 0; i < iters; i++) {
        uint8_t *cur_tag = (i & 1) ? tag1 : tag0;
        EVP_DecryptInit_ex(ctx, EVP_chacha20_poly1305(), NULL, key, nonce);
        EVP_DecryptUpdate(ctx, NULL, &outl, aad, (int)sizeof(aad));
        EVP_DecryptUpdate(ctx, buf, &outl, buf, (int)buf_sz);
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, 16, cur_tag);
        if (EVP_DecryptFinal_ex(ctx, buf + outl, &finl) != 1) {
            fprintf(stderr, "OpenSSL AEAD open verification failed at iter %d\n", i);
            EVP_CIPHER_CTX_free(ctx);
            free(buf);
            return 1;
        }
    }
    double t9 = now_sec();
    EVP_CIPHER_CTX_free(ctx);
    printf("OpenSSL AEAD o:  %6.2f GiB/s (%.3fs for %d MiB)\n",
           ((double)iters / 1024.0) / (t9 - t8), t9 - t8, iters);
#endif

    free(buf);
    return 0;
}
