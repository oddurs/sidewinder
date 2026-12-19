/*
 * Silicon verification and benchmark harness for assembled AVX2 ChaCha20 machine-code kernels.
 *
 * Usage:
 *   verify_kernels <kernel2x.bin> <kernel6x.bin> <kernel8x.bin> [--bench]
 *
 * Checks all assembled kernels against RFC 8439 reference scalar ChaCha20, OpenSSL EVP_chacha20,
 * 32-bit counter wraparound, involutivity, and 64-byte leading/trailing canary guards.
 */
#define _POSIX_C_SOURCE 200809L
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <time.h>

#ifdef HAVE_OPENSSL
#include <openssl/evp.h>
#endif

typedef void (*chacha20_fn)(const uint8_t *key, uint32_t counter,
                            const uint8_t *nonce, uint8_t *data, size_t len);

static inline uint32_t rotl32(uint32_t x, int n) {
    return (x << n) | (x >> (32 - n));
}

static inline uint32_t load_le32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static inline void store_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

static void qr(uint32_t s[16], int a, int b, int c, int d) {
    s[a] += s[b]; s[d] = rotl32(s[d] ^ s[a], 16);
    s[c] += s[d]; s[b] = rotl32(s[b] ^ s[c], 12);
    s[a] += s[b]; s[d] = rotl32(s[d] ^ s[a], 8);
    s[c] += s[d]; s[b] = rotl32(s[b] ^ s[c], 7);
}

static void rfc8439_xor(const uint8_t key[32], uint32_t ctr,
                        const uint8_t nonce[12], uint8_t *data, size_t len) {
    uint32_t init[16] = {
        0x61707865u, 0x3320646eu, 0x79622d32u, 0x6b206574u,
        load_le32(key + 0),  load_le32(key + 4),
        load_le32(key + 8),  load_le32(key + 12),
        load_le32(key + 16), load_le32(key + 20),
        load_le32(key + 24), load_le32(key + 28),
        ctr,
        load_le32(nonce + 0), load_le32(nonce + 4), load_le32(nonce + 8)
    };
    for (size_t off = 0; off < len; off += 64) {
        uint32_t x[16];
        memcpy(x, init, sizeof(x));
        for (int r = 0; r < 10; r++) {
            qr(x, 0, 4, 8,  12); qr(x, 1, 5, 9,  13);
            qr(x, 2, 6, 10, 14); qr(x, 3, 7, 11, 15);
            qr(x, 0, 5, 10, 15); qr(x, 1, 6, 11, 12);
            qr(x, 2, 7, 8,  13); qr(x, 3, 4, 9,  14);
        }
        uint8_t ks[64];
        for (int i = 0; i < 16; i++) {
            store_le32(ks + 4 * i, x[i] + init[i]);
        }
        for (size_t j = 0; j < 64 && off + j < len; j++) {
            data[off + j] ^= ks[j];
        }
        init[12] = init[12] + 1u;
    }
}

static void *load_kernel(const char *path, size_t *out_sz) {
    FILE *f = fopen(path, "rb");
    if (!f) {
        perror(path);
        return NULL;
    }
    if (fseek(f, 0, SEEK_END) != 0) {
        perror("fseek");
        fclose(f);
        return NULL;
    }
    long raw = ftell(f);
    if (raw <= 0 || raw > 65536) {
        fprintf(stderr, "unexpected kernel size %ld for %s\n", raw, path);
        fclose(f);
        return NULL;
    }
    rewind(f);
    size_t sz = (size_t)raw;
    size_t map_sz = (sz + 4095u) & ~4095u;
    void *mem = mmap(NULL, map_sz, PROT_READ | PROT_WRITE | PROT_EXEC,
                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (mem == MAP_FAILED) {
        perror("mmap");
        fclose(f);
        return NULL;
    }
    if (fread(mem, 1, sz, f) != sz) {
        perror("fread");
        munmap(mem, map_sz);
        fclose(f);
        return NULL;
    }
    fclose(f);
    *out_sz = sz;
    return mem;
}

static int check_kernel(const char *name, chacha20_fn fn, size_t stride) {
    uint8_t key[32];
    for (int i = 0; i < 32; i++) {
        key[i] = (uint8_t)i;
    }
    const uint8_t nonce_232[12] = {0, 0, 0, 9, 0, 0, 0, 0x4a, 0, 0, 0, 0};
    const uint8_t rfc_block_head[8] = {0x10, 0xf1, 0xe7, 0xe4, 0xd1, 0x3b, 0x59, 0x15};
    const uint8_t rfc_block_tail[4] = {0xa2, 0x50, 0x3c, 0x4e};

    /* 1. RFC 8439 §2.3.2 block check + canary guard on leading/trailing 64 bytes. */
    const size_t canary = 64;
    size_t max_len = (65536u / stride) * stride;
    uint8_t *raw_buf = malloc(max_len + 2 * canary);
    uint8_t *ref_buf = malloc(max_len);
    uint8_t *orig_buf = malloc(max_len);
    if (!raw_buf || !ref_buf || !orig_buf) {
        fprintf(stderr, "out of memory\n");
        return 1;
    }

    memset(raw_buf, 0xa5, stride + 2 * canary);
    memset(raw_buf + canary, 0, stride);
    fn(key, 1u, nonce_232, raw_buf + canary, stride);
    if (memcmp(raw_buf + canary, rfc_block_head, 8) != 0 ||
        memcmp(raw_buf + canary + 60, rfc_block_tail, 4) != 0) {
        fprintf(stderr, "%s: RFC 8439 §2.3.2 block mismatch\n", name);
        return 1;
    }
    for (size_t i = 0; i < canary; i++) {
        if (raw_buf[i] != 0xa5 || raw_buf[canary + stride + i] != 0xa5) {
            fprintf(stderr, "%s: canary corrupted at offset %zu\n", name, i);
            return 1;
        }
    }

    /* 2. Sweep multiples of stride from 0..2560 plus ~64 KiB, testing normal and u32-wrap counters. */
    const uint32_t counters[4] = {0u, 1u, 0xfffffffbu, 0xfffffffcu};
    size_t sizes[10];
    size_t nsizes = 0;
    for (size_t n = 0; n <= 2560 && nsizes < 9; n += stride) {
        sizes[nsizes++] = n;
    }
    sizes[nsizes++] = max_len;

#ifdef HAVE_OPENSSL
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) {
        fprintf(stderr, "EVP_CIPHER_CTX_new failed\n");
        return 1;
    }
#endif

    for (size_t si = 0; si < nsizes; si++) {
        size_t n = sizes[si];
        for (int ci = 0; ci < 4; ci++) {
            uint32_t ctr = counters[ci];
            memset(raw_buf, 0xa5, n + 2 * canary);
            uint8_t *buf = raw_buf + canary;
            for (size_t i = 0; i < n; i++) {
                uint8_t v = (uint8_t)(i * 37u + 11u + (uint32_t)ci);
                buf[i] = ref_buf[i] = orig_buf[i] = v;
            }
            fn(key, ctr, nonce_232, buf, n);
            rfc8439_xor(key, ctr, nonce_232, ref_buf, n);
            if (memcmp(buf, ref_buf, n) != 0) {
                fprintf(stderr, "%s: RFC 8439 mismatch at n=%zu ctr=0x%x\n", name, n, ctr);
                return 1;
            }
            for (size_t i = 0; i < canary; i++) {
                if (raw_buf[i] != 0xa5 || raw_buf[canary + n + i] != 0xa5) {
                    fprintf(stderr, "%s: canary corrupted at n=%zu\n", name, n);
                    return 1;
                }
            }
#ifdef HAVE_OPENSSL
            /* OpenSSL carries 32-bit counter overflow into word 13; compare when no wrap occurs. */
            if (ctr < 0xffff0000u) {
                uint8_t ossl_buf[2560];
                if (n <= sizeof(ossl_buf)) {
                    memcpy(ossl_buf, orig_buf, n);
                    uint8_t iv[16];
                    store_le32(iv, ctr);
                    memcpy(iv + 4, nonce_232, 12);
                    int outl = 0;
                    EVP_EncryptInit_ex(ctx, EVP_chacha20(), NULL, key, iv);
                    EVP_EncryptUpdate(ctx, ossl_buf, &outl, ossl_buf, (int)n);
                    if (memcmp(buf, ossl_buf, n) != 0) {
                        fprintf(stderr, "%s: OpenSSL mismatch at n=%zu ctr=%u\n", name, n, ctr);
                        return 1;
                    }
                }
            }
#endif
            /* Involutivity: applying the kernel twice recovers the original plaintext. */
            fn(key, ctr, nonce_232, buf, n);
            if (memcmp(buf, orig_buf, n) != 0) {
                fprintf(stderr, "%s: involutivity failed at n=%zu ctr=0x%x\n", name, n, ctr);
                return 1;
            }
        }
    }

#ifdef HAVE_OPENSSL
    EVP_CIPHER_CTX_free(ctx);
#endif
    free(raw_buf);
    free(ref_buf);
    free(orig_buf);
    return 0;
}

static double now_sec(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}

static void bench_kernel(const char *name, chacha20_fn fn, size_t stride) {
    uint8_t key[32];
    for (int i = 0; i < 32; i++) {
        key[i] = (uint8_t)i;
    }
    const uint8_t nonce[12] = {0, 0, 0, 0, 0, 0, 0, 0x4a, 0, 0, 0, 0};
    const size_t buf_sz = ((1024u * 1024u) / stride) * stride;
    const int iters = 200;
    uint8_t *buf = aligned_alloc(64, buf_sz);
    if (!buf) {
        fprintf(stderr, "aligned_alloc failed\n");
        return;
    }
    memset(buf, 0x42, buf_sz);
    fn(key, 1u, nonce, buf, buf_sz);
    double t0 = now_sec();
    for (int i = 0; i < iters; i++) {
        fn(key, 1u, nonce, buf, buf_sz);
    }
    double t1 = now_sec();
    double gib = ((double)buf_sz * (double)iters) / (1024.0 * 1024.0 * 1024.0);
    printf("%-28s %6.2f GiB/s (%.3fs for %.1f MiB)\n",
           name, gib / (t1 - t0), t1 - t0, gib * 1024.0);
    free(buf);
}

int main(int argc, char **argv) {
    if (argc < 4) {
        fprintf(stderr, "usage: %s <kernel2x.bin> <kernel6x.bin> <kernel8x.bin> [--bench]\n", argv[0]);
        return 2;
    }
    int do_bench = (argc >= 5 && strcmp(argv[4], "--bench") == 0);

    size_t sz2 = 0, sz6 = 0, sz8 = 0;
    void *m2 = load_kernel(argv[1], &sz2);
    void *m6 = load_kernel(argv[2], &sz6);
    void *m8 = load_kernel(argv[3], &sz8);
    if (!m2 || !m6 || !m8) {
        return 1;
    }

    chacha20_fn k2 = (chacha20_fn)(uintptr_t)m2;
    chacha20_fn k6 = (chacha20_fn)(uintptr_t)m6;
    chacha20_fn k8 = (chacha20_fn)(uintptr_t)m8;

    if (check_kernel("AVX2 2x", k2, 128) != 0) {
        return 1;
    }
    if (check_kernel("AVX2 6x", k6, 384) != 0) {
        return 1;
    }
    if (check_kernel("AVX2 8x", k8, 512) != 0) {
        return 1;
    }
    printf("Verified assembled AVX2 2x (%zu B), AVX2 6x (%zu B), and AVX2 8x (%zu B) on silicon.\n",
           sz2, sz6, sz8);

    if (do_bench) {
        bench_kernel("RattleAssembly AVX2 2x:", k2, 128);
        bench_kernel("RattleAssembly AVX2 6x:", k6, 384);
        bench_kernel("RattleAssembly AVX2 8x:", k8, 512);
    }
    return 0;
}
