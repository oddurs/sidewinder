/*
 * Silicon verification and benchmark harness for assembled AVX2 ChaCha20 and stitched AEAD kernels.
 *
 * Usage:
 *   verify_kernels <k2x.bin> <k6x.bin> <k8x.bin> <stitch_seal.bin> <stitch_seal_det.bin> <stitch_open.bin> [--bench]
 *
 * Checks all 6 assembled kernels against RFC 8439 reference scalar ChaCha20/Poly1305, OpenSSL EVP,
 * 32-bit counter wraparound, involutivity, canonical Poly1305 reduction, canary guards, and
 * post-return hardware YMM0..YMM15 register zeroization.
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
typedef void (*stitched8x_fn)(const uint8_t *key, uint32_t counter,
                              const uint8_t *nonce, uint8_t *data, size_t len,
                              uint64_t poly[6]);
typedef void (*stitched_detached8x_fn)(const uint8_t *key, uint32_t counter,
                                       const uint8_t *nonce, const uint8_t *src, size_t src_len,
                                       uint8_t *out, size_t out_len, uint64_t poly[6]);
__extension__ typedef unsigned __int128 u128;

static inline uint64_t load_le64(const uint8_t *p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) {
        v |= ((uint64_t)p[i]) << (8 * i);
    }
    return v;
}

static inline void store_le64(uint8_t *p, uint64_t v) {
    for (int i = 0; i < 8; i++) {
        p[i] = (uint8_t)(v >> (8 * i));
    }
}

static void poly1305_ref_canon(uint64_t h[3]) {
    /* Reduce h0 + 2^64*h1 + 2^128*h2 (h2 <= 4) to canonical residue in [0, 2^130 - 5). */
    uint64_t q = h[2] >> 2;
    u128 t0 = (u128)h[0] + (u128)(q * 5u);
    u128 t1 = (u128)h[1] + (t0 >> 64);
    uint64_t h0 = (uint64_t)t0;
    uint64_t h1 = (uint64_t)t1;
    uint64_t h2 = (h[2] & 3u) + (uint64_t)(t1 >> 64);

    u128 g0 = (u128)h0 + 5u;
    u128 g1 = (u128)h1 + (g0 >> 64);
    uint64_t g2 = h2 + (uint64_t)(g1 >> 64);
    if (g2 >= 4u) {
        h[0] = (uint64_t)g0;
        h[1] = (uint64_t)g1;
        h[2] = g2 & 3u;
    } else {
        h[0] = h0;
        h[1] = h1;
        h[2] = h2;
    }
}

static void poly1305_ref_blocks(uint64_t h[3], uint64_t r0, uint64_t r1,
                                const uint8_t *data, size_t len) {
    uint64_t s1 = r1 + (r1 >> 2);
    for (size_t off = 0; off < len; off += 16) {
        u128 a0 = (u128)h[0] + load_le64(data + off);
        u128 a1 = (u128)h[1] + load_le64(data + off + 8) + (a0 >> 64);
        uint64_t a2 = h[2] + 1u + (uint64_t)(a1 >> 64);
        uint64_t x0 = (uint64_t)a0;
        uint64_t x1 = (uint64_t)a1;

        u128 d0 = (u128)x0 * r0 + (u128)x1 * s1;
        u128 d1 = (u128)x0 * r1 + (u128)x1 * r0 + (u128)a2 * s1 + (d0 >> 64);
        uint64_t d2 = a2 * r0 + (uint64_t)(d1 >> 64);
        uint64_t c = d2 >> 2;
        u128 f0 = (u128)(uint64_t)d0 + (u128)(c * 5u);
        u128 f1 = (u128)(uint64_t)d1 + (f0 >> 64);
        h[0] = (uint64_t)f0;
        h[1] = (uint64_t)f1;
        h[2] = (d2 & 3u) + (uint64_t)(f1 >> 64);
    }
    poly1305_ref_canon(h);
}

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

#define SEED_ALL_YMM_FROM_R13 \
    "vmovdqu (%%r13), %%ymm0\n\t"  \
    "vmovdqu (%%r13), %%ymm1\n\t"  \
    "vmovdqu (%%r13), %%ymm2\n\t"  \
    "vmovdqu (%%r13), %%ymm3\n\t"  \
    "vmovdqu (%%r13), %%ymm4\n\t"  \
    "vmovdqu (%%r13), %%ymm5\n\t"  \
    "vmovdqu (%%r13), %%ymm6\n\t"  \
    "vmovdqu (%%r13), %%ymm7\n\t"  \
    "vmovdqu (%%r13), %%ymm8\n\t"  \
    "vmovdqu (%%r13), %%ymm9\n\t"  \
    "vmovdqu (%%r13), %%ymm10\n\t" \
    "vmovdqu (%%r13), %%ymm11\n\t" \
    "vmovdqu (%%r13), %%ymm12\n\t" \
    "vmovdqu (%%r13), %%ymm13\n\t" \
    "vmovdqu (%%r13), %%ymm14\n\t" \
    "vmovdqu (%%r13), %%ymm15\n\t"

#define DUMP_ALL_YMM_TO_R12 \
    "vmovdqu %%ymm0,    0(%%r12)\n\t" \
    "vmovdqu %%ymm1,   32(%%r12)\n\t" \
    "vmovdqu %%ymm2,   64(%%r12)\n\t" \
    "vmovdqu %%ymm3,   96(%%r12)\n\t" \
    "vmovdqu %%ymm4,  128(%%r12)\n\t" \
    "vmovdqu %%ymm5,  160(%%r12)\n\t" \
    "vmovdqu %%ymm6,  192(%%r12)\n\t" \
    "vmovdqu %%ymm7,  224(%%r12)\n\t" \
    "vmovdqu %%ymm8,  256(%%r12)\n\t" \
    "vmovdqu %%ymm9,  288(%%r12)\n\t" \
    "vmovdqu %%ymm10, 320(%%r12)\n\t" \
    "vmovdqu %%ymm11, 352(%%r12)\n\t" \
    "vmovdqu %%ymm12, 384(%%r12)\n\t" \
    "vmovdqu %%ymm13, 416(%%r12)\n\t" \
    "vmovdqu %%ymm14, 448(%%r12)\n\t" \
    "vmovdqu %%ymm15, 480(%%r12)\n\t" \
    "vzeroupper\n\t"

static int verify_dump_zero(const char *name, const uint8_t dump[512], size_t n) {
    for (size_t i = 0; i < 512; i++) {
        if (dump[i] != 0) {
            fprintf(stderr, "%s: YMM%zu byte %zu non-zero (0x%02x) after return (n=%zu)\n",
                    name, i / 32, i % 32, dump[i], n);
            return 1;
        }
    }
    return 0;
}

static int check_ymm_zeroed_chacha(const char *name, chacha20_fn fn,
                                   const uint8_t *key, uint32_t ctr,
                                   const uint8_t *nonce, uint8_t *buf, size_t n) {
    uint8_t pat[32];
    uint8_t dump[512];
    memset(pat, 0xfe, sizeof(pat));
    memset(dump, 0xff, sizeof(dump));

    register const uint8_t *r_rdi __asm__("rdi") = key;
    register uint32_t r_esi __asm__("esi") = ctr;
    register const uint8_t *r_rdx __asm__("rdx") = nonce;
    register uint8_t *r_rcx __asm__("rcx") = buf;
    register size_t r_r8 __asm__("r8") = n;
    register uint8_t *r_r12 __asm__("r12") = dump;
    register const uint8_t *r_r13 __asm__("r13") = pat;
    register uintptr_t r_r14 __asm__("r14") = (uintptr_t)fn;

    __asm__ volatile (
        "movq %%rsp, %%r15\n\t"
        "leaq -144(%%rsp), %%rsp\n\t"
        "andq $-16, %%rsp\n\t"
        SEED_ALL_YMM_FROM_R13
        "call *%%r14\n\t"
        "movq %%r15, %%rsp\n\t"
        DUMP_ALL_YMM_TO_R12
        : "+r"(r_rdi), "+r"(r_esi), "+r"(r_rdx), "+r"(r_rcx), "+r"(r_r8)
        : "r"(r_r12), "r"(r_r13), "r"(r_r14)
        : "rax", "r9", "r10", "r11", "r15", "cc", "memory",
          "ymm0", "ymm1", "ymm2", "ymm3", "ymm4", "ymm5", "ymm6", "ymm7",
          "ymm8", "ymm9", "ymm10", "ymm11", "ymm12", "ymm13", "ymm14", "ymm15"
    );
    return verify_dump_zero(name, dump, n);
}

static int check_ymm_zeroed_stitched(const char *name, stitched8x_fn fn,
                                     const uint8_t *key, uint32_t ctr,
                                     const uint8_t *nonce, uint8_t *buf, size_t n,
                                     uint64_t poly[6]) {
    uint8_t pat[32];
    uint8_t dump[512];
    memset(pat, 0xfe, sizeof(pat));
    memset(dump, 0xff, sizeof(dump));

    register const uint8_t *r_rdi __asm__("rdi") = key;
    register uint32_t r_esi __asm__("esi") = ctr;
    register const uint8_t *r_rdx __asm__("rdx") = nonce;
    register uint8_t *r_rcx __asm__("rcx") = buf;
    register size_t r_r8 __asm__("r8") = n;
    register uint64_t *r_r9 __asm__("r9") = poly;
    register uint8_t *r_r12 __asm__("r12") = dump;
    register const uint8_t *r_r13 __asm__("r13") = pat;
    register uintptr_t r_r14 __asm__("r14") = (uintptr_t)fn;

    __asm__ volatile (
        "movq %%rsp, %%r15\n\t"
        "leaq -144(%%rsp), %%rsp\n\t"
        "andq $-16, %%rsp\n\t"
        SEED_ALL_YMM_FROM_R13
        "call *%%r14\n\t"
        "movq %%r15, %%rsp\n\t"
        DUMP_ALL_YMM_TO_R12
        : "+r"(r_rdi), "+r"(r_esi), "+r"(r_rdx), "+r"(r_rcx), "+r"(r_r8), "+r"(r_r9)
        : "r"(r_r12), "r"(r_r13), "r"(r_r14)
        : "rax", "r10", "r11", "r15", "cc", "memory",
          "ymm0", "ymm1", "ymm2", "ymm3", "ymm4", "ymm5", "ymm6", "ymm7",
          "ymm8", "ymm9", "ymm10", "ymm11", "ymm12", "ymm13", "ymm14", "ymm15"
    );
    return verify_dump_zero(name, dump, n);
}

static int check_ymm_zeroed_detached(const char *name, stitched_detached8x_fn fn,
                                     const uint8_t *key, uint32_t ctr,
                                     const uint8_t *nonce, const uint8_t *src,
                                     uint8_t *out, size_t n, uint64_t poly[6]) {
    uint8_t pat[32];
    uint8_t dump[512];
    memset(pat, 0xfe, sizeof(pat));
    memset(dump, 0xff, sizeof(dump));

    register const uint8_t *r_rdi __asm__("rdi") = key;
    register uint32_t r_esi __asm__("esi") = ctr;
    register const uint8_t *r_rdx __asm__("rdx") = nonce;
    register const uint8_t *r_rcx __asm__("rcx") = src;
    register size_t r_r8 __asm__("r8") = n;
    register uint8_t *r_r9 __asm__("r9") = out;
    register size_t r_r10 __asm__("r10") = n;
    register uint64_t *r_r11 __asm__("r11") = poly;
    register uint8_t *r_r12 __asm__("r12") = dump;
    register const uint8_t *r_r13 __asm__("r13") = pat;
    register uintptr_t r_r14 __asm__("r14") = (uintptr_t)fn;

    __asm__ volatile (
        "movq %%rsp, %%r15\n\t"
        "leaq -144(%%rsp), %%rsp\n\t"
        "andq $-16, %%rsp\n\t"
        "subq $16, %%rsp\n\t"
        "movq %%r10, 0(%%rsp)\n\t"
        "movq %%r11, 8(%%rsp)\n\t"
        SEED_ALL_YMM_FROM_R13
        "call *%%r14\n\t"
        "movq %%r15, %%rsp\n\t"
        DUMP_ALL_YMM_TO_R12
        : "+r"(r_rdi), "+r"(r_esi), "+r"(r_rdx), "+r"(r_rcx), "+r"(r_r8), "+r"(r_r9),
          "+r"(r_r10), "+r"(r_r11)
        : "r"(r_r12), "r"(r_r13), "r"(r_r14)
        : "rax", "r15", "cc", "memory",
          "ymm0", "ymm1", "ymm2", "ymm3", "ymm4", "ymm5", "ymm6", "ymm7",
          "ymm8", "ymm9", "ymm10", "ymm11", "ymm12", "ymm13", "ymm14", "ymm15"
    );
    return verify_dump_zero(name, dump, n);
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

    if (check_ymm_zeroed_chacha(name, fn, key, 1u, nonce_232, raw_buf + canary, 0) != 0 ||
        check_ymm_zeroed_chacha(name, fn, key, 1u, nonce_232, raw_buf + canary, stride) != 0) {
        return 1;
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

static int check_stitched(const char *name, stitched8x_fn fn) {
    uint8_t key[32];
    for (int i = 0; i < 32; i++) {
        key[i] = (uint8_t)(0x80 + i);
    }
    const uint8_t nonce[12] = {7, 0, 0, 0, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47};
    const size_t canary = 64;
    const size_t max_len = 65536;
    uint8_t *raw_buf = malloc(max_len + 2 * canary);
    uint8_t *ref_buf = malloc(max_len);
    uint8_t *orig_buf = malloc(max_len);
    if (!raw_buf || !ref_buf || !orig_buf) {
        fprintf(stderr, "out of memory\n");
        return 1;
    }

    /* Derive RFC 8439 §2.6 one-time key from block 0. */
    uint8_t otk[64];
    memset(otk, 0, sizeof(otk));
    rfc8439_xor(key, 0u, nonce, otk, 64);
    uint64_t r0 = load_le64(otk + 0) & 0x0ffffffc0fffffffULL;
    uint64_t r1 = load_le64(otk + 8) & 0x0ffffffc0ffffffcULL;
    uint64_t s1 = r1 + (r1 >> 2);

    const uint32_t counters[4] = {0u, 1u, 0xfffffffbu, 0xfffffffcu};
    const size_t sizes[7] = {0, 512, 1024, 1536, 2048, 2560, 65536};
    const uint64_t init_accs[3][3] = {
        {0ULL, 0ULL, 0ULL},
        {0xfffffffffffffffaULL, 0xffffffffffffffffULL, 4ULL},
        {0x0123456789abcdefULL, 0xfedcba9876543210ULL, 3ULL},
    };

#ifdef HAVE_OPENSSL
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) {
        fprintf(stderr, "EVP_CIPHER_CTX_new failed\n");
        return 1;
    }
#endif

    for (size_t si = 0; si < 7; si++) {
        size_t n = sizes[si];
        for (int ci = 0; ci < 4; ci++) {
            uint32_t ctr = counters[ci];
            for (int ai = 0; ai < 3; ai++) {
                memset(raw_buf, 0xa5, n + 2 * canary);
                uint8_t *buf = raw_buf + canary;
                for (size_t i = 0; i < n; i++) {
                    uint8_t v = (uint8_t)(i * 29u + 7u + (uint32_t)ci + (uint32_t)ai);
                    buf[i] = ref_buf[i] = orig_buf[i] = v;
                }
                uint64_t poly_guarded[10];
                poly_guarded[0] = 0xdeadbeefcafebabeULL;
                poly_guarded[1] = 0x1122334455667788ULL;
                poly_guarded[2] = init_accs[ai][0];
                poly_guarded[3] = init_accs[ai][1];
                poly_guarded[4] = init_accs[ai][2];
                poly_guarded[5] = r0;
                poly_guarded[6] = r1;
                poly_guarded[7] = s1;
                poly_guarded[8] = 0x8877665544332211ULL;
                poly_guarded[9] = 0xbabecafebeefdeadULL;
                uint64_t *poly = &poly_guarded[2];

                fn(key, ctr, nonce, buf, n, poly);

                rfc8439_xor(key, ctr, nonce, ref_buf, n);
                if (n > 0 && memcmp(buf, ref_buf, n) != 0) {
                    fprintf(stderr, "%s: ciphertext mismatch at n=%zu ctr=0x%x\n", name, n, ctr);
                    return 1;
                }
                uint64_t ref_h[3] = {init_accs[ai][0], init_accs[ai][1], init_accs[ai][2]};
                poly1305_ref_blocks(ref_h, r0, r1, ref_buf, n);
                if (poly[0] != ref_h[0] || poly[1] != ref_h[1] || poly[2] != ref_h[2] ||
                    poly[3] != r0 || poly[4] != r1 || poly[5] != s1) {
                    fprintf(stderr, "%s: Poly1305 state mismatch at n=%zu ctr=0x%x ai=%d\n",
                            name, n, ctr, ai);
                    return 1;
                }
                if (poly_guarded[0] != 0xdeadbeefcafebabeULL ||
                    poly_guarded[1] != 0x1122334455667788ULL ||
                    poly_guarded[8] != 0x8877665544332211ULL ||
                    poly_guarded[9] != 0xbabecafebeefdeadULL) {
                    fprintf(stderr, "%s: poly canary corrupted at n=%zu\n", name, n);
                    return 1;
                }
                for (size_t i = 0; i < canary; i++) {
                    if (raw_buf[i] != 0xa5 || raw_buf[canary + n + i] != 0xa5) {
                        fprintf(stderr, "%s: data canary corrupted at n=%zu\n", name, n);
                        return 1;
                    }
                }
#ifdef HAVE_OPENSSL
                if (ctr == 1u && ai == 0 && n > 0 && n <= 65536) {
                    uint8_t len_blk[16];
                    store_le64(len_blk, 0);
                    store_le64(len_blk + 8, (uint64_t)n);
                    uint64_t fin_h[3] = {poly[0], poly[1], poly[2]};
                    poly1305_ref_blocks(fin_h, r0, r1, len_blk, 16);
                    u128 tag_num = ((u128)fin_h[0] + ((u128)fin_h[1] << 64))
                                 + ((u128)load_le64(otk + 16) + ((u128)load_le64(otk + 24) << 64));
                    uint8_t got_tag[16];
                    store_le64(got_tag, (uint64_t)tag_num);
                    store_le64(got_tag + 8, (uint64_t)(tag_num >> 64));

                    uint8_t *ossl_ct = malloc(n);
                    uint8_t ossl_tag[16];
                    if (!ossl_ct) {
                        fprintf(stderr, "out of memory\n");
                        return 1;
                    }
                    int outl = 0, finl = 0;
                    EVP_EncryptInit_ex(ctx, EVP_chacha20_poly1305(), NULL, NULL, NULL);
                    EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, 12, NULL);
                    EVP_EncryptInit_ex(ctx, NULL, NULL, key, nonce);
                    EVP_EncryptUpdate(ctx, ossl_ct, &outl, orig_buf, (int)n);
                    EVP_EncryptFinal_ex(ctx, ossl_ct + outl, &finl);
                    EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, 16, ossl_tag);
                    if (memcmp(buf, ossl_ct, n) != 0 || memcmp(got_tag, ossl_tag, 16) != 0) {
                        fprintf(stderr, "%s: OpenSSL EVP_chacha20_poly1305 mismatch at n=%zu\n",
                                name, n);
                        free(ossl_ct);
                        return 1;
                    }
                    free(ossl_ct);
                }
#endif
            }
        }
    }

    {
        uint64_t zpoly[6] = {0, 0, 0, r0, r1, s1};
        if (check_ymm_zeroed_stitched(name, fn, key, 1u, nonce, raw_buf + canary, 0, zpoly) != 0 ||
            check_ymm_zeroed_stitched(name, fn, key, 1u, nonce, raw_buf + canary, 1024, zpoly) != 0) {
            return 1;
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

static void bench_stitched(const char *name, stitched8x_fn fn) {
    uint8_t key[32];
    for (int i = 0; i < 32; i++) {
        key[i] = (uint8_t)i;
    }
    const uint8_t nonce[12] = {0, 0, 0, 0, 0, 0, 0, 0x4a, 0, 0, 0, 0};
    const size_t buf_sz = 1024u * 1024u;
    const int iters = 200;
    uint8_t *buf = aligned_alloc(64, buf_sz);
    if (!buf) {
        fprintf(stderr, "aligned_alloc failed\n");
        return;
    }
    memset(buf, 0x42, buf_sz);
    uint64_t r0 = 0x0a0b0c0d0e0f0102ULL & 0x0ffffffc0fffffffULL;
    uint64_t r1 = 0x0102030405060708ULL & 0x0ffffffc0ffffffcULL;
    uint64_t poly[6] = {0, 0, 0, r0, r1, r1 + (r1 >> 2)};
    fn(key, 1u, nonce, buf, buf_sz, poly);
    double t0 = now_sec();
    for (int i = 0; i < iters; i++) {
        poly[0] = poly[1] = poly[2] = 0;
        fn(key, 1u, nonce, buf, buf_sz, poly);
    }
    double t1 = now_sec();
    double gib = ((double)buf_sz * (double)iters) / (1024.0 * 1024.0 * 1024.0);
    printf("%-28s %6.2f GiB/s (%.3fs for %.1f MiB)\n",
           name, gib / (t1 - t0), t1 - t0, gib * 1024.0);
    free(buf);
}

static int check_stitched_detached(const char *name, stitched_detached8x_fn fn, int is_seal) {
    uint8_t key[32];
    for (int i = 0; i < 32; i++) {
        key[i] = (uint8_t)((is_seal ? 0x60 : 0x40) + i);
    }
    const uint8_t nonce[12] = {7, 0, 0, 0, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47};
    const size_t canary = 64;
    const size_t max_len = 65536;
    uint8_t *raw_src = malloc(max_len + 2 * canary);
    uint8_t *raw_out = malloc(max_len + 2 * canary);
    uint8_t *ref_out = malloc(max_len);
    uint8_t *orig_src = malloc(max_len);
    if (!raw_src || !raw_out || !ref_out || !orig_src) {
        fprintf(stderr, "out of memory\n");
        return 1;
    }

    uint8_t otk[64];
    memset(otk, 0, sizeof(otk));
    rfc8439_xor(key, 0u, nonce, otk, 64);
    uint64_t r0 = load_le64(otk + 0) & 0x0ffffffc0fffffffULL;
    uint64_t r1 = load_le64(otk + 8) & 0x0ffffffc0ffffffcULL;
    uint64_t s1 = r1 + (r1 >> 2);

    const uint32_t counters[4] = {0u, 1u, 0xfffffffbu, 0xfffffffcu};
    const size_t sizes[7] = {0, 512, 1024, 1536, 2048, 2560, 65536};
    const uint64_t init_accs[3][3] = {
        {0ULL, 0ULL, 0ULL},
        {0xfffffffffffffffaULL, 0xffffffffffffffffULL, 4ULL},
        {0x0123456789abcdefULL, 0xfedcba9876543210ULL, 3ULL},
    };

#ifdef HAVE_OPENSSL
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) {
        fprintf(stderr, "EVP_CIPHER_CTX_new failed\n");
        return 1;
    }
#endif

    for (size_t si = 0; si < 7; si++) {
        size_t n = sizes[si];
        for (int ci = 0; ci < 4; ci++) {
            uint32_t ctr = counters[ci];
            for (int ai = 0; ai < 3; ai++) {
                memset(raw_src, 0x5a, n + 2 * canary);
                memset(raw_out, 0xa5, n + 2 * canary);
                uint8_t *src = raw_src + canary;
                uint8_t *out = raw_out + canary;
                for (size_t i = 0; i < n; i++) {
                    uint8_t v = (uint8_t)(i * 31u + 13u + (uint32_t)ci + (uint32_t)ai);
                    src[i] = orig_src[i] = ref_out[i] = v;
                    out[i] = 0xcc;
                }
                uint64_t poly_guarded[10];
                poly_guarded[0] = 0xdeadbeefcafebabeULL;
                poly_guarded[1] = 0x1122334455667788ULL;
                poly_guarded[2] = init_accs[ai][0];
                poly_guarded[3] = init_accs[ai][1];
                poly_guarded[4] = init_accs[ai][2];
                poly_guarded[5] = r0;
                poly_guarded[6] = r1;
                poly_guarded[7] = s1;
                poly_guarded[8] = 0x8877665544332211ULL;
                poly_guarded[9] = 0xbabecafebeefdeadULL;
                uint64_t *poly = &poly_guarded[2];

                fn(key, ctr, nonce, src, n, out, n, poly);

                /* 1. Immutable source input must remain completely untouched. */
                if (n > 0 && memcmp(src, orig_src, n) != 0) {
                    fprintf(stderr, "%s: src modified at n=%zu\n", name, n);
                    return 1;
                }
                /* 2. Output must match RFC 8439 ChaCha20 XOR. */
                rfc8439_xor(key, ctr, nonce, ref_out, n);
                if (n > 0 && memcmp(out, ref_out, n) != 0) {
                    fprintf(stderr, "%s: output mismatch at n=%zu ctr=0x%x\n",
                            name, n, ctr);
                    return 1;
                }
                /* 3. Poly1305 state must match canonical residue over ciphertext (`out` for seal, `orig_src` for open). */
                uint64_t ref_h[3] = {init_accs[ai][0], init_accs[ai][1], init_accs[ai][2]};
                poly1305_ref_blocks(ref_h, r0, r1, is_seal ? out : orig_src, n);
                if (poly[0] != ref_h[0] || poly[1] != ref_h[1] || poly[2] != ref_h[2] ||
                    poly[3] != r0 || poly[4] != r1 || poly[5] != s1) {
                    fprintf(stderr, "%s: Poly1305 state mismatch at n=%zu ctr=0x%x ai=%d\n",
                            name, n, ctr, ai);
                    return 1;
                }
                if (poly_guarded[0] != 0xdeadbeefcafebabeULL ||
                    poly_guarded[1] != 0x1122334455667788ULL ||
                    poly_guarded[8] != 0x8877665544332211ULL ||
                    poly_guarded[9] != 0xbabecafebeefdeadULL) {
                    fprintf(stderr, "%s: poly canary corrupted at n=%zu\n", name, n);
                    return 1;
                }
                for (size_t i = 0; i < canary; i++) {
                    if (raw_src[i] != 0x5a || raw_src[canary + n + i] != 0x5a ||
                        raw_out[i] != 0xa5 || raw_out[canary + n + i] != 0xa5) {
                        fprintf(stderr, "%s: buffer canary corrupted at n=%zu\n", name, n);
                        return 1;
                    }
                }
#ifdef HAVE_OPENSSL
                if (ctr == 1u && ai == 0 && n > 0 && n <= 65536) {
                    uint8_t len_blk[16];
                    store_le64(len_blk, 0);
                    store_le64(len_blk + 8, (uint64_t)n);
                    uint64_t fin_h[3] = {poly[0], poly[1], poly[2]};
                    poly1305_ref_blocks(fin_h, r0, r1, len_blk, 16);
                    u128 tag_num = ((u128)fin_h[0] + ((u128)fin_h[1] << 64))
                                 + ((u128)load_le64(otk + 16) + ((u128)load_le64(otk + 24) << 64));
                    uint8_t got_tag[16];
                    store_le64(got_tag, (uint64_t)tag_num);
                    store_le64(got_tag + 8, (uint64_t)(tag_num >> 64));

                    uint8_t *ossl_buf = malloc(n);
                    if (!ossl_buf) {
                        fprintf(stderr, "out of memory\n");
                        return 1;
                    }
                    int outl = 0, finl = 0;
                    if (is_seal) {
                        uint8_t ossl_tag[16];
                        EVP_EncryptInit_ex(ctx, EVP_chacha20_poly1305(), NULL, NULL, NULL);
                        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, 12, NULL);
                        EVP_EncryptInit_ex(ctx, NULL, NULL, key, nonce);
                        EVP_EncryptUpdate(ctx, ossl_buf, &outl, orig_src, (int)n);
                        EVP_EncryptFinal_ex(ctx, ossl_buf + outl, &finl);
                        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, 16, ossl_tag);
                        if (memcmp(out, ossl_buf, n) != 0 || memcmp(got_tag, ossl_tag, 16) != 0) {
                            fprintf(stderr, "%s: OpenSSL EVP_chacha20_poly1305 seal mismatch at n=%zu\n",
                                    name, n);
                            free(ossl_buf);
                            return 1;
                        }
                    } else {
                        EVP_DecryptInit_ex(ctx, EVP_chacha20_poly1305(), NULL, NULL, NULL);
                        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, 12, NULL);
                        EVP_DecryptInit_ex(ctx, NULL, NULL, key, nonce);
                        EVP_DecryptUpdate(ctx, ossl_buf, &outl, orig_src, (int)n);
                        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, 16, got_tag);
                        if (EVP_DecryptFinal_ex(ctx, ossl_buf + outl, &finl) != 1 ||
                            memcmp(out, ossl_buf, n) != 0) {
                            fprintf(stderr, "%s: OpenSSL EVP_chacha20_poly1305 decrypt mismatch at n=%zu\n",
                                    name, n);
                            free(ossl_buf);
                            return 1;
                        }
                    }
                    free(ossl_buf);
                }
#endif
            }
        }
    }

    {
        uint64_t zpoly[6] = {0, 0, 0, r0, r1, s1};
        if (check_ymm_zeroed_detached(name, fn, key, 1u, nonce, raw_src + canary, raw_out + canary, 0, zpoly) != 0 ||
            check_ymm_zeroed_detached(name, fn, key, 1u, nonce, raw_src + canary, raw_out + canary, 1024, zpoly) != 0) {
            return 1;
        }
    }

#ifdef HAVE_OPENSSL
    EVP_CIPHER_CTX_free(ctx);
#endif
    free(raw_src);
    free(raw_out);
    free(ref_out);
    free(orig_src);
    return 0;
}

static void bench_stitched_detached(const char *name, stitched_detached8x_fn fn) {
    uint8_t key[32];
    for (int i = 0; i < 32; i++) {
        key[i] = (uint8_t)i;
    }
    const uint8_t nonce[12] = {0, 0, 0, 0, 0, 0, 0, 0x4a, 0, 0, 0, 0};
    const size_t buf_sz = 1024u * 1024u;
    const int iters = 200;
    uint8_t *src = aligned_alloc(64, buf_sz);
    uint8_t *out = aligned_alloc(64, buf_sz);
    if (!src || !out) {
        fprintf(stderr, "aligned_alloc failed\n");
        return;
    }
    memset(src, 0x42, buf_sz);
    memset(out, 0, buf_sz);
    uint64_t r0 = 0x0a0b0c0d0e0f0102ULL & 0x0ffffffc0fffffffULL;
    uint64_t r1 = 0x0102030405060708ULL & 0x0ffffffc0ffffffcULL;
    uint64_t poly[6] = {0, 0, 0, r0, r1, r1 + (r1 >> 2)};
    fn(key, 1u, nonce, src, buf_sz, out, buf_sz, poly);
    double t0 = now_sec();
    for (int i = 0; i < iters; i++) {
        poly[0] = poly[1] = poly[2] = 0;
        fn(key, 1u, nonce, src, buf_sz, out, buf_sz, poly);
        src[0] ^= (uint8_t)out[0];
    }
    double t1 = now_sec();
    double gib = ((double)buf_sz * (double)iters) / (1024.0 * 1024.0 * 1024.0);
    printf("%-28s %6.2f GiB/s (%.3fs for %.1f MiB)\n",
           name, gib / (t1 - t0), t1 - t0, gib * 1024.0);
    free(src);
    free(out);
}

int main(int argc, char **argv) {
    if (argc < 7) {
        fprintf(stderr,
                "usage: %s <k2x.bin> <k6x.bin> <k8x.bin> <stitch_seal.bin> <stitch_seal_det.bin> <stitch_open.bin> [--bench]\n",
                argv[0]);
        return 2;
    }
    int do_bench = (argc >= 8 && strcmp(argv[7], "--bench") == 0);

    size_t sz2 = 0, sz6 = 0, sz8 = 0, szs = 0, szsd = 0, szo = 0;
    void *m2 = load_kernel(argv[1], &sz2);
    void *m6 = load_kernel(argv[2], &sz6);
    void *m8 = load_kernel(argv[3], &sz8);
    void *ms = load_kernel(argv[4], &szs);
    void *msd = load_kernel(argv[5], &szsd);
    void *mo = load_kernel(argv[6], &szo);
    if (!m2 || !m6 || !m8 || !ms || !msd || !mo) {
        return 1;
    }

    chacha20_fn k2 = (chacha20_fn)(uintptr_t)m2;
    chacha20_fn k6 = (chacha20_fn)(uintptr_t)m6;
    chacha20_fn k8 = (chacha20_fn)(uintptr_t)m8;
    stitched8x_fn ks = (stitched8x_fn)(uintptr_t)ms;
    stitched_detached8x_fn ksd = (stitched_detached8x_fn)(uintptr_t)msd;
    stitched_detached8x_fn ko = (stitched_detached8x_fn)(uintptr_t)mo;

    if (check_kernel("AVX2 2x", k2, 128) != 0) {
        return 1;
    }
    if (check_kernel("AVX2 6x", k6, 384) != 0) {
        return 1;
    }
    if (check_kernel("AVX2 8x", k8, 512) != 0) {
        return 1;
    }
    if (check_stitched("AVX2 Stitched Seal 8x", ks) != 0) {
        return 1;
    }
    if (check_stitched_detached("AVX2 Stitched SealDet 8x", ksd, 1) != 0) {
        return 1;
    }
    if (check_stitched_detached("AVX2 Stitched Open 8x", ko, 0) != 0) {
        return 1;
    }
    printf("Verified assembled AVX2 2x (%zu B), 6x (%zu B), 8x (%zu B), Stitched Seal (%zu B), Stitched SealDet (%zu B), and Stitched Open (%zu B) + YMM0..YMM15 zeroization on silicon.\n",
           sz2, sz6, sz8, szs, szsd, szo);

    if (do_bench) {
        bench_kernel("RattleAssembly AVX2 2x:", k2, 128);
        bench_kernel("RattleAssembly AVX2 6x:", k6, 384);
        bench_kernel("RattleAssembly AVX2 8x:", k8, 512);
        bench_stitched("RattleAssembly Stitch Seal:", ks);
        bench_stitched_detached("RattleAssembly Stitch SDet:", ksd);
        bench_stitched_detached("RattleAssembly Stitch Open:", ko);
    }
    return 0;
}
