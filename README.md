# sidewinder

[![CI](https://github.com/oddurs/sidewinder/actions/workflows/ci.yml/badge.svg)](https://github.com/oddurs/sidewinder/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Formally verified RFC 8439 ChaCha20, Poly1305, `AEAD_CHACHA20_POLY1305`, and IETF `HChaCha20` / `XChaCha20` / `AEAD_XCHACHA20_POLY1305` implementations in Rattle and AnTT, targeting `x86-64-v3` (AVX2).

Every implementation proves functional equivalence against the shared RFC 8439 and IETF `draft-irtf-cfrg-xchacha` specifications (`IsChaCha20Xor`, `IsStreamXor`, `hchacha20`, `IsXChaCha20Xor`, `poly1305_mac`, `IsMacUpdate`, `IsAeadSeal`, `IsAeadOpen`, `IsAeadOpenDetached`, `IsXChaCha20AeadSeal`, `IsXChaCha20AeadOpen`, `IsXChaCha20AeadOpenDetached`) with zero panics, zero axioms, zero proof holes, and total termination (`#![total]`).

## Compile-Time Linear Cryptographic Safety in Rattle

Rattle types are linear (`!Copy`, `!Drop`) unless they derive `Copy` or `Drop`. `sidewinder` combines linear types with `ghost` struct invariants, `impl Model`, and `RattleAssembly` machine-code proofs to enforce four cryptographic properties at compile time:

- **Linear `SecretKey` (`!Copy`, `!Drop`)**: `SecretKey::take(&mut raw)` moves 32 key bytes into a linear value and proves `raw.new ≡ replicate 32 0`. The compiler rejects implicit key copies and rejects any control-flow path that omits `SecretKey::zeroize(self)`.
- **Linear One-Time Authenticator `OneTimeMac` (`!Copy`, `!Drop`)**: `!Copy` makes Poly1305 state reuse across two messages a compile-time error. `!Drop` makes omitting `OneTimeMac::finalize(self)` (which flushes `< 16 B` partial blocks and wipes internal key and buffer state) a compile-time error. `OneTimeMac::update(&mut self, chunk)` accepts arbitrary unaligned byte chunks, routes `>= 128 B` aligned bulk through the 4-lane AVX2 `u64x4` engine, and proves `IsMacUpdate`.
- **Linear Stream Cipher `ChaCha20Stream` (`!Copy`, `!Drop`)**: `!Copy` prevents keystream state cloning (two-time pad reuse) at compile time. `!Drop` forces `ChaCha20Stream::zeroize(self)` on every exit path, proving both the 32-byte key and 64-byte keystream buffer equal `0`. `ChaCha20Stream::xor(&mut self, chunk)` bridges `< 64 B` partial blocks across calls, dispatches aligned bulk to the 4-tier AVX2 `8x -> 6x -> 2x -> scalar` pipeline, and proves `IsStreamXor`.
- **Verified Hardware `YMM` and Stack-Frame Zeroization**: Every AVX2 `RattleAssembly` kernel wipes `ymm0..ymm15` and every secret stack slot before `ret`. `RattleAssembly.Body.Implements` verifies every wipe instruction in bounds, and `bench/verify_kernels.c` dumps `ymm0..ymm15` via inline assembly immediately after `call` to confirm all 512 vector bytes equal `0x00` on silicon.

## Crates

- `spec/` (`chacha20_spec`): Pure AnTT specifications of RFC 8439 ChaCha20 (`ChaCha20.antt`), Poly1305 (`Poly1305.antt`), `AEAD_CHACHA20_POLY1305` (`Aead.antt`), and IETF `HChaCha20` / `XChaCha20` / `AEAD_XCHACHA20_POLY1305` (`XChaCha20.antt`). Includes streaming `StreamModel` / `MacModel` composition theorems (`is_stream_xor_append`, `is_mac_update_append`), bit-rotation and `vpshufb` lemmas, radix-$2^{44}$, radix-$2^{64}$, and 4-lane radix-$2^{26}$ Horner reduction lemmas, universal AEAD round-trip and forgery theorems (`aead_open_of_seal`, `aead_open_rejects_forged`, `aead_open_detached_of_seal`, `aead_open_detached_zeroes_on_forged`, and `XChaCha20` counterparts), and `refl`-checked RFC 8439 and `draft-irtf-cfrg-xchacha-03` test vectors.
- `scalar/` (`chacha20_scalar`): Tier 1 `#![total]` Rattle scalar ChaCha20, `hchacha20`, `xchacha20_xor`, linear `SecretKey`, and `zeroize_key32` / `zeroize_block64` primitives.
- `simd8/` (`chacha20_simd8`): Tier 2 `#![total]` 8-block parallel ChaCha20 and `xchacha20_xor` implementation using `core::simd::u32x8` with subkey zeroization.
- `avx2/` (`chacha20_avx2`): Tier 3 verified AVX2 (`x86-64-v3`) `asm fn` ChaCha20, `xchacha20_xor`, linear `ChaCha20Stream`, and six machine-checked AVX2 kernels (all wiping `ymm0..ymm15` and stack secrets before `ret`):
  - `Kernel8x.antt` (2276 bytes): 8-block (512-byte) vertical AVX2 ChaCha20 kernel with a 32-byte-aligned 712-byte stack frame inside `RattleAssembly.Calls.frame` (`Kernel8xProof.antt`).
  - `Stitched8x.antt` (4194 bytes): stitched 8-block (512-byte) in-place vertical AVX2 ChaCha20 + radix-$2^{64}$ `mulx`/`adc` Poly1305 seal kernel with an 840-byte stack frame and constant-time `cmovae` canonical reduction mod `2^130 - 5` (`Stitched8xProof.antt`).
  - `StitchedSealDetached8x.antt` (4232 bytes): stitched 8-block (512-byte) single-pass out-of-place vertical AVX2 ChaCha20 encrypt + radix-$2^{64}$ `mulx`/`adc` Poly1305 authenticate kernel reading immutable `pt` and writing mutable `out` (`StitchedSealDetached8xProof.antt`).
  - `StitchedOpen8x.antt` (3893 bytes): stitched 8-block (512-byte) single-pass out-of-place vertical AVX2 ChaCha20 decrypt + radix-$2^{64}$ `mulx`/`adc` Poly1305 authenticate kernel reading immutable `ct` and writing mutable `out` (`StitchedOpen8xProof.antt`).
  - `Kernel6x.antt` (1735 bytes): 6-block (384-byte) interleaved horizontal AVX2 ChaCha20 kernel with zero stack spills (`Kernel6xProof.antt`).
  - `Kernel.antt` (711 bytes): 2-block (128-byte) horizontal AVX2 ChaCha20 kernel with zero stack spills (`KernelProof.antt`).
- `poly1305/` (`poly1305`): Safe `#![total]` Poly1305 authenticator combining a 4-lane `core::simd::u64x4` radix-$2^{26}$ AVX2 `vpmuludq` bulk engine with a 3-limb radix-$2^{44}$ streaming state, linear `OneTimeMac`, and branch-free 16-byte tag comparison (`ct_eq_16`).
- `aead/` (`chacha20_poly1305_aead`): Safe `#![total]`, zero-allocation RFC 8439 §2.8 `AEAD_CHACHA20_POLY1305` and IETF `AEAD_XCHACHA20_POLY1305` (`seal_in_place`, `open_in_place`, `seal_detached`, `open_detached`, and `xchacha20_*` counterparts). Dispatches 512-byte bulk chunks across all single-pass seal and detached-open paths (`Stitched8x`, `StitchedSealDetached8x`, `StitchedOpen8x`), bypasses AVX2 frame setup on `< 512 B` packets, vectorizes slice copy and forgery zeroization with `core::simd::u8x32`, and wipes one-time keys and subkeys before return.
- `bench/`: Whole-program O3 verified Rattle benchmark binary (`bench/src/main.rt`), C/OpenSSL reference baseline (`bench/ref_bench.c`), and 6-kernel silicon + `ymm0..ymm15` zeroization harness (`bench/verify_kernels.c`).

## Quickstart

Clone the repository alongside a local Rattle checkout (`../rattle`, or set `RATTLE_DIR`), configure hooks, and run the verification suite:

```sh
./scripts/setup
./scripts/task check
```

`./scripts/task check` runs formatting checks, linting, cold `--no-cache` AnTT verification of all 27 standalone proof modules (747 declarations), silicon and `ymm0..ymm15` zeroization verification of all six assembled AVX2 kernels, workflow self-tests, and Bazel builds and tests across all verified crates (`scalar`, `simd8`, `avx2`, `poly1305`, `aead`, `bench`).

## Benchmarks (AMD Ryzen 5 5600X, 200 MiB, median of 3 runs)

### ChaCha20 & XChaCha20 Stream Ciphers

| Implementation | Throughput | Size | Verification status |
| --- | ---: | ---: | --- |
| Rattle scalar (`chacha20_scalar`, O3) | 0.58 GiB/s | — | Verified Rattle `#![total]` (`IsChaCha20Xor`) |
| C scalar (`gcc -O3`) | 0.61 GiB/s | — | Reference baseline |
| RattleAssembly AVX2 2x (`Kernel.antt`) | 1.20 GiB/s | 711 B | Machine-checked (`Implements` + YMM wipe, 0 holes) |
| C AVX2 4x (`gcc -O3 -mavx2`) | 2.52 GiB/s | — | Reference baseline |
| RattleAssembly AVX2 6x (`Kernel6x.antt`) | 2.76 GiB/s | 1735 B | Machine-checked (`Implements` + YMM wipe, 0 holes) |
| Rattle `Simd<u32, 8>` (`chacha20_simd8`, O3) | 2.97 GiB/s | — | Verified Rattle `#![total]` (`IsChaCha20Xor`) |
| Rattle AVX2 `asm fn` (`chacha20_avx2`, O3) | 3.65 GiB/s | — | Verified Rattle `#![total]` + `asm fn` (`IsChaCha20Xor`) |
| Rattle AVX2 XChaCha20 (`chacha20_avx2::xchacha20_xor`, O3) | 3.65 GiB/s | — | Verified Rattle `#![total]` + `asm fn` (`IsXChaCha20Xor`) |
| RattleAssembly AVX2 8x (`Kernel8x.antt`) | 3.66 GiB/s | 2276 B | Machine-checked (`Implements` + YMM/frame wipe, 0 holes) |
| OpenSSL `EVP_chacha20` (8x vertical AVX2) | 4.16 GiB/s | — | Reference baseline |

### Poly1305, `AEAD_CHACHA20_POLY1305`, & `AEAD_XCHACHA20_POLY1305` (12-byte AAD, 1 MiB messages + 64B packets)

| Implementation | Throughput | Size | Verification status |
| --- | ---: | ---: | --- |
| Rattle Poly1305 (`poly1305`, `Simd<u64, 4>` radix-$2^{26}$, O3) | 7.41 GiB/s | — | Verified Rattle `#![total]` (`poly1305_mac`) |
| Rattle AEAD open (`open_in_place`, verify-then-decrypt, O3) | 2.44 GiB/s | — | Verified Rattle `#![total]` (`IsAeadOpen`) |
| OpenSSL `EVP_chacha20_poly1305` seal (stitched AVX2) | 2.93 GiB/s | — | Reference baseline |
| OpenSSL `EVP_chacha20_poly1305` open (stitched AVX2) | 2.93 GiB/s | — | Reference baseline |
| RattleAssembly Stitched Seal 8x (`Stitched8x.antt`) | 3.37 GiB/s | 4194 B | Machine-checked (`Implements` + YMM/frame wipe, 0 holes) |
| Rattle XChaCha20-Poly1305 seal (`xchacha20_seal_in_place`, O3) | 3.37 GiB/s | — | Verified Rattle `#![total]` + `asm fn` (`IsXChaCha20AeadSeal`) |
| Rattle XChaCha20-Poly1305 seal (`xchacha20_seal_detached`, O3) | 3.38 GiB/s | — | Verified Rattle `#![total]` + `asm fn` (`IsXChaCha20AeadSeal`) |
| Rattle AEAD open (`open_detached`, single-pass + forgery zeroize, O3) | 3.39 GiB/s | — | Verified Rattle `#![total]` + `asm fn` (`IsAeadOpenDetached`) |
| RattleAssembly Stitched Open 8x (`StitchedOpen8x.antt`) | 3.40 GiB/s | 3893 B | Machine-checked (`Implements` + YMM/frame wipe, 0 holes) |
| Rattle AEAD seal (`seal_in_place`, single-pass stitched 8x, O3) | 3.41 GiB/s | — | Verified Rattle `#![total]` + `asm fn` (`IsAeadSeal`) |
| Rattle XChaCha20-Poly1305 open (`xchacha20_open_detached`, O3) | 3.41 GiB/s | — | Verified Rattle `#![total]` + `asm fn` (`IsXChaCha20AeadOpenDetached`) |
| Rattle AEAD seal (`seal_detached`, single-pass stitched 8x, O3) | 3.42 GiB/s | — | Verified Rattle `#![total]` + `asm fn` (`IsAeadSeal`) |
| RattleAssembly Stitched Seal Detached 8x (`StitchedSealDetached8x.antt`) | 3.44 GiB/s | 4232 B | Machine-checked (`Implements` + YMM/frame wipe, 0 holes) |
| Rattle AEAD 64B small-packet seal (262,144 × 64 B = 16 MiB, O3) | 0.24 GiB/s | — | 4.2M packets/s (`< 512 B` fast path + OTK zeroize) |
| Rattle AEAD 64B small-packet open (262,144 × 64 B = 16 MiB, O3) | 0.23 GiB/s | — | 4.0M packets/s (`< 512 B` fast path + OTK zeroize) |

Reproduce these measurements locally with `./scripts/bench` (optional run count argument, default `3`).

## Verification Scope

- The AnTT and Rattle proofs verify functional equivalence to RFC 8439 §2.3–§2.8 and IETF `draft-irtf-cfrg-xchacha` (including 32-bit counter wraparound mod `2^32`, Poly1305 reduction mod `2^130 - 5`, arbitrary-chunk linear streaming composition, verify-before-decrypt buffer preservation on in-place forged tags, output zeroization on detached forged tags, and universal seal/open round-trip recovery), in-bounds memory and stack-frame access (including stack and YMM wipe epilogues), and preservation of callee-saved registers and `rsp`.
- `RattleAssembly` and Rattle verify architectural correctness, memory safety, and linear value consumption, not microarchitectural timing side channels. All six AVX2 kernels use data-independent control flow, register-only rotations (`vpshufb`, `vpslld`/`vpsrld`/`vpaddd`), branch-free `cmovae` canonical reduction, and unconditional `vpxord` register/stack wiping before `ret`; `poly1305_finalize` and `ct_eq_16` use branch-free masking and XOR-OR accumulation.
- The trusted computing base consists of the AnTT kernel, the `RattleAssembly` x86-64 instruction model and encoder, and the Rattle compiler toolchain.

## Development

Run `./scripts/setup` once after cloning. Use `scripts/agent` for branch, worktree, and pull request workflows (see [CONTRIBUTING.md](CONTRIBUTING.md) and [docs/conventions.md](docs/conventions.md)):

```sh
./scripts/agent doctor
./scripts/agent start feat/my-change
./scripts/agent check
./scripts/agent commit "feat: describe change"
./scripts/agent pr
./scripts/agent done
```
