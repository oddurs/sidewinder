# sidewinder

[![CI](https://github.com/oddurs/sidewinder/actions/workflows/ci.yml/badge.svg)](https://github.com/oddurs/sidewinder/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Formally verified RFC 8439 ChaCha20, Poly1305, and `AEAD_CHACHA20_POLY1305` implementations in Rattle and AnTT, targeting `x86-64-v3` (AVX2).

Every implementation proves functional equivalence against the shared RFC 8439 specifications (`IsChaCha20Xor`, `poly1305_mac`, `IsAeadSeal`, `IsAeadOpen`, `IsAeadOpenDetached`) with zero panics and total termination (`#![total]`).

## Crates

- `spec/` (`chacha20_spec`): Pure AnTT specifications of RFC 8439 ChaCha20 (`ChaCha20.antt`), Poly1305 (`Poly1305.antt`), and `AEAD_CHACHA20_POLY1305` (`Aead.antt`), bit-rotation and `vpshufb` equivalence lemmas, radix-$2^{44}$, radix-$2^{64}$, and 4-lane radix-$2^{26}$ Horner modular reduction lemmas, universal AEAD round-trip, forgery-preservation, and forgery-zeroization theorems (`aead_open_of_seal`, `aead_open_rejects_forged`, `aead_open_detached_of_seal`, `aead_open_detached_zeroes_on_forged`), and machine-checked RFC 8439 test vectors (§2.1.1, §2.2.1, §2.3.2, §2.4.2, §2.5.2, §2.6.2, §2.8.2).
- `scalar/` (`chacha20_scalar`): Tier 1 safe `#![total]` Rattle scalar ChaCha20 implementation.
- `simd8/` (`chacha20_simd8`): Tier 2 safe `#![total]` 8-block parallel ChaCha20 implementation using `core::simd::u32x8`.
- `avx2/` (`chacha20_avx2`): Tier 3 verified AVX2 (`x86-64-v3`) `asm fn` ChaCha20 and stitched AEAD kernels:
  - `Kernel8x.antt` (2128 bytes): 8-block (512-byte) vertical AVX2 kernel using `ymm0..ymm15`, a 32-byte-aligned 712-byte stack frame inside `RattleAssembly.Calls.frame`, 2-scratch parallel shifts, and 256-bit `vextracti128`/`vinserti128` XOR-stores (`Kernel8xProof.antt` proves `RattleAssembly.Body.Implements`).
  - `Stitched8x.antt` (5500 bytes): stitched 8-block (512-byte) vertical AVX2 ChaCha20 + radix-$2^{64}$ `mulx`/`adc` Poly1305 seal kernel with an 840-byte stack frame inside `RattleAssembly.Calls.frame` and constant-time `cmovae` canonical reduction mod `2^130 - 5` (`Poly16Lemmas.antt` and `Stitched8xProof.antt` prove `RattleAssembly.Body.Implements`).
  - `StitchedOpen8x.antt` (3719 bytes): stitched 8-block (512-byte) out-of-place vertical AVX2 ChaCha20 decrypt + radix-$2^{64}$ `mulx`/`adc` Poly1305 authenticate kernel with an 848-byte stack frame inside `RattleAssembly.Calls.frame`, reading immutable `ct` and writing mutable `out` (`StitchedOpen8xProof.antt` proves `RattleAssembly.Body.Implements`).
  - `Kernel6x.antt` (1663 bytes): 6-block (3-pair, 384-byte) interleaved horizontal AVX2 kernel with zero spills for mid-size remainders (`Kernel6xProof.antt` proves `RattleAssembly.Body.Implements`).
  - `Kernel.antt` (639 bytes): 2-block (128-byte) horizontal AVX2 kernel with zero spills for small remainders (`KernelProof.antt` proves `RattleAssembly.Body.Implements`).
  - `< 128`-byte tails dispatch to `chacha20_scalar::chacha20_xor`.
- `poly1305/` (`poly1305`): Safe `#![total]` streaming Poly1305 authenticator combining a 4-lane `core::simd::u64x4` radix-$2^{26}$ bulk engine (lowering to AVX2 `vpmuludq` with 2-chain parallel carries) with a 3-limb radix-$2^{44}$ streaming state (`poly1305_init`, `poly1305_prepare_4x`, `poly1305_update_blocks_4x`, `poly1305_update_block`, `poly1305_update_blocks`, `poly1305_update_padded`, `poly1305_update_partial`, `poly1305_finalize`, `poly1305_mac`) and branch-free 16-byte tag comparison (`ct_eq_16`), verified against RFC 8439 §2.5.
- `aead/` (`chacha20_poly1305_aead`): Safe `#![total]`, zero-allocation RFC 8439 §2.8 `AEAD_CHACHA20_POLY1305` (`poly1305_key_gen`, `compute_aead_tag`, `chacha20_poly1305_seal_avx2_8x`, `chacha20_poly1305_open_avx2_8x`, `seal_in_place`, `open_in_place`, `seal_detached`, `open_detached`). `seal_in_place` and `open_detached` dispatch 512-byte bulk chunks to the verified stitched AVX2 kernels (`Stitched8x.antt` and `StitchedOpen8x.antt`); `open_in_place` verifies tags strictly before modifying the in-place buffer, while `open_detached` keeps `ct` immutable and provably zeroes `out` on tag mismatch (`IsAeadOpenDetached`).
- `bench/`: Rattle cross-tier benchmark binary (`bench/src/main.rt`), C/OpenSSL reference baseline (`bench/ref_bench.c`), and silicon verification harness for assembled AVX2 kernels (`bench/verify_kernels.c`).

## Quickstart

Clone the repository alongside a local Rattle checkout (`../rattle`, or set `RATTLE_DIR`), then configure hooks and run the full verification suite:

```sh
./scripts/setup
./scripts/task check
```

`./scripts/task check` runs formatting checks, linting, cold `--no-cache` AnTT verification of all 24 standalone proof modules (652 declarations), silicon verification of all five assembled AVX2 machine-code kernels, workflow self-tests, and Bazel builds/tests across all verified crates (`scalar`, `simd8`, `avx2`, `poly1305`, `aead`, `bench`) when a bootstrapped `rattle` compiler is present.

## Benchmarks (AMD Ryzen 5 5600X, 200 MiB, idle median of 3 runs)

### ChaCha20 Stream Cipher

| Implementation | Throughput | Size | Verification status |
| --- | ---: | ---: | --- |
| Rattle scalar (`chacha20_scalar`, O3) | 0.61 GiB/s | — | Verified Rattle `#![total]` (`IsChaCha20Xor`) |
| C scalar (`gcc -O3`) | 0.61 GiB/s | — | Reference baseline |
| RattleAssembly AVX2 2x (`Kernel.antt`) | 1.20 GiB/s | 639 B | Machine-checked (`Implements`, 0 holes) |
| C AVX2 4x (`gcc -O3 -mavx2`) | 2.51 GiB/s | — | Reference baseline |
| RattleAssembly AVX2 6x (`Kernel6x.antt`) | 2.73 GiB/s | 1663 B | Machine-checked (`Implements`, 0 holes) |
| Rattle `Simd<u32, 8>` (`chacha20_simd8`, O3) | 2.97 GiB/s | — | Verified Rattle `#![total]` (`IsChaCha20Xor`) |
| RattleAssembly AVX2 8x (`Kernel8x.antt`) | 3.64 GiB/s | 2128 B | Machine-checked (`Implements`, 0 holes) |
| Rattle AVX2 `asm fn` (`chacha20_avx2`, O3) | 3.66 GiB/s | — | Verified Rattle `#![total]` + `asm fn` (`IsChaCha20Xor`) |
| OpenSSL `EVP_chacha20` (8x vertical AVX2) | 4.29 GiB/s | — | Reference baseline |

### Poly1305 & `AEAD_CHACHA20_POLY1305` (12-byte AAD, 1 MiB messages)

| Implementation | Throughput | Size | Verification status |
| --- | ---: | ---: | --- |
| Rattle Poly1305 (`poly1305`, `Simd<u64, 4>` radix-$2^{26}$, O3) | 7.42 GiB/s | — | Verified Rattle `#![total]` (`poly1305_mac`) |
| Rattle AEAD open (`open_in_place`, verify-then-decrypt, O3) | 2.45 GiB/s | — | Verified Rattle `#![total]` (`IsAeadOpen`) |
| OpenSSL `EVP_chacha20_poly1305` open (stitched AVX2) | 2.91 GiB/s | — | Reference baseline |
| OpenSSL `EVP_chacha20_poly1305` seal (stitched AVX2) | 2.94 GiB/s | — | Reference baseline |
| Rattle AEAD seal (`seal_detached`, out-of-place, O3) | 3.11 GiB/s | — | Verified Rattle `#![total]` (`IsAeadSeal`) |
| RattleAssembly Stitched Open 8x (`StitchedOpen8x.antt`) | 3.38 GiB/s | 3719 B | Machine-checked (`Implements`, 0 holes) |
| Rattle AEAD open (`open_detached`, stitched AVX2 8x + forgery zeroize, O3) | 3.40 GiB/s | — | Verified Rattle `#![total]` + `asm fn` (`IsAeadOpenDetached`) |
| Rattle AEAD seal (`seal_in_place`, stitched AVX2 8x, O3) | 3.42 GiB/s | — | Verified Rattle `#![total]` + `asm fn` (`IsAeadSeal`) |
| RattleAssembly Stitched Seal 8x (`Stitched8x.antt`) | 3.43 GiB/s | 5500 B | Machine-checked (`Implements`, 0 holes) |

Reproduce these measurements locally with `./scripts/bench` (optional run count argument, default `3`). The compiled whole-program O3 Rattle benchmark (`//bench:chacha20_bench`) cross-checks all three ChaCha20 tiers and AEAD seal/open/forgery rejection across a 1599-byte buffer spanning `u32` counter wraparound (`0xffff_fff9`) before timing 200 MiB per implementation.

## Verification Scope

- The AnTT and Rattle proofs verify functional equivalence to RFC 8439 §2.3–§2.8 (including 32-bit counter wraparound mod `2^32`, Poly1305 modular reduction mod `2^130 - 5`, streaming AEAD padding, verify-before-decrypt buffer preservation on in-place forged tags, explicit output zeroization on detached forged tags, and universal seal/open round-trip recovery), in-bounds memory and stack-frame access, and preservation of callee-saved registers (including `rsp`).
- `RattleAssembly` and Rattle verify architectural correctness and memory safety, not microarchitectural timing side channels. All five AVX2 kernels use data-independent control flow, register-only rotations (`vpshufb`, `vpslld`/`vpsrld`/`vpaddd`), and branch-free `cmovae` canonical reduction (`Stitched8x.antt`, `StitchedOpen8x.antt`); `poly1305_finalize` and `ct_eq_16` use branch-free masking and XOR-OR accumulation at the source level.
- The trusted computing base consists of the AnTT kernel, the `RattleAssembly` x86-64 instruction model and encoder, and the Rattle compiler toolchain.

## Development

Run `./scripts/setup` once after cloning. All day-to-day branch, worktree, and PR work goes through `scripts/agent` (see [CONTRIBUTING.md](CONTRIBUTING.md) and [docs/conventions.md](docs/conventions.md)):

```sh
./scripts/agent doctor
./scripts/agent start feat/my-change
./scripts/agent check
./scripts/agent commit "feat: describe change"
./scripts/agent pr
./scripts/agent done
```
