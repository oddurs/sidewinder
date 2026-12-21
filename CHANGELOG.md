# Changelog

All notable changes to this project are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Formally verified out-of-place stitched 8-block (512-byte) vertical AVX2 ChaCha20 decrypt + radix-2^64 `mulx`/`adc` Poly1305 authenticate kernel (`avx2/specs/StitchedOpen8x.antt`, 3719 B; `StitchedOpen8xProof.antt`) and detached AEAD entry points (`aead::seal_detached`, `aead::open_detached`) proved against `IsAeadOpenDetached` (`spec/specs/Aead.antt`), raising verified AEAD open throughput to 3.40 GiB/s (+39% over two-pass `open_in_place` at 2.45 GiB/s, and +17% over OpenSSL `EVP_chacha20_poly1305` open at 2.91 GiB/s) while provably zeroing every byte of `out` on tag mismatch (`aead_open_detached_zeroes_on_forged`).
- Formally verified stitched 8-block (512-byte) vertical AVX2 ChaCha20 + radix-2^64 `mulx`/`adc` Poly1305 kernel (`avx2/specs/Stitched8x.antt`, 5500 B) with complete `RattleAssembly.Body.Implements` proof (`Poly16Lemmas.antt`, `Stitched8xProof.antt`), constant-time `cmovae` canonical reduction mod `2^130 - 5`, silicon verification in `bench/verify_kernels.c`, and integration into `aead::seal_in_place`, raising verified AEAD seal throughput from 2.45 GiB/s to 3.44 GiB/s (+40%, and +17% over OpenSSL `EVP_chacha20_poly1305` seal at 2.93 GiB/s) on AMD Ryzen 5 5600X.
- RFC 8439 §2.8 `AEAD_CHACHA20_POLY1305` specification (`spec/specs/Aead.antt`) with universal round-trip (`aead_open_of_seal`) and forgery-rejection (`aead_open_rejects_forged`) theorems, machine-checked RFC 8439 §2.8.2 sunscreen test vector (`spec/specs/Vectors.antt`), zero-allocation verified crate (`aead/`), and silicon benchmarks comparing verified Poly1305 (2.35 GiB/s) and verified AEAD (1.42 GiB/s) against OpenSSL `EVP_chacha20_poly1305` (2.94 GiB/s).
- RFC 8439 §2.5–§2.6 Poly1305 specification (`spec/specs/Poly1305.antt`) with machine-checked RFC 8439 §2.5.2 and §2.6.2 test vectors (`spec/specs/Vectors.antt`) and formally verified 3-limb radix-2^44 streaming Poly1305 crate (`poly1305/`), including branch-free 16-byte tag comparison (`ct_eq_16`) and `poly1305_test`.
- Full Rattle compiler and Bazel verification for all five crates (`chacha20_spec`, `chacha20_scalar`, `chacha20_simd8`, `chacha20_avx2`, `chacha20_bench`), with complete proof discharges in `scalar/proofs/Lib.antt`, `simd8/proofs/Lib.antt`, and `avx2/proofs/Lib.antt` and passing Bazel test suites (`chacha20_scalar_test`, `chacha20_simd8_test`, `chacha20_avx2_test`).
- Formally verified 8-block (512-byte) vertical AVX2 ChaCha20 kernel (`Kernel8x.antt`, 2295 B) with complete `RattleAssembly.Body.Implements` proof (`Kernel8xProof.antt`, `Round8xLemmas.antt`, `Transpose8xLemmas.antt`) and full silicon verification.
- Repeatable silicon benchmark runner (`scripts/bench`) covering C/OpenSSL, standalone assembled AVX2 kernels, and the compiled verified O3 Rattle binary (`chacha20_bench`), plus universal RFC 8439 §2.3 32-bit counter wraparound theorem (`counter_wrap_block1`).

### Changed
- Vectorized `poly1305` bulk block updates (`poly1305_prepare_4x`, `poly1305_update_blocks_4x`) with a pure safe `#![total]` 4-lane `core::simd::u64x4` radix-2^26 Horner engine (compiling to 50 AVX2 `vpmuludq` instructions with 2-chain parallel carries), raising verified Poly1305 throughput from 2.35 GiB/s to 7.42 GiB/s (+216%) and verified AEAD seal/open throughput from 1.42 GiB/s to 2.45 GiB/s (+73%) on AMD Ryzen 5 5600X.
- Upgraded `Kernel8x.antt` (2295 B -> 2128 B) with a 32-byte-aligned 712-byte stack frame via `rsi`, 2-scratch (`ymm0`/`ymm1`) parallel shift rotations, and 2-spill 256-bit `vextracti128`/`vinserti128` half-block transpose and XOR-stores, raising verified AVX2 8x throughput from 3.49 GiB/s to 3.67 GiB/s (and compiled `chacha20_avx2` from 3.50 GiB/s to 3.65 GiB/s) on AMD Ryzen 5 5600X.
- Vectorized Tier 2 `chacha20_simd8` (`rotl12_x8`/`rotl7_x8` via integer `+`, hoisted `State8` initialization outside the 512-byte chunk loop, `simd_swizzle!` 4×4 transpose, and direct 32-byte `ToBytes::to_le_bytes` + `u8x32` XOR-stores), raising verified `#![total]` `Simd<u32, 8>` throughput from 2.10 GiB/s to 2.96 GiB/s (+41%) on AMD Ryzen 5 5600X.
- Removed duplicate `@rattle//library/core` dependencies from library `BUILD.bazel` targets and removed the unproved `chacha20_bench_unproved` target from `bench/BUILD.bazel`.
- Updated `bench/src/main.rt` to cross-check all three verified tiers across a 1599-byte buffer spanning `u32` counter wraparound (`0xffff_fff9`) and report overflow-free microsecond-resolution throughput in GiB/s.
- Dispatched 512-byte bulk chunks in `avx2/src/lib.rt` to `chacha20_xor_avx2_8x`, falling back to `6x`, `2x`, and scalar tiers for remainders.
- Replaced float-domain `vpord` with integer `vpaddd` for disjoint-bit rotations (`rotl12`, `rotl7`) and staggered multi-block AVX2 round pipelines.
