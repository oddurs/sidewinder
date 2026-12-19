# Changelog

All notable changes to this project are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Formally verified 8-block (512-byte) vertical AVX2 ChaCha20 kernel (`Kernel8x.antt`, 2295 B) with complete `RattleAssembly.Body.Implements` proof (`Kernel8xProof.antt`, `Round8xLemmas.antt`, `Transpose8xLemmas.antt`) and full silicon verification.
- Repeatable silicon benchmark runner (`scripts/bench`) and universal RFC 8439 §2.3 32-bit counter wraparound theorem (`counter_wrap_block1`).

### Changed
- Dispatched 512-byte bulk chunks in `avx2/src/lib.rt` to `chacha20_xor_avx2_8x`, falling back to `6x`, `2x`, and scalar tiers for remainders.
- Replaced float-domain `vpord` with integer `vpaddd` for disjoint-bit rotations (`rotl12`, `rotl7`) and staggered multi-block AVX2 round pipelines.
