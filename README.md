# sidewinder

[![CI](https://github.com/oddurs/sidewinder/actions/workflows/ci.yml/badge.svg)](https://github.com/oddurs/sidewinder/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Formally verified ChaCha20 (RFC 8439) stream cipher implementations in Rattle and AnTT, targeting `x86-64-v3` (AVX2).

Every implementation tier proves functional equivalence to the same RFC 8439 specification (`IsChaCha20Xor`) with zero panics and total termination (`#![total]`).

## Crates

- `spec/` (`chacha20_spec`): Pure AnTT specifications of RFC 8439 ChaCha20 and Poly1305 (`ChaCha20.antt`, `Poly1305.antt`), bit-rotation and `vpshufb` equivalence lemmas, XOR involutivity, radix-$2^{44}$ modular reduction lemmas, and machine-checked RFC 8439 test vectors (§2.1.1, §2.2.1, §2.3.2, §2.4.2, §2.5.2, §2.6.2).
- `scalar/` (`chacha20_scalar`): Tier 1 safe `#![total]` Rattle scalar implementation.
- `simd8/` (`chacha20_simd8`): Tier 2 safe `#![total]` 8-block parallel implementation using `core::simd::u32x8`.
- `avx2/` (`chacha20_avx2`): Tier 3 verified AVX2 (`x86-64-v3`) `asm fn` implementation:
  - `Kernel8x.antt` (2128 bytes): 8-block (512-byte) vertical AVX2 kernel using `ymm0..ymm15`, a 32-byte-aligned 712-byte stack frame inside `RattleAssembly.Calls.frame`, 2-scratch parallel shifts, and 256-bit `vextracti128`/`vinserti128` XOR-stores (`Kernel8xProof.antt` proves `RattleAssembly.Body.Implements`).
  - `Kernel6x.antt` (1663 bytes): 6-block (3-pair, 384-byte) interleaved horizontal AVX2 kernel with zero spills for mid-size remainders (`Kernel6xProof.antt` proves `RattleAssembly.Body.Implements`).
  - `Kernel.antt` (639 bytes): 2-block (128-byte) horizontal AVX2 kernel with zero spills for small remainders (`KernelProof.antt` proves `RattleAssembly.Body.Implements`).
  - `< 128`-byte tails dispatch to `chacha20_scalar::chacha20_xor`.
- `poly1305/` (`poly1305`): Safe `#![total]` 3-limb radix-$2^{44}$ streaming Poly1305 authenticator (`poly1305_init`, `poly1305_update_block`, `poly1305_update_blocks`, `poly1305_update_padded`, `poly1305_update_partial`, `poly1305_finalize`, `poly1305_mac`) and branch-free 16-byte tag comparison (`ct_eq_16`), verified against RFC 8439 §2.5.
- `bench/`: Rattle cross-tier benchmark binary (`bench/src/main.rt`), C/OpenSSL reference baseline (`bench/ref_bench.c`), and silicon verification harness for assembled AVX2 kernels (`bench/verify_kernels.c`).

## Quickstart

Clone the repository alongside a local Rattle checkout (`../rattle`, or set `RATTLE_DIR`), then configure hooks and run the full verification suite:

```sh
./scripts/setup
./scripts/task check
```

`./scripts/task check` runs formatting checks, linting, cold `--no-cache` AnTT verification of all 18 standalone proof modules (389 declarations), silicon verification of all three assembled AVX2 machine-code kernels, workflow self-tests, and Bazel builds/tests when a bootstrapped `rattle` compiler is present.

## Benchmarks (AMD Ryzen 5 5600X, 200 MiB, idle median of 3 runs)

| Implementation | Throughput | Size | Verification status |
| --- | ---: | ---: | --- |
| Rattle scalar (`chacha20_scalar`, O3) | 0.59 GiB/s | — | Verified Rattle `#![total]` (`IsChaCha20Xor`) |
| C scalar (`gcc -O3`) | 0.60 GiB/s | — | Reference baseline |
| RattleAssembly AVX2 2x (`Kernel.antt`) | 1.20 GiB/s | 639 B | Machine-checked (`Implements`, 0 holes) |
| C AVX2 4x (`gcc -O3 -mavx2`) | 2.49 GiB/s | — | Reference baseline |
| RattleAssembly AVX2 6x (`Kernel6x.antt`) | 2.76 GiB/s | 1663 B | Machine-checked (`Implements`, 0 holes) |
| Rattle `Simd<u32, 8>` (`chacha20_simd8`, O3) | 2.96 GiB/s | — | Verified Rattle `#![total]` (`IsChaCha20Xor`) |
| Rattle AVX2 `asm fn` (`chacha20_avx2`, O3) | 3.65 GiB/s | — | Verified Rattle `#![total]` + `asm fn` (`IsChaCha20Xor`) |
| RattleAssembly AVX2 8x (`Kernel8x.antt`) | 3.67 GiB/s | 2128 B | Machine-checked (`Implements`, 0 holes) |
| OpenSSL `EVP_chacha20` (8x vertical AVX2) | 4.27 GiB/s | — | Reference baseline |

Reproduce these measurements locally with `./scripts/bench` (optional run count argument, default `3`). The compiled whole-program O3 Rattle benchmark (`//bench:chacha20_bench`) cross-checks all three verified tiers byte-for-byte across a 1599-byte buffer spanning `u32` counter wraparound (`0xffff_fff9`) before timing 200 MiB per tier.

## Verification Scope

- The AnTT proofs verify functional equivalence to RFC 8439 §2.3–§2.4 (including 32-bit counter wraparound mod `2^32`), in-bounds memory and stack-frame access, and preservation of callee-saved registers (including `rsp`).
- `RattleAssembly` models architectural correctness and memory safety, not microarchitectural timing side channels. All three AVX2 kernels use data-independent control flow and register-only rotations (`vpshufb`, `vpslld`/`vpsrld`/`vpaddd`).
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
