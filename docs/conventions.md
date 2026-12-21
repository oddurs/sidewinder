# Conventions

## RFC 8439 and Linear Streaming Specification Rules

- All ChaCha20 implementations prove `IsChaCha20Xor` (and linear `ChaCha20Stream` proves `IsStreamXor` over `StreamModel`) from `spec/specs/ChaCha20.antt`. All 192-bit-nonce XChaCha20 implementations (`scalar`, `simd8`, `avx2`) prove `IsXChaCha20Xor` from `spec/specs/XChaCha20.antt` via `hchacha20`. Poly1305 proves `poly1305_mac` (and linear `OneTimeMac` proves `IsMacUpdate` over `MacModel`) from `spec/specs/Poly1305.antt`. AEAD proves `IsAeadSeal` (both in-place and single-pass detached), `IsAeadOpen`, and `IsAeadOpenDetached` from `spec/specs/Aead.antt`, plus `IsXChaCha20AeadSeal`, `IsXChaCha20AeadOpen`, and `IsXChaCha20AeadOpenDetached` from `spec/specs/XChaCha20.antt`.
- Linear cryptographic types (`SecretKey`, `OneTimeMac`, `ChaCha20Stream`) omit `#[derive(Copy)]` and `#[derive(Drop)]`. Every caller must consume them through an explicit zeroizing/finalizing method (`SecretKey::zeroize`, `OneTimeMac::finalize`, `ChaCha20Stream::zeroize`), and all derived stack subkeys and one-time keys must call `zeroize_key32` before returning.
- The 32-bit block counter (word 12) wraps modulo `2^32` per RFC 8439 §2.3. Differential checks against OpenSSL `EVP_chacha20` only apply to non-wrapping counter ranges because OpenSSL carries counter overflow into word 13.
- Every bug fix must include a machine-checked proof or test vector that fails before the fix.

## AnTT Proof Conventions

- Always run cold `--no-cache` verification (`./scripts/task lint`) before opening a PR so no proof relies on stale cached admissions.
- Keep `antt check` output completely warning-free (no unused imports, no holes, no rejections).
- Use `Rattle.<crate>.specs.*` module paths matching Bazel rules. `spec/antt-project.json` and `avx2/antt-project.json` resolve upstream libraries via `../.rattle/`.
- Avoid `data` as a binder name in AnTT (`data` is a reserved keyword); use `buf` or `bs`.
- Keep straight-line register sequences provable via `step_pure` and `Block` definitional equality (`block_double_round`, `block_double_round_6x`, `block_double_round_8x`).
- When transporting predicates parameterized by `record` projections (such as `IsStreamXor` over `StreamModel`), prefer explicit `subst` congruence lemmas over `rw` on whole record values so record projection beta-reduction cannot hide rewrite endpoints.

## AVX2 Kernel Conventions

- Target ISA: `x86-64-v3` (AVX2, no AVX-512).
- `Kernel.antt` (2-block / 128 B stride, 711 B) and `Kernel6x.antt` (6-block / 384 B stride, 1735 B) use horizontal layout with zero stack spills. `Kernel8x.antt` (8-block / 512 B stride, 2276 B) uses vertical 8-lane layout across `ymm0..ymm15` with a 712-byte stack frame inside `RattleAssembly.Calls.frame` (1024 B) and a 32-byte-aligned frame base in `rsi` (`((rsp + 31) >> 5) << 5`). `Stitched8x.antt` (8-block / 512 B stride, 4194 B), `StitchedSealDetached8x.antt` (8-block / 512 B stride, 4232 B), and `StitchedOpen8x.antt` (8-block / 512 B stride, 3893 B) extend `Kernel8x` with 840-byte and 848-byte frames inside `RattleAssembly.Calls.frame`, interleave 4 radix-$2^{64}$ `mulx`/`adc` Poly1305 blocks per ChaCha20 double-round across 8 stitched rounds, and end with constant-time `cmovae` canonical reduction mod `2^130 - 5`.
- Hardware register and stack zeroization rule: every AVX2 kernel must wipe `ymm0..ymm15` and every secret stack slot (`[rsi + 0]`, `[rsi + 256..480]`, `[rsi + 640]`, `[rsi + 744..760]`) before `vzeroupper; ret`. `RattleAssembly.Body.Implements` verifies every wipe store in bounds, and `bench/verify_kernels.c` verifies post-return `ymm0..ymm15 == 0` via inline assembly on silicon. All six kernels preserve callee-saved registers and `rsp` and use data-independent control flow.
- Security rule for AEAD decryption: `open_in_place` verifies the Poly1305 tag strictly before modifying `data` (`!ok → data.new ≡ data.old`). Out-of-place `open_detached` keeps `ct: &[u8]` immutable, runs `StitchedOpen8x.antt` in a single pass into `out: &mut [u8]`, checks the tag in constant time, and zeroes every byte of `out` on mismatch (`!ok → out.new ≡ replicate (length ct) 0`, proved by `IsAeadOpenDetached`).
- Note on `RattleAssembly`: `vpxord` and `vpord` encode as `vxorps` and `vorps`. All AVX2 kernels replace `vpord` with integer `vpaddd` for disjoint-bit shift rotations (`rotl12`, `rotl7`) to halve float-int bypass crossings on Zen 3.
- Note on Rattle O3 `Simd<u64, 4>` multiplication: masking 32-bit-bounded `u64x4` operands with `u64x4::splat(0xffff_ffff)` before `*` lets the O3 simplifier (`of_halves` + `past_masks`) emit single `vpmuludq` instructions and delete the masks. `poly1305::mul5_x4` relies on this pattern for 4-lane radix-$2^{26}$ modular multiplication.
- Every kernel tracked in `avx2/specs/` must carry a complete `RattleAssembly.Body.Implements` proof with zero holes. Do not commit unproved assembly kernels.

## Performance Changes

- Measure on real silicon before and after any optimization using `./scripts/bench`.
- Record exact before/after GiB/s numbers and measurement conditions in the commit body and PR description.
