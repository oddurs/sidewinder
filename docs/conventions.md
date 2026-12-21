# Conventions

## RFC 8439 Specification Rules

- All ChaCha20 implementations prove `IsChaCha20Xor` from `spec/specs/ChaCha20.antt`, and all 192-bit-nonce XChaCha20 implementations (`scalar`, `simd8`, `avx2`) prove `IsXChaCha20Xor` from `spec/specs/XChaCha20.antt` via `hchacha20`. Poly1305 proves `poly1305_mac` from `spec/specs/Poly1305.antt`. AEAD proves `IsAeadSeal`, `IsAeadOpen` (in-place verify-before-decrypt with buffer preservation on forged tags), and `IsAeadOpenDetached` (out-of-place single-pass decrypt with explicit output zeroization on forged tags) from `spec/specs/Aead.antt`, plus `IsXChaCha20AeadSeal`, `IsXChaCha20AeadOpen`, and `IsXChaCha20AeadOpenDetached` from `spec/specs/XChaCha20.antt`.
- The 32-bit block counter (word 12) wraps modulo `2^32` per RFC 8439 §2.3. Differential checks against OpenSSL `EVP_chacha20` only apply to non-wrapping counter ranges because OpenSSL carries counter overflow into word 13.
- Every bug fix must include a machine-checked proof or test vector that fails before the fix.

## AnTT Proof Conventions

- Always run cold `--no-cache` verification (`./scripts/task lint`) before opening a PR so no proof relies on stale cached admissions.
- Keep `antt check` output completely warning-free (no unused imports, no holes, no rejections).
- Use `Rattle.<crate>.specs.*` module paths matching Bazel rules. `spec/antt-project.json` and `avx2/antt-project.json` resolve upstream libraries via `../.rattle/`.
- Avoid `data` as a binder name in AnTT (`data` is a reserved keyword); use `buf`.
- Keep straight-line register sequences provable via `step_pure` and `Block` definitional equality (`block_double_round`, `block_double_round_6x`, `block_double_round_8x`).

## AVX2 Kernel Conventions

- Target ISA: `x86-64-v3` (AVX2, no AVX-512).
- `Kernel.antt` (2-block / 128 B stride) and `Kernel6x.antt` (6-block / 384 B stride) use horizontal layout with zero stack spills. `Kernel8x.antt` (8-block / 512 B stride, 2128 B) uses vertical 8-lane layout across `ymm0..ymm15` with a 712-byte stack frame inside `RattleAssembly.Calls.frame` (1024 B) and a 32-byte-aligned frame base in `rsi` (`((rsp + 31) >> 5) << 5`), spilling `ymm0..1` during `rotl12`/`rotl7` for parallel 2-scratch shifts and `ymm8..9` during lower-half 256-bit transpose-and-XOR stores. `Stitched8x.antt` (8-block / 512 B stride, 5500 B) and `StitchedOpen8x.antt` (8-block / 512 B stride, 3719 B) extend `Kernel8x` with 840-byte and 848-byte frames inside `RattleAssembly.Calls.frame` (storing saved callee registers, pointers, and radix-$2^{64}$ Poly1305 key words in `[rsi + 672..768]`), interleave 4 radix-$2^{64}$ `mulx`/`adc` Poly1305 blocks per ChaCha20 double-round across 8 stitched rounds, and end with constant-time `cmovae` canonical reduction mod `2^130 - 5`. All five kernels preserve callee-saved registers (including `rsp`) and use data-independent control flow.
- Security rule for AEAD decryption: `open_in_place` verifies the Poly1305 tag strictly before modifying `data` (`!ok → data.new ≡ data.old`), so it never overwrites an in-place buffer before checking the tag. Out-of-place `open_detached` keeps `ct: &[u8]` immutable, runs `StitchedOpen8x.antt` in a single pass into `out: &mut [u8]`, checks the tag in constant time, and explicitly zeroes every byte of `out` on mismatch (`!ok → out.new ≡ replicate (length ct) 0`, proved by `IsAeadOpenDetached`).
- Note on `RattleAssembly`: `vpxord` and `vpord` encode as `vxorps` and `vorps`. All three AVX2 kernels replace `vpord` with integer `vpaddd` for disjoint-bit shift rotations (`rotl12`, `rotl7`) to halve float-int bypass crossings on Zen 3. `Kernel8x` eliminates all intra-round `vpshufd` shuffles and runs 4 independent quarter-rounds in parallel to hide `vxorps` bypass latency.
- Note on Rattle O3 `Simd<u64, 4>` multiplication: masking 32-bit-bounded `u64x4` operands with `u64x4::splat(0xffff_ffff)` before `*` lets the O3 simplifier (`of_halves` + `past_masks`) emit single `vpmuludq` instructions and delete the masks. `poly1305::mul5_x4` relies on this pattern for 4-lane radix-$2^{26}$ modular multiplication.
- Every kernel tracked in `avx2/specs/` must carry a complete `RattleAssembly.Body.Implements` proof with zero holes. Do not commit unproved assembly kernels.

## Performance Changes

- Measure on real silicon before and after any optimization using `./scripts/bench`.
- Record exact before/after GiB/s numbers and measurement conditions in the commit body and PR description.
