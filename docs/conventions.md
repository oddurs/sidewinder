# Conventions

## RFC 8439 Specification Rules

- All implementations prove `IsChaCha20Xor` from `spec/specs/ChaCha20.antt`.
- The 32-bit block counter (word 12) wraps modulo `2^32` per RFC 8439 §2.3. Differential checks against OpenSSL `EVP_chacha20` only apply to non-wrapping counter ranges because OpenSSL carries counter overflow into word 13.
- Every bug fix must include a machine-checked proof or test vector that fails before the fix.

## AnTT Proof Conventions

- Always run cold `--no-cache` verification (`./scripts/task lint`) before opening a PR so no proof relies on stale cached admissions.
- Keep `antt check` output completely warning-free (no unused imports, no holes, no rejections).
- Use `Rattle.<crate>.specs.*` module paths matching Bazel rules. `spec/antt-project.json` and `avx2/antt-project.json` resolve upstream libraries via `../.rattle/`.
- Avoid `data` as a binder name in AnTT (`data` is a reserved keyword); use `buf`.
- Keep straight-line register sequences provable via `step_pure` and `Block` definitional equality (`block_double_round`, `block_double_round_6x`).

## AVX2 Kernel Conventions

- Target ISA: `x86-64-v3` (AVX2, no AVX-512).
- Both kernels (`Kernel.antt` 2-block / 128 B stride, `Kernel6x.antt` 6-block / 384 B stride) use zero stack spills, preserve all callee-saved registers, and use data-independent control flow.
- Note on `RattleAssembly`: `vpxord` and `vpord` encode as `vxorps` and `vorps`. Both `Kernel` and `Kernel6x` replace `vpord` with integer `vpaddd` for disjoint-bit shift rotations (`rotl12`, `rotl7`) to halve float-int bypass crossings on Zen 3, and `Kernel6x` staggers three independent 2-block pairs across `ymm0..ymm11` (keeping rotate masks in `ymm12..ymm13` and scratch in `ymm14..ymm15`) so FP2 shifts and `vpshufd` shuffles overlap with `vpaddd`/`vxorps`.
- Every kernel tracked in `avx2/specs/` must carry a complete `RattleAssembly.Body.Implements` proof with zero holes. Do not commit unproved assembly kernels.

## Performance Changes

- Measure on real silicon before and after any optimization using `bench/verify_kernels <k2.bin> <k6.bin> --bench` and `bench/ref_bench`.
- Record exact before/after GiB/s numbers and measurement conditions in the commit body and PR description.
