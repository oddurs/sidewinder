# Agent Contract

## Commands

Run everything through the single task seam (CI and hooks call the same targets):

- `./scripts/setup` — wire `.githooks/` and `.rattle` once after cloning
- `./scripts/task fmt` — normalize formatting in place
- `./scripts/task fmt:check` — fail on formatting drift
- `./scripts/task lint` — shellcheck, `gcc -Werror`, hygiene, cold `--no-cache` AnTT checks
- `./scripts/task test` — silicon verification of assembled AVX2 kernels, reference check, agent self-tests, Bazel tests when `rattle` is built
- `./scripts/task build` — compile harnesses and Bazel targets when `rattle` is built
- `./scripts/task check` — `fmt:check`, `lint`, `test`, `build`

For single-module proof checks during iteration, set an isolated cache directory so local runs never collide with upstream builds:

```sh
ANTT_CACHE_DIR=/tmp/sidewinder-antt-cache .rattle/rattle/build/cargo/release/antt check avx2/specs/Kernel6xProof.antt
```

## Architecture and Constraints

- All three implementation tiers (`scalar`, `simd8`, `avx2`) prove equivalence against the same RFC 8439 contract (`IsChaCha20Xor`) in `spec/specs/ChaCha20.antt`.
- RFC 8439 §2.3 specifies a 32-bit block counter wrapping mod `2^32`. OpenSSL `EVP_chacha20` carries overflow into word 13 (the first nonce word); do not align the spec to OpenSSL overflow behavior.
- Never weaken contracts, strengthen `requires`, add `axioms`, add `proved = False`, or leave holes in AnTT proofs to make a check pass.
- Keep AVX2 kernel stack usage strictly inside `RattleAssembly.Calls.frame` (1024 B) and restore `rsp` and all callee-saved registers before `ret`, so `RattleAssembly.Body.Implements` verifies every instruction end-to-end.
- See [docs/conventions.md](docs/conventions.md) for AnTT proof patterns, register layouts, and verification scope.

## Workflow

- **IMPORTANT: Never commit to the default branch (`main`).** It advances only through a squash-merged pull request.
- One unit of work, one worktree, one branch, one PR: `./scripts/agent start <type>/<slug>`.
- `./scripts/task check` must pass before opening a PR. Hooks enforce this; never pass `--no-verify`.
- Conventional Commits: `<type>(<scope>): <imperative subject>`, subject ≤ 72 chars, no trailing period.
- Zero AI or assistant attribution in commits, trailers, PRs, code comments, paths, or docs.
