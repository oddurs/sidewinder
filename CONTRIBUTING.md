# Contributing

## Setup

Run `./scripts/setup` once after cloning to configure `.githooks/` and verify the toolchain.

## Workflow

`main` advances only through squash-merged pull requests. Direct pushes and commits to `main` are blocked by local hooks and branch protection.

Because this is a solo repository, branch protection sets required review approvals to `0` while still requiring a pull request, passing `required` CI checks, and resolved review conversations.

Use one worktree and one branch per unit of work:

```sh
./scripts/agent doctor
./scripts/agent start <type>/<slug>
# edit inside the printed worktree path
./scripts/agent check
./scripts/agent commit "<type>: <imperative summary>"
./scripts/agent pr
# after squash-merge:
./scripts/agent done <type>/<slug>
```

Allowed branch types: `feat`, `fix`, `chore`, `docs`, `perf`, `refactor`, `test`.

## Commits

Use Conventional Commits:

- Format: `<type>(<optional-scope>): <imperative subject>`
- Maximum subject length: 72 characters
- No trailing period
- Explain why in the commit body; the diff shows what changed

## Local Checks

All hooks and CI call the single task seam:

```sh
./scripts/task fmt        # normalize whitespace and line endings
./scripts/task fmt:check  # verify formatting
./scripts/task lint       # shell, C warnings, hygiene, cold AnTT checks
./scripts/task test       # silicon verification of assembled kernels + self-tests
./scripts/task build      # build harnesses (and Bazel targets when rattle is built)
./scripts/task check      # fmt:check && lint && test && build
```

Never bypass hooks with `--no-verify`. See [docs/conventions.md](docs/conventions.md) for proof and specification conventions.
