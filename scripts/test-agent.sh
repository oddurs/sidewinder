#!/bin/sh
set -eu

# Self-test for scripts/agent (link_local + worktree lifecycle) and .githooks/commit-msg.
# Strips GIT_* environment variables so it runs cleanly even when called from a git hook.

ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)

unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_OBJECT_DIRECTORY GIT_ALTERNATE_OBJECT_DIRECTORIES \
      GIT_COMMON_DIR GIT_PREFIX GIT_SUPER_PREFIX GIT_AUTHOR_NAME GIT_AUTHOR_EMAIL GIT_AUTHOR_DATE \
      GIT_COMMITTER_NAME GIT_COMMITTER_EMAIL GIT_COMMITTER_DATE

fail() {
  printf 'FAIL: %s\n' "$*" >&2
  exit 1
}

# 1. Test commit-msg hook validation & attribution guard.
tmp=$(mktemp -d "${TMPDIR:-/tmp}/sidewinder-agent-test.XXXXXX")
trap 'rm -rf "$tmp"' EXIT

check_msg() {
  expect=$1
  text=$2
  printf '%s\n' "$text" > "$tmp/msg"
  if "$ROOT/.githooks/commit-msg" "$tmp/msg" >/dev/null 2>&1; then
    got=0
  else
    got=1
  fi
  if [ "$got" -ne "$expect" ]; then
    fail "commit-msg expected exit $expect, got $got for: $text"
  fi
}

check_msg 0 "feat: add 6-block AVX2 kernel"
check_msg 0 "fix(avx2): handle 32-bit counter wraparound"
check_msg 0 "chore!: drop legacy 4x kernel"
check_msg 0 "Merge pull request #1 from oddurs/chore/verify"
check_msg 1 "bad commit message without type"
check_msg 1 "feat: trailing period is forbidden."
check_msg 1 "feat: this subject line is deliberately far longer than seventy-two characters total"
check_msg 1 "$(printf 'feat: add feature\n\nCo-Authored-By: Claude <noreply@anthropic.com>')"
check_msg 1 "$(printf 'feat: add feature\n\nGenerated with AI assistant')"

# 2. Test scripts/agent start + link_local against a scratch clone with a bare origin.
origin="$tmp/origin.git"
primary="$tmp/repo"
git init --bare -b main "$origin" >/dev/null 2>&1
git clone "$origin" "$primary" >/dev/null 2>&1
(
  cd "$primary"
  git config user.name "Test User"
  git config user.email "test@example.com"
  mkdir -p scripts .githooks
  cp "$ROOT/scripts/agent" scripts/agent
  cp "$ROOT/.githooks/commit-msg" .githooks/commit-msg
  chmod +x scripts/agent .githooks/commit-msg
  printf 'tracked content\n' > tracked.txt
  git add -A
  git commit -m "chore: initial commit" >/dev/null 2>&1
  git push -u origin main >/dev/null 2>&1
  git remote set-head origin main >/dev/null 2>&1

  # Local untracked files & exclude patterns (literal file, literal dir, glob, absent path, tracked path).
  printf 'local file\n' > local-shim.md
  mkdir -p .localdir/rules
  printf 'rule text\n' > .localdir/rules/test.md
  printf 'glob match\n' > scratch.tmp
  cat <<'EXCL' >> .git/info/exclude
# local test excludes
/local-shim.md
/.localdir
/*.tmp
/does-not-exist.md
/tracked.txt
EXCL

  ./scripts/agent start chore/test-link >/dev/null
)

wt="$tmp/.worktrees/repo/chore/test-link"
[ -d "$wt" ] || fail "worktree not created at $wt"
[ -L "$wt/local-shim.md" ] || fail "literal file not linked into worktree"
[ -L "$wt/.localdir" ] || fail "literal dir not linked into worktree"
[ -f "$wt/.localdir/rules/test.md" ] || fail "file inside linked dir not readable"
[ ! -e "$wt/scratch.tmp" ] && [ ! -L "$wt/scratch.tmp" ] || fail "glob pattern should not be linked"
[ ! -e "$wt/does-not-exist.md" ] && [ ! -L "$wt/does-not-exist.md" ] || fail "absent path should not be linked"
[ ! -L "$wt/tracked.txt" ] || fail "tracked file must never be replaced by symlink"

status_out=$(git -C "$wt" status --porcelain)
[ -z "$status_out" ] || fail "worktree git status not clean: $status_out"

git -C "$primary" worktree remove "$wt"
[ -f "$primary/local-shim.md" ] || fail "worktree remove damaged primary literal file"
[ -f "$primary/.localdir/rules/test.md" ] || fail "worktree remove damaged primary literal dir"

printf 'agent & hook self-tests passed.\n'
