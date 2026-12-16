#!/usr/bin/env bash
# Self-test for the commit-hook suite. Proves the hooks actually BLOCK, so a
# future edit that silently stops matching (e.g. a broken regex) is caught here
# instead of in production. Runs against a throwaway repo in a temp dir; never
# touches the real .blocked. Exits non-zero if any assertion fails.
#
#   bash .githooks/test-hooks.sh
set -u

SRC="$(cd "$(dirname "$0")" && pwd)"
PASS=0; FAIL=0
ok(){ PASS=$((PASS+1)); printf '  PASS: %s\n' "$1"; }
no(){ FAIL=$((FAIL+1)); printf '  FAIL: %s\n' "$1"; }

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
mkdir -p "$TMP/.githooks"
for h in pre-commit commit-msg pre-push tag; do cp "$SRC/$h" "$TMP/.githooks/"; done
# Test patterns — deliberately NOT the real identifiers.
printf 'ZZBLOCKNAMEZZ\nzzblock\\.user@example\\.com\n' > "$TMP/.githooks/.blocked"

cd "$TMP" || exit 1
git init -q
git config core.hooksPath .githooks
git config user.name  "Developer"
git config user.email "dev@users.noreply.github.com"
git config commit.gpgsign false

unstage(){ git rm --cached -f "$1" >/dev/null 2>&1; rm -f "$1"; }
precommit(){ sh .githooks/pre-commit >/dev/null 2>&1; }

# For the fail-closed tests: simulate "no scanner" by stripping just gitleaks's
# directory from PATH (keeping git/grep/sed). If gitleaks is not installed,
# absence is the real state and the reduced PATH equals PATH.
GLDIR=""
if command -v gitleaks >/dev/null 2>&1; then GLDIR="$(dirname "$(command -v gitleaks)")"; fi
reduced_path(){
  if [ -n "$GLDIR" ]; then printf '%s' "$PATH" | tr ':' '\n' | grep -vxF "$GLDIR" | paste -sd ':' -; else printf '%s' "$PATH"; fi
}
RP="$(reduced_path)"

# 1. content leak -> blocked
printf 'hello ZZBLOCKNAMEZZ world\n' > c.txt; git add c.txt
precommit && no "content leak blocked" || ok "content leak blocked"; unstage c.txt

# 2. clean content -> passes
printf 'nothing sensitive here\n' > ok.txt; git add ok.txt
precommit && ok "clean content passes" || no "clean content passes"; unstage ok.txt

# 3. filename leak -> blocked (clean content, offending path)
printf 'clean\n' > "ZZBLOCKNAMEZZ-notes.txt"; git add "ZZBLOCKNAMEZZ-notes.txt"
precommit && no "filename leak blocked" || ok "filename leak blocked"; unstage "ZZBLOCKNAMEZZ-notes.txt"

# 4. committer identity leak -> blocked
git config user.name "ZZBLOCKNAMEZZ"
printf 'clean\n' > i.txt; git add i.txt
precommit && no "identity leak blocked" || ok "identity leak blocked"
git config user.name "Developer"; unstage i.txt

# 5. commit message leak -> blocked
printf 'fix: reported by ZZBLOCKNAMEZZ\n' > m.txt
sh .githooks/commit-msg m.txt >/dev/null 2>&1 && no "commit-msg leak blocked" || ok "commit-msg leak blocked"
rm -f m.txt

# 6. invalid ERE in .blocked -> guard skips loudly (exit 0), never a silent crash/block
printf '[unclosed(char\n' > .githooks/.blocked
printf 'clean\n' > g.txt; git add g.txt
precommit && ok "invalid-pattern guard stays fail-safe (exit 0)" || no "invalid-pattern guard stays fail-safe"; unstage g.txt

# Restore a valid pattern file for the remaining tests.
printf 'ZZBLOCKNAMEZZ\nzzblock\\.user@example\\.com\n' > .githooks/.blocked

# 7. the guard's OWN source is scanned (self-exclusion fix: no blanket .githooks/* skip)
printf 'leak ZZBLOCKNAMEZZ sitting in a hook source file\n' > .githooks/extra.sh
git add .githooks/extra.sh
precommit && no "hook-source leak blocked" || ok "hook-source leak blocked"; unstage .githooks/extra.sh

# 8. the pattern-definition file IS still excluded (narrow, intentional)
printf 'ZZBLOCKNAMEZZ\n' > .githooks/.blocked.example
git add -f .githooks/.blocked.example
precommit && ok ".blocked.example excluded from content scan" || no ".blocked.example excluded from content scan"
unstage .githooks/.blocked.example

# 9. no secret scanner + no override -> fail CLOSED (clean content, so only the
#    missing scanner can cause the block)
printf 'totally clean\n' > s.txt; git add s.txt
( PATH="$RP"; export PATH; sh .githooks/pre-commit >/dev/null 2>&1 ) \
    && no "scanner-absent fails closed" || ok "scanner-absent fails closed"; unstage s.txt

# 10. no secret scanner + explicit override -> allowed
printf 'totally clean\n' > s2.txt; git add s2.txt
( PATH="$RP"; export PATH; ALLOW_NO_SCANNER=1 sh .githooks/pre-commit >/dev/null 2>&1 ) \
    && ok "scanner-absent override allows" || no "scanner-absent override allows"; unstage s2.txt

# ---------------------------------------------------------------------------------
# commitguard.strict (opt-in fail-closed). Fresh throwaway repo per case; the user's
# global git config is replaced by an empty temp file so these tests never read or
# change it. Pattern-file CONTENTS are never printed: only existence / exit codes /
# the absence of a sentinel string in hook output are asserted.
# ---------------------------------------------------------------------------------
# S11 needs GIT_CONFIG_GLOBAL (git >= 2.32). On older git the whole section is skipped,
# not failed. Version parsed from `git --version` (first two numeric fields).
_gv="$(git --version 2>/dev/null | sed -n 's/^[^0-9]*\([0-9][0-9]*\)\.\([0-9][0-9]*\).*/\1 \2/p')"
_gmaj="${_gv%% *}"; _gmin="${_gv##* }"
if [ -n "$_gv" ] && { [ "$_gmaj" -gt 2 ] || { [ "$_gmaj" -eq 2 ] && [ "$_gmin" -ge 32 ]; }; }; then
GLOBAL_CFG="$TMP/global.gitconfig"; : > "$GLOBAL_CFG"
export GIT_CONFIG_GLOBAL="$GLOBAL_CFG"
export ALLOW_NO_SCANNER=1   # keep the secret-scanner gate out of the way of these tests
SENT="ZZSENTINELZZ"
SN=0
new_repo(){   # fresh repo with hooks deployed and NO .blocked
  SN=$((SN+1)); R="$TMP/strict$SN"; mkdir -p "$R/.githooks"
  for hk in pre-commit commit-msg pre-push tag; do cp "$SRC/$hk" "$R/.githooks/"; done
  ( cd "$R" && git init -q && git config core.hooksPath .githooks \
      && git config user.name Developer && git config user.email dev@users.noreply.github.com \
      && git config commit.gpgsign false )
  : > "$GLOBAL_CFG"; printf 'clean message\n' > "$R/msg.txt"
}
run_hook(){   # $1 = hook; runs inside $R with stdin closed; output -> $OUT, exit -> $RC
  OUT="$( cd "$R" && case "$1" in
    pre-commit) sh .githooks/pre-commit ;;
    commit-msg) sh .githooks/commit-msg msg.txt ;;
    pre-push)   sh .githooks/pre-push origin url ;;
    tag)        sh .githooks/tag v1 ;;
  esac </dev/null 2>&1 )"; RC=$?
}
blocks_strict(){ [ "$RC" -ne 0 ] && printf '%s' "$OUT" | grep -q 'commitguard.strict' \
  && printf '%s' "$OUT" | grep -q 'setup-commit-guard' && printf '%s' "$OUT" | grep -qi 'bypass'; }
HOOKS="pre-commit commit-msg pre-push tag"

for h in $HOOKS; do
  # S1. strict unset + missing file -> continues (today's behaviour)
  new_repo; run_hook "$h"
  [ "$RC" -eq 0 ] && ! printf '%s' "$OUT" | grep -q 'commitguard.strict' \
    && ok "$h: strict unset + missing .blocked continues" || no "$h: strict unset + missing .blocked continues"
  # S2. strict=false + missing file -> continues
  new_repo; git -C "$R" config commitguard.strict false; run_hook "$h"
  [ "$RC" -eq 0 ] && ok "$h: strict=false + missing continues" || no "$h: strict=false + missing continues"
  # S3. strict=true + missing file -> blocks with fix message
  new_repo; git -C "$R" config commitguard.strict true; run_hook "$h"
  blocks_strict && ok "$h: strict + missing blocks with message" || no "$h: strict + missing blocks with message"
  # S4. strict + empty / comments-only file -> blocks; sentinel in a comment is never echoed
  new_repo; git -C "$R" config commitguard.strict true
  printf '# %s\n\n' "$SENT" > "$R/.githooks/.blocked"; run_hook "$h"
  blocks_strict && ! printf '%s' "$OUT" | grep -q "$SENT" \
    && ok "$h: strict + empty patterns blocks, no contents printed" || no "$h: strict + empty patterns blocks, no contents printed"
  # S5. same empty file, strict off -> continues
  new_repo; printf '# comment only\n' > "$R/.githooks/.blocked"; run_hook "$h"
  [ "$RC" -eq 0 ] && ok "$h: strict off + empty patterns continues" || no "$h: strict off + empty patterns continues"
  # S6. strict + invalid ERE -> blocks (never prints the pattern); strict off keeps warn+continue
  new_repo; git -C "$R" config commitguard.strict true
  printf '[unclosed(%s\n' "$SENT" > "$R/.githooks/.blocked"; run_hook "$h"
  blocks_strict && ! printf '%s' "$OUT" | grep -q "$SENT" \
    && ok "$h: strict + invalid pattern blocks, no contents printed" || no "$h: strict + invalid pattern blocks, no contents printed"
  git -C "$R" config --unset commitguard.strict; run_hook "$h"
  [ "$RC" -eq 0 ] && ok "$h: strict off + invalid pattern still warns+continues" || no "$h: strict off + invalid pattern still warns+continues"
  # S7. strict + valid file + clean -> unchanged (passes)
  new_repo; git -C "$R" config commitguard.strict true
  printf 'ZZBLOCKNAMEZZ\n' > "$R/.githooks/.blocked"; run_hook "$h"
  [ "$RC" -eq 0 ] && ok "$h: strict + valid file passes" || no "$h: strict + valid file passes"
  # S8. unreadable file (skipped where the OS cannot make a file unreadable, e.g. Windows)
  new_repo; git -C "$R" config commitguard.strict true
  printf 'ZZBLOCKNAMEZZ\n' > "$R/.githooks/.blocked"; chmod 000 "$R/.githooks/.blocked" 2>/dev/null
  if [ -r "$R/.githooks/.blocked" ]; then printf '  SKIP: %s: unreadable-file case (OS cannot revoke read access)\n' "$h"
  else run_hook "$h"; blocks_strict && ok "$h: strict + unreadable blocks" || no "$h: strict + unreadable blocks"; fi
  chmod 600 "$R/.githooks/.blocked" 2>/dev/null
done

# S9. strict + valid file still BLOCKS a real leak (existing check not weakened). The
#     block must come from the leak itself, not from the strict-mode missing/invalid-file
#     block, so the output must not carry the strict-mode marker.
new_repo; git -C "$R" config commitguard.strict true; printf 'ZZBLOCKNAMEZZ\n' > "$R/.githooks/.blocked"
printf 'x ZZBLOCKNAMEZZ y\n' > "$R/leak.txt"; git -C "$R" add leak.txt; run_hook pre-commit
[ "$RC" -ne 0 ] && ! printf '%s' "$OUT" | grep -q 'commitguard.strict' \
  && ok "strict + valid file still blocks a leak" || no "strict + valid file still blocks a leak"

# S10. value variants (documented rule: git boolean parsing; true/yes/on/1 => strict;
#      false/no/off/0 => off; any unparsable value => strict, fail closed)
for v in true True TRUE yes on 1 banana; do
  new_repo; git -C "$R" config commitguard.strict "$v"; run_hook pre-commit
  blocks_strict && ok "strict value '$v' => strict" || no "strict value '$v' => strict"
done
for v in false False no off 0; do
  new_repo; git -C "$R" config commitguard.strict "$v"; run_hook pre-commit
  [ "$RC" -eq 0 ] && ok "strict value '$v' => off" || no "strict value '$v' => off"
done

# S11. precedence: repo-local overrides global
new_repo; git config --file "$GLOBAL_CFG" commitguard.strict true; run_hook pre-commit
blocks_strict && ok "global strict=true applies" || no "global strict=true applies"
git -C "$R" config commitguard.strict false; run_hook pre-commit
[ "$RC" -eq 0 ] && ok "local false overrides global true" || no "local false overrides global true"
new_repo; git config --file "$GLOBAL_CFG" commitguard.strict false; git -C "$R" config commitguard.strict true; run_hook pre-commit
blocks_strict && ok "local true overrides global false" || no "local true overrides global false"

# S12. linked worktree: strict falls back to the main worktree's .blocked (a fresh
#      worktree has no copy of the gitignored file). Commits are built with plumbing so
#      no hook runs while setting up. Default (strict off) keeps skipping in a worktree.
mk_commit(){  # $1 = repo; prints the sha of a new root commit of the current index
  ( cd "$1" && git commit-tree "$(git write-tree)" -m init )
}
run_wt(){     # $1 = hook; runs the main repo's hook copy from inside $WT
  OUT="$( cd "$WT" && case "$1" in
    pre-commit) sh "$R/.githooks/pre-commit" ;;
    commit-msg) sh "$R/.githooks/commit-msg" "$R/msg.txt" ;;
    pre-push)   sh "$R/.githooks/pre-push" origin url ;;
    tag)        sh "$R/.githooks/tag" v1 ;;
  esac </dev/null 2>&1 )"; RC=$?
}
new_repo; printf 'ZZBLOCKNAMEZZ\n' > "$R/.githooks/.blocked"
git -C "$R" update-ref refs/heads/main "$(mk_commit "$R")" && git -C "$R" symbolic-ref HEAD refs/heads/main
WT="$TMP/strict${SN}-wt"; git -C "$R" worktree add -q "$WT" -b wt >/dev/null 2>&1
if [ ! -d "$WT" ] || [ -f "$WT/.githooks/.blocked" ]; then no "worktree fixture (worktree without .blocked)"; fi
git -C "$R" config commitguard.strict true
for h in $HOOKS; do
  run_wt "$h"
  [ "$RC" -eq 0 ] && ok "$h: strict in a fresh worktree uses the main .blocked" || no "$h: strict in a fresh worktree uses the main .blocked"
done
printf 'x ZZBLOCKNAMEZZ y\n' > "$WT/leak.txt"; git -C "$WT" add leak.txt; run_wt pre-commit
[ "$RC" -ne 0 ] && ! printf '%s' "$OUT" | grep -q 'commitguard.strict' \
  && ok "strict worktree fallback still blocks a leak" || no "strict worktree fallback still blocks a leak"
git -C "$R" config --unset commitguard.strict; run_wt pre-commit
[ "$RC" -eq 0 ] && ok "strict off in a worktree still skips (default unchanged)" || no "strict off in a worktree still skips (default unchanged)"
git -C "$R" config commitguard.strict true; rm -f "$R/.githooks/.blocked"; run_wt pre-commit
blocks_strict && ok "strict worktree with no main .blocked blocks" || no "strict worktree with no main .blocked blocks"

# S13. hooks print a sha or nothing, never the matched text (file name, identity, ref
#      name, tag). Checked case-insensitively since matching is -i.
new_repo; printf 'ZZBLOCKNAMEZZ\n' > "$R/.githooks/.blocked"
printf 'clean\n' > "$R/zzblocknamezz-notes.txt"; git -C "$R" add zzblocknamezz-notes.txt; run_hook pre-commit
[ "$RC" -ne 0 ] && ! printf '%s' "$OUT" | grep -qi 'ZZBLOCKNAMEZZ' \
  && ok "pre-commit filename hit prints no matched text" || no "pre-commit filename hit prints no matched text"
c="$( cd "$R" && GIT_AUTHOR_NAME=ZZBLOCKNAMEZZ GIT_AUTHOR_EMAIL=a@example.com \
      GIT_COMMITTER_NAME=Developer GIT_COMMITTER_EMAIL=d@example.com git commit-tree "$(git write-tree)" -m init )"
Z=0000000000000000000000000000000000000000
OUT="$( cd "$R" && printf 'refs/heads/x %s refs/heads/zzblocknamezz-br %s\n' "$c" "$Z" | sh .githooks/pre-push origin url 2>&1 )"; RC=$?
[ "$RC" -ne 0 ] && ! printf '%s' "$OUT" | grep -qi 'ZZBLOCKNAMEZZ' && printf '%s' "$OUT" | grep -q "$c" \
  && ok "pre-push identity + ref-name hits print shas only" || no "pre-push identity + ref-name hits print shas only"
OUT="$( cd "$R" && printf 'refs/heads/x %s refs/heads/clean-br %s\n' "$c" "$Z" | sh .githooks/pre-push origin url 2>&1 )"; RC=$?
[ "$RC" -ne 0 ] && printf '%s' "$OUT" | grep -q "commit $c" && ! printf '%s' "$OUT" | grep -qi 'ZZBLOCKNAMEZZ' \
  && ok "pre-push identity-only hit prints the commit sha only" || no "pre-push identity-only hit prints the commit sha only"
git -C "$R" update-ref refs/heads/main "$(mk_commit "$R")"
GIT_COMMITTER_NAME=ZZBLOCKNAMEZZ GIT_COMMITTER_EMAIL=a@example.com git -C "$R" tag -a zzblocknamezz-tagsrc -m m refs/heads/main >/dev/null 2>&1
t="$(git -C "$R" rev-parse refs/tags/zzblocknamezz-tagsrc)"
OUT="$( cd "$R" && printf 'refs/tags/zzblocknamezz-tagsrc %s refs/tags/zzblocknamezz-tagdst %s\n' "$t" "$Z" | sh .githooks/pre-push origin url 2>&1 )"; RC=$?
[ "$RC" -ne 0 ] && ! printf '%s' "$OUT" | grep -qi 'ZZBLOCKNAMEZZ' && printf '%s' "$OUT" | grep -q "$t" \
  && ok "pre-push annotated-tag hit prints the tag sha only" || no "pre-push annotated-tag hit prints the tag sha only"

# S14. gitleaks exit above 1 (scanner error): strict BLOCKS, default warns and continues.
#      A shim named gitleaks first on PATH exits 2. Then real-gitleaks cases (skipped
#      when gitleaks is not installed): the first commit of a fresh repo (no HEAD) must
#      not trip strict, and a broken .gitleaks.toml blocks (gitleaks exits 1 for it).
GLSHIM="$TMP/glshim"; mkdir -p "$GLSHIM"
printf '#!/bin/sh\necho "shim scanner error" >&2\nexit 2\n' > "$GLSHIM/gitleaks"; chmod +x "$GLSHIM/gitleaks"
new_repo; printf 'ZZBLOCKNAMEZZ\n' > "$R/.githooks/.blocked"
printf 'clean\n' > "$R/a.txt"; git -C "$R" add a.txt
git -C "$R" config commitguard.strict true
OUT="$( cd "$R" && PATH="$GLSHIM:$PATH" sh .githooks/pre-commit </dev/null 2>&1 )"; RC=$?
[ "$RC" -ne 0 ] && printf '%s' "$OUT" | grep -q 'commitguard.strict' \
  && ok "strict + gitleaks exit 2 blocks" || no "strict + gitleaks exit 2 blocks"
git -C "$R" config --unset commitguard.strict
OUT="$( cd "$R" && PATH="$GLSHIM:$PATH" sh .githooks/pre-commit </dev/null 2>&1 )"; RC=$?
[ "$RC" -eq 0 ] && printf '%s' "$OUT" | grep -q 'inconclusive' \
  && ok "strict off + gitleaks exit 2 warns and continues" || no "strict off + gitleaks exit 2 warns and continues"
if [ -n "$GLDIR" ]; then
  git -C "$R" config commitguard.strict true; run_hook pre-commit
  [ "$RC" -eq 0 ] && ok "strict + real gitleaks: first commit of a fresh repo passes" || no "strict + real gitleaks: first commit of a fresh repo passes"
  printf 'this is [ not toml\n' > "$R/.gitleaks.toml"; run_hook pre-commit
  [ "$RC" -ne 0 ] && ok "strict + broken .gitleaks.toml blocks" || no "strict + broken .gitleaks.toml blocks"
  rm -f "$R/.gitleaks.toml"
else
  printf '  SKIP: real-gitleaks cases (gitleaks not installed)\n'
fi
unset GIT_CONFIG_GLOBAL ALLOW_NO_SCANNER
else
  printf '  SKIP: strict-mode section (git >= 2.32 required for GIT_CONFIG_GLOBAL; found %s)\n' "$(git --version 2>/dev/null)"
fi
cd "$TMP" || exit 1

printf '\n%d passed, %d failed\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
