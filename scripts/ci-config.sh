#!/usr/bin/env bash
# Resolve the guard's control-plane config (.tripwireignore, baseline) for a scan.
#
# On a pull request the config is taken from the BASE commit, so the change under test cannot
# silence the findings it introduces (review R-01/R-02). Without a usable base (push, manual run,
# shallow checkout) the repo's own reviewed config is used and a warning is printed.
#
# The criteria manifest is control-plane config too: it defines what "pass" means.
# A pull request whose base commit is not available FAILS CLOSED (use actions/checkout fetch-depth: 0).
#
# Usage: ci-config.sh <target-dir> <base-sha|""> <baseline-name|""> <dest-dir> [criteria-name]
# Exit:  0 = config directory prepared
#        3 = baseline/criteria absent from the base commit, base unavailable, or unsafe path
set -uo pipefail

target=${1:?target repo}
base=${2:-}
baseline=${3:-}
dest=${4:?destination}
criteria=${5:-}
rm -rf "$dest"
mkdir -p "$dest"

refuse() { echo "$1" >&2; exit 3; }
for name in "$baseline" "$criteria"; do
  case "$name" in
    /*|..|../*|*/..|*/../*) refuse "config path '$name' must be relative and stay inside the scanned directory" ;;
  esac
done

# `<rev>:./<path>` resolves relative to -C <target>, so a scan of a sub-directory reads that directory's config.
from_base() { git -C "$target" cat-file -e "$base:./$1" 2>/dev/null; }

if [ -n "$base" ]; then
  # A pull request. No readable base means no trusted config: never fall back to the change under test.
  git -C "$target" cat-file -e "$base^{commit}" 2>/dev/null \
    || refuse "base commit $base is not available (shallow checkout?); set fetch-depth: 0 on actions/checkout"
  if from_base .tripwireignore; then
    git -C "$target" show "$base:./.tripwireignore" > "$dest/.tripwireignore"
  fi
  if [ -n "$baseline" ]; then
    from_base "$baseline" || refuse "baseline '$baseline' does not exist at the base commit; a change may not introduce its own baseline"
    git -C "$target" show "$base:./$baseline" > "$dest/baseline.json"
  fi
  if [ -n "$criteria" ]; then
    from_base "$criteria" || refuse "criteria '$criteria' does not exist at the base commit; merge the manifest first, then enable the input"
    mkdir -p "$dest/$(dirname "$criteria")"
    git -C "$target" show "$base:./$criteria" > "$dest/$criteria"
  fi
else
  # push / manual run: the checkout is the reviewed config.
  [ -f "$target/.tripwireignore" ] && cp "$target/.tripwireignore" "$dest/.tripwireignore"
  if [ -n "$baseline" ] && [ -f "$target/$baseline" ]; then cp "$target/$baseline" "$dest/baseline.json"; fi
  if [ -n "$criteria" ] && [ -f "$target/$criteria" ]; then
    mkdir -p "$dest/$(dirname "$criteria")"
    cp "$target/$criteria" "$dest/$criteria"
  fi
fi
exit 0
