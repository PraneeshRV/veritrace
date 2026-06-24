#!/usr/bin/env bash
# Make veritrace seals follow their commits across rebase / amend / cherry-pick.
# git natively copies notes when rewriting commits if this ref is configured.
# Run once per clone, from inside the repo.
set -euo pipefail

git config notes.rewriteRef refs/notes/veritrace
git config notes.rewriteMode overwrite   # newest seal wins on rewrite
echo "Done. veritrace seals (refs/notes/veritrace) now follow rewritten commits."
echo "NOTE: this migrates the seal to the new commit SHA. It does NOT re-map"
echo "line numbers when surrounding code shifts — intra-file line drift is a"
echo "separate, unsolved problem (see SPEC.md)."
