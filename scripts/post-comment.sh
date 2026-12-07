#!/usr/bin/env bash
# Create or update a single "sticky" AI Security Gate comment on the PR.
# Needs GH_TOKEN, GITHUB_REPOSITORY, PR_NUMBER. Usage: post-comment.sh report.md
set -euo pipefail
REPORT="$1"
MARKER="<!-- ai-security-gate -->"

existing="$(gh api --paginate "repos/$GITHUB_REPOSITORY/issues/$PR_NUMBER/comments" \
  --jq ".[] | select(.user.login == \"github-actions[bot]\" and (.body | startswith(\"$MARKER\"))) | .id" | head -n1)"

body="$(jq -Rs '{body: .}' < "$REPORT")"
if [ -n "$existing" ]; then
  gh api --method PATCH "repos/$GITHUB_REPOSITORY/issues/comments/$existing" --input - <<<"$body" > /dev/null
  echo "updated comment $existing"
else
  gh api --method POST "repos/$GITHUB_REPOSITORY/issues/$PR_NUMBER/comments" --input - <<<"$body" > /dev/null
  echo "created comment"
fi
