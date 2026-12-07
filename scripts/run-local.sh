#!/usr/bin/env bash
# Run the AI Security Gate locally against a git repository, the same way CI does.
# Scanners that are not installed are skipped (and reported as skipped).
#
#   scripts/run-local.sh <repo-path> <base-ref> [head-ref]
#   ANTHROPIC_API_KEY=... scripts/run-local.sh ../my-service origin/main HEAD
set -uo pipefail

GATE="$(cd "$(dirname "$0")/.." && pwd)"
TARGET="$(cd "${1:?repo path}" && pwd)"
BASE="$(git -C "$TARGET" rev-parse "${2:?base ref}")"
HEAD="$(git -C "$TARGET" rev-parse "${3:-HEAD}")"
OUT="${OUT_DIR:-$TARGET/.aisecgate-out}"
# Scan exactly the head commit (like CI), not whatever happens to be checked out.
if [ "$(git -C "$TARGET" rev-parse HEAD)" != "$HEAD" ] || [ -n "$(git -C "$TARGET" status --porcelain)" ]; then
  WT="$(mktemp -d)/head"
  git -C "$TARGET" worktree add --quiet --detach "$WT" "$HEAD"
  trap 'git -C "'"$TARGET"'" worktree remove --force "'"$WT"'"' EXIT
  TARGET="$WT"
fi
export PYTHONPATH="$GATE/agents" BASE_SHA="$BASE" HEAD_SHA="$HEAD"
rm -rf "$OUT" && mkdir -p "$OUT/status"
git -C "$TARGET" show "$BASE:.github/security-gate.yml" > "$OUT/repo-policy.yml" 2>/dev/null || : > "$OUT/repo-policy.yml"
POLICY=(--policy "$GATE/policy/security-gate.yml" --policy "$OUT/repo-policy.yml")
have() { command -v "$1" >/dev/null 2>&1; }

echo "== find (base ${BASE:0:8} -> head ${HEAD:0:8})"
if have gitleaks; then
  gitleaks git --no-banner --redact --exit-code 0 --log-opts="$BASE..$HEAD" --report-format sarif \
    --report-path "$OUT/gitleaks.sarif" "$TARGET" >/dev/null 2>&1 && echo ok > "$OUT/status/gitleaks.txt"
else echo "skipped (not installed)" > "$OUT/status/gitleaks.txt"; fi

if have semgrep; then
  (cd "$TARGET" && semgrep scan --metrics=off --quiet --config "${SEMGREP_CONFIG:-$GATE/rules/semgrep}" \
     --baseline-commit "$BASE" --sarif --output "$OUT/semgrep.sarif" >/dev/null 2>&1) \
    && echo ok > "$OUT/status/semgrep.txt" || echo "error" > "$OUT/status/semgrep.txt"
else echo "skipped (not installed)" > "$OUT/status/semgrep.txt"; fi

if have osv-scanner; then
  osv-scanner scan source --recursive --format sarif --output-file "$OUT/osv-scanner.sarif" "$TARGET" >/dev/null 2>&1
  echo "ok (exit $?)" > "$OUT/status/osv-scanner.txt"
else echo "skipped (not installed)" > "$OUT/status/osv-scanner.txt"; fi

if have zizmor && [ -d "$TARGET/.github/workflows" ]; then
  zizmor --offline --format sarif "$TARGET" > "$OUT/zizmor.sarif" 2>/dev/null
  echo "ok" > "$OUT/status/zizmor.txt"
else echo "skipped" > "$OUT/status/zizmor.txt"; fi

python3 -m aisecgate deps --repo "$TARGET" "${POLICY[@]}" --out "$OUT/dependency-gatekeeper.sarif" \
  && echo ok > "$OUT/status/dependency-gatekeeper.txt"
python3 -m aisecgate config --repo "$TARGET" "${POLICY[@]}" --out "$OUT/agent-config-guardian.sarif" \
  && echo ok > "$OUT/status/agent-config-guardian.txt"

echo "== reason"
python3 -m aisecgate reason --repo "$TARGET" "${POLICY[@]}" --sarif-dir "$OUT" --out "$OUT/triaged.json"

echo "== decide"
python3 -m aisecgate decide "${POLICY[@]}" --triaged "$OUT/triaged.json" --status-dir "$OUT/status" \
  --decision "$OUT/decision.json" --report "$OUT/report.md" --enforce
rc=$?
echo "report: $OUT/report.md"
exit $rc
