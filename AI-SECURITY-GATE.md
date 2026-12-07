# AI Security Gate

A pull-request security gate for teams that ship AI-generated code. It follows one rule:
**scanners find, AI agents reason, policy decides, humans approve.**

```
 PR opened / updated
        │
        ▼
 ┌──────────── find (read-only token, no AI) ─────────────┐
 │ gitleaks · semgrep (+AI-era rules) · osv-scanner · zizmor│
 │ Agent 2 dependency gatekeeper · Agent 6 config guardian  │
 └──────────────────────────┬──────────────────────────────┘
                            ▼  SARIF
 ┌──────────── reason (read-only token + Claude key) ──────┐
 │ Agent 3 Claude PR security reviewer                      │
 │ Agent 4 Claude triage (dedupe, verdicts, severity)       │
 └──────────────────────────┬──────────────────────────────┘
                            ▼  triaged.json
 ┌──────────── decide (no AI, no PR code run) ─────────────┐
 │ policy/security-gate.yml → pass / fail / exception       │
 │ sticky PR comment · code-scanning upload · check status  │
 └──────────────────────────────────────────────────────────┘
```

## What each agent does

| Agent | Kind | Catches |
| --- | --- | --- |
| Dependency gatekeeper (`aisecgate deps`) | Rules + live registry/OSV lookups | Packages that don't exist (AI-hallucinated names, slopsquatting), packages or versions younger than the cooldown (72h), typosquats of popular packages, OSV `MAL-*` malware advisories, npm install scripts. Checks manifests **and** `pip install` / `npm i` / `npx` lines added to scripts, Dockerfiles, workflows and docs. |
| Agent-config guardian (`aisecgate config`) | Rules | Coding-agent config that executes or steers code: hooks that download and run code, auto-trusted MCP servers, permission-bypass modes, API base-URL redirection (key theft), unpinned MCP packages, literal keys, hidden Unicode / Trojan Source, prompt-injection text in `CLAUDE.md` / `AGENTS.md` / Cursor / Copilot rules, and workflows that run a coding agent on untrusted triggers with write access. |
| PR security reviewer (`aisecgate reason`) | Claude | Logic flaws that pattern scanners miss (IDOR, authz, SSRF, injection through indirect paths, unsafe use of LLM output), plus text in the PR that tries to manipulate AI reviewers. |
| Triage agent (`aisecgate reason`) | Claude | Merges duplicate findings across tools, judges each SAST/dependency/CI finding with code context (true/false positive, with a written reason), and adjusts severity. |
| Policy gate (`aisecgate decide`) | Policy-as-code | Decides pass/fail from `policy/security-gate.yml`, writes the PR comment and job summary. |

Deterministic scanners: [gitleaks](https://github.com/gitleaks/gitleaks) (secrets in the PR's commits),
[Semgrep](https://semgrep.dev) (registry `p/default` plus `rules/semgrep/ai-era.yml`),
[osv-scanner](https://github.com/google/osv-scanner) (known-vulnerable dependencies),
[zizmor](https://zizmor.sh) (GitHub Actions security). Versions are pinned and binaries are checksum-verified in
`scripts/install-tools.sh`.

## Guardrails built in

- **AI can't merge, push or post.** The Claude job has a read-only `GITHUB_TOKEN`; only the non-AI `decide` job can
  comment. A prompt injection in the PR can at most change AI text, and the policy limits what that text can do.
- **AI can't dismiss what matters.** Leaked secrets, malicious or hallucinated packages, and agent-config findings are never sent
  to the model for a verdict. Elsewhere, an AI "false positive" is accepted only at ≥0.85 confidence, never for a
  critical, and never on AI-authored changes.
- **Stricter bar for AI-written code.** Commits with AI co-author trailers (Claude, Copilot, Cursor, Codex, Gemini,
  Devin…) or an `ai-generated` label are blocked at medium severity, not just high.
- **A PR can't weaken its own gate.** Repository policy overrides (`.github/security-gate.yml`) are read from the
  base commit.
- **Secrets are redacted** before any code is sent to Claude, and untrusted content is delimited and labelled as data.
- **Degrades safely.** No `ANTHROPIC_API_KEY` (or a fork PR) means rules-only mode; registry lookup failures produce
  "could not verify" findings instead of silent passes.
- **Human exception path.** A maintainer adds the `security-exception-approved` label to accept a risk; the exception is
  recorded in the PR comment.

## Use it

### 1. In this repository

Already wired up in `.github/workflows/security-gate.yml`. Add a repository secret named `ANTHROPIC_API_KEY`
(Settings → Secrets and variables → Actions) to switch on the Claude agents, then make the **Security Gate** check
required in branch protection.

### 2. From any other repository

```yaml
# .github/workflows/security-gate.yml
name: Security Gate
on:
  pull_request:
    types: [opened, synchronize, reopened, labeled, unlabeled]
permissions: {}
jobs:
  gate:
    uses: maitreyrb/Test-Java/.github/workflows/ai-security-gate.yml@<commit-sha>
    permissions:
      contents: read
      pull-requests: write
      security-events: write
    with:
      gate-ref: <same commit-sha>
      # claude-model: claude-opus-5-5   # deeper review, higher cost
      # enforce: false                  # report-only while rolling out
    secrets:
      ANTHROPIC_API_KEY: ${{ secrets.ANTHROPIC_API_KEY }}
```

Pin both `@<commit-sha>` and `gate-ref` to the same commit so a change to this repo can't silently change your gate.

### 3. Locally

```bash
pip install -r agents/requirements.txt semgrep zizmor
scripts/run-local.sh ../my-service origin/main HEAD        # rules-only
ANTHROPIC_API_KEY=... scripts/run-local.sh ../my-service origin/main HEAD
```

### Tests

```bash
cd agents && python -m pytest -q
```

## Tuning the policy

Edit `policy/security-gate.yml` for org-wide defaults, or commit `.github/security-gate.yml` in a repository to
override keys (put it under CODEOWNERS). Useful knobs: `mode: advisory` for rollout, `block_severities`,
`dependency_cooldown_hours`, `llm_dismissal`, `exclude_paths`.

## Cost and data

Each PR makes a handful of Claude calls (one per ~90k characters of diff for review, one per 12 findings for triage,
capped at 12 calls by `AISECGATE_MAX_LLM_CALLS`). The diff and surrounding code, with secrets redacted, are sent to the
Anthropic API. Check this fits the client's data-handling rules before enabling the key on private repositories.

## Roadmap

Next agents from the design doc: fix agent (validated patch PRs), release attestor (SBOM/AI-BOM, SLSA, Sigstore),
deep-hunt agent with sandboxed exploit validation, and CVE responder with CRA reporting drafts.
