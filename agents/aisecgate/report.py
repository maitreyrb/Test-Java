"""Markdown report for the PR comment and the GitHub job summary."""
from __future__ import annotations

import os
from typing import Any

from .findings import Finding
from .policy import Decision

MARKER = "<!-- ai-security-gate -->"
ICON = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🔵", "info": "⚪"}
HEADLINE = {
    "pass": "✅ **AI Security Gate: passed**",
    "fail": "⛔ **AI Security Gate: blocked**",
    "pass_with_exception": "⚠️ **AI Security Gate: passed with a security exception**",
    "advisory": "⚠️ **AI Security Gate: issues found (advisory mode, not blocking)**",
}


def _loc(f: Finding) -> str:
    if not f.path:
        return "-"
    repo, sha = os.environ.get("GITHUB_REPOSITORY"), os.environ.get("HEAD_SHA")
    label = f"`{f.path}:{f.line}`" if f.line else f"`{f.path}`"
    if repo and sha:
        server = os.environ.get("GITHUB_SERVER_URL", "https://github.com")
        return f"[{label}]({server}/{repo}/blob/{sha}/{f.path}#L{max(f.line, 1)})"
    return label


def _cell(text: str, limit: int = 220) -> str:
    t = " ".join(text.split()).replace("|", "\\|")
    return t if len(t) <= limit else t[: limit - 1] + "…"


def _table(findings: list[Finding], with_verdict: bool = True) -> str:
    rows = ["| Sev | Category | Source | Location | Issue |" + (" AI triage |" if with_verdict else ""),
            "| --- | --- | --- | --- | --- |" + (" --- |" if with_verdict else "")]
    for f in findings:
        corr = f" (+{', '.join(f.corroborated_by)})" if f.corroborated_by else ""
        verdict = ""
        if with_verdict:
            v = f.verdict.replace("_", " ")
            verdict = f" {v}{f' ({f.confidence:.2f})' if f.confidence else ''}: {_cell(f.triage_reason, 120)} |" \
                if f.triage_reason else f" {v} |"
        rows.append(f"| {ICON.get(f.severity, '')} {f.severity} | {f.category} | {f.tool}/{_cell(f.rule_id, 40)}{corr}"
                    f" | {_loc(f)} | {_cell(f.message)} |{verdict}")
    return "\n".join(rows)


def render(decision: Decision, meta: dict[str, Any], policy: dict[str, Any]) -> str:
    out = [MARKER, HEADLINE.get(decision.result, decision.result), ""]
    for r in decision.reasons:
        out.append(f"- {r}")
    ai = meta.get("ai_authored")
    llm = meta.get("llm") or {}
    out.append(f"- AI-authored change: **{'yes' if ai else 'no'}**"
               + (f" ({'; '.join(meta.get('ai_evidence', [])[:3])})" if ai else ""))
    if llm.get("enabled"):
        out.append(f"- AI agents: {llm.get('model')} · {llm.get('calls', 0)} calls · "
                   f"{llm.get('input_tokens', 0):,} in / {llm.get('output_tokens', 0):,} out tokens")
    else:
        out.append("- AI agents: **off** (no `ANTHROPIC_API_KEY` secret, or fork PR). Deterministic scanners "
                   "and rule-based agents still ran.")
    if meta.get("injection_attempt_detected"):
        out.append("- ⚠️ The AI reviewer detected text in this PR that tries to manipulate AI reviewers or agents.")
    out.append("")
    if decision.blocking:
        out += ["### Blocking findings", _table(decision.blocking), ""]
    if decision.warnings:
        out += ["<details><summary>Non-blocking findings ({})</summary>".format(len(decision.warnings)), "",
                _table(decision.warnings), "", "</details>", ""]
    if decision.dismissed:
        out += ["<details><summary>Dismissed by AI triage, accepted by policy ({}) - audit these</summary>"
                .format(len(decision.dismissed)), "", _table(decision.dismissed), "", "</details>", ""]
    if decision.preexisting:
        out += ["<details><summary>Pre-existing findings in files this PR does not touch ({}) - not blocking"
                "</summary>".format(len(decision.preexisting)), "", _table(decision.preexisting[:100], False),
                "", "</details>", ""]
    if not (decision.blocking or decision.warnings or decision.dismissed):
        out += ["No security findings on this change.", ""]
    status = meta.get("tool_status") or {}
    if status:
        out.append("<details><summary>Scanner and agent status</summary>\n")
        out += [f"- **{k}**: {v}" for k, v in status.items()]
        out.append("\n</details>\n")
    if decision.result == "fail":
        out.append(f"**Next step:** fix the blocking findings and push. If a finding is a false positive or an "
                   f"accepted risk, ask the security team to add the `{policy.get('exception_label')}` label; "
                   "the exception is recorded on this PR.")
    return "\n".join(out)
