"""Agent 4 - Triage agent (Claude).

Takes every SARIF file from the scanners and agents, removes duplicates,
merges findings that several tools agree on, and asks Claude to judge each
eligible finding with the surrounding code: true positive, false positive or
uncertain, with a reason a human can audit.

Guardrails:
- Categories the policy marks "never dismissable" (secrets, malicious
  packages, agent-config) are not sent for a verdict at all.
- The model can raise a severity freely but lower it by at most one level.
- Every dismissal is recorded with its reason and confidence in triaged.json,
  and the policy gate decides whether a dismissal is accepted.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any

from .findings import SEVERITIES, SEVERITY_RANK, Finding, load_sarif
from .gitctx import PRContext
from .llm import ClaudeClient, redact, wrap_untrusted

BATCH = 12
MAX_TRIAGED = 72
CONTEXT_LINES = 15

SYSTEM = """You are an application-security triage engineer. For each scanner finding, look at the code
context and decide whether it is a real, exploitable issue in this codebase.
- true_positive: attacker-reachable and exploitable as described (or a real secret/misconfiguration).
- false_positive: the flagged code is safe here (input is constant or validated, sanitiser present, test-only
  code, dead code, the rule misread the API). Say exactly why.
- uncertain: you cannot tell from the context given.
Be conservative: only answer false_positive when the code context clearly shows the issue cannot be exploited.
You may adjust severity to reflect real impact and reachability."""

SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "verdicts": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "id": {"type": "integer"},
                    "verdict": {"type": "string", "enum": ["true_positive", "false_positive", "uncertain"]},
                    "confidence": {"type": "number", "minimum": 0, "maximum": 1},
                    "adjusted_severity": {"type": "string", "enum": ["critical", "high", "medium", "low", "info"]},
                    "reason": {"type": "string"},
                },
                "required": ["id", "verdict", "confidence", "reason"],
            },
        }
    },
    "required": ["verdicts"],
}


def load_all(sarif_dir: str | Path, repo_dir: str | Path | None = None) -> list[Finding]:
    out: list[Finding] = []
    for p in sorted(Path(sarif_dir).glob("*.sarif")):
        out.extend(load_sarif(p, repo_dir))
    return out


def dedupe(findings: list[Finding]) -> list[Finding]:
    """Exact duplicates collapse. SAST/AI findings on the same line (same tool) or within two lines
    (different tools) merge into the most severe one; the others are listed as corroboration."""
    seen: dict[tuple, Finding] = {}
    for f in findings:
        key = (f.tool, f.rule_id, f.path, f.line)
        if key in seen:
            continue
        seen[key] = f
    result: list[Finding] = []
    for f in sorted(seen.values(), key=lambda x: (-SEVERITY_RANK.get(x.severity, 2), x.category == "ai-review")):
        merged = False
        if f.category in ("sast", "ai-review") and f.path:
            for g in result:
                near = g.line == f.line if g.tool == f.tool else abs(g.line - f.line) <= 2
                if g.category in ("sast", "ai-review") and g.path == f.path and near:
                    g.corroborated_by.append(f"{f.tool}/{f.rule_id}")
                    merged = True
                    break
        if not merged:
            result.append(f)
    return result


def _context(ctx: PRContext, f: Finding) -> str:
    if not f.path:
        return "(no file location)"
    text = ctx.file_at(f.path)
    if text is None:
        p = ctx.repo_dir / f.path
        text = p.read_text(errors="replace") if p.is_file() else ""
    lines = text.splitlines()
    if not lines:
        return "(file not available)"
    start = max(f.line - CONTEXT_LINES, 1)
    end = min(f.line + CONTEXT_LINES, len(lines))
    numbered = [f"{'>>' if i == f.line else '  '}{i:5d}| {lines[i - 1][:240]}" for i in range(start, end + 1)]
    return redact("\n".join(numbered))


def _clamp(original: str, proposed: str | None) -> str:
    if not proposed or proposed not in SEVERITY_RANK:
        return original
    o, p = SEVERITY_RANK[original], SEVERITY_RANK[proposed]
    return SEVERITIES[max(p, o - 1)]  # raise freely, lower by one level at most


def run(ctx: PRContext, llm: ClaudeClient, sarif_dir: str | Path, eligible_categories: list[str],
        exclude=lambda p: False) -> tuple[list[Finding], dict[str, Any]]:
    findings = [f for f in dedupe(load_all(sarif_dir, ctx.repo_dir)) if not exclude(f.path)]
    eligible = [f for f in findings if f.category in eligible_categories]
    for f in findings:
        if f.category not in eligible_categories:
            f.verdict = "not_eligible"
            f.triage_reason = f"category '{f.category}' is never dismissed by AI; a human must review it"
    meta: dict[str, Any] = {"total": len(findings), "eligible": len(eligible), "llm_triaged": 0}
    if not llm.enabled or not eligible:
        return findings, meta
    to_triage = eligible[:MAX_TRIAGED]
    for start in range(0, len(to_triage), BATCH):
        batch = to_triage[start:start + BATCH]
        parts = []
        for idx, f in enumerate(batch):
            parts.append(f"### Finding {idx}\nTool: {f.tool}  Rule: {f.rule_id}  Severity: {f.severity}  "
                         f"Category: {f.category}\nLocation: {f.path}:{f.line}\nMessage: {redact(f.message[:600])}\n"
                         f"Also reported by: {', '.join(f.corroborated_by) or 'none'}\n"
                         f"{wrap_untrusted('code', _context(ctx, f))}")
        user = (f"AI-authored change: {ctx.ai_authored}. Triage these {len(batch)} findings. "
                "Use the finding number as id.\n\n" + "\n\n".join(parts))
        out = llm.report(SYSTEM, user, "report_triage", "Report a verdict for every finding.", SCHEMA)
        if not out:
            continue
        for v in out.get("verdicts") or []:
            try:
                f = batch[int(v["id"])]
            except (KeyError, ValueError, IndexError, TypeError):
                continue
            f.verdict = v.get("verdict", "uncertain")
            f.confidence = float(v.get("confidence", 0))
            f.triage_reason = str(v.get("reason", ""))[:600]
            new_sev = _clamp(f.severity, v.get("adjusted_severity"))
            if new_sev != f.severity:
                f.extra["original_severity"] = f.severity
                f.severity = new_sev
            meta["llm_triaged"] += 1
    return findings, meta
