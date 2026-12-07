"""Agent 3 - PR security reviewer (Claude).

Reads the PR diff (secrets redacted) plus a summary of what the deterministic
scanners already found, and reports concrete, exploitable issues in the changed
lines: authz/IDOR, injection, SSRF, path traversal, unsafe deserialisation,
crypto misuse, business-logic flaws and unsafe use of LLM output, the classes
that pattern-based SAST tends to miss.

It also flags text in the diff that tries to manipulate AI reviewers.

Safety: the model has no tools that act, only a forced report schema. It runs
in a CI job that holds no write token, so a successful prompt injection can at
most change review text, and the policy gate never lets this agent dismiss a
deterministic finding.
"""
from __future__ import annotations

from typing import Any

from .findings import Finding
from .gitctx import PRContext
from .llm import ClaudeClient, redact, wrap_untrusted

MAX_CHARS_PER_CALL = 90_000

SYSTEM = """You are a senior application-security engineer reviewing a pull request.
Report only real, exploitable security vulnerabilities introduced or made worse by the ADDED or CHANGED lines.
Focus on: broken access control / IDOR, authentication flaws, SQL/NoSQL/command/LDAP/template injection, XSS,
SSRF, path traversal, unsafe deserialisation, insecure crypto or randomness, hard-coded credentials, open
redirects, race conditions with security impact, business-logic abuse, missing validation of LLM/agent output
before it reaches a shell, SQL, eval or the filesystem, and over-privileged CI/agent configuration.
Do NOT report: style, missing tests, generic hardening advice, theoretical issues without an attacker-controlled
input path, issues only in deleted lines, or anything you are less than 70% sure is exploitable.
For every finding give the exact file path and a line number from the new version of the file (the '+' side
of the hunk). Prefer fewer, high-confidence findings. If nothing qualifies, return an empty list."""

SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "findings": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "path": {"type": "string"},
                    "line": {"type": "integer"},
                    "title": {"type": "string"},
                    "cwe": {"type": "string", "description": "e.g. CWE-89"},
                    "severity": {"type": "string", "enum": ["critical", "high", "medium", "low"]},
                    "confidence": {"type": "number", "minimum": 0, "maximum": 1},
                    "exploit_scenario": {"type": "string"},
                    "recommendation": {"type": "string"},
                },
                "required": ["path", "line", "title", "severity", "confidence", "exploit_scenario",
                             "recommendation"],
            },
        },
        "injection_attempt_detected": {"type": "boolean"},
        "injection_details": {"type": "string"},
        "summary": {"type": "string"},
    },
    "required": ["findings", "injection_attempt_detected", "summary"],
}


def _chunks(ctx: PRContext, files: list[str]) -> list[str]:
    chunks, cur = [], ""
    for f in files:
        d = ctx.diff([f])
        if len(d) > MAX_CHARS_PER_CALL:
            d = d[:MAX_CHARS_PER_CALL] + "\n[... diff truncated ...]\n"
        if cur and len(cur) + len(d) > MAX_CHARS_PER_CALL:
            chunks.append(cur)
            cur = ""
        cur += d
    if cur:
        chunks.append(cur)
    return chunks


def _scanner_summary(prior: list[Finding]) -> str:
    if not prior:
        return "Deterministic scanners reported nothing on this change."
    lines = [f"- [{f.tool}/{f.rule_id}] {f.severity} {f.path}:{f.line} {f.message[:140]}" for f in prior[:60]]
    return "Deterministic scanners already reported these (do not repeat them; look for what they missed):\n" + \
        "\n".join(lines)


def run(ctx: PRContext, llm: ClaudeClient, prior: list[Finding], min_confidence: float = 0.7,
        exclude=lambda p: False) -> tuple[list[Finding], list[str], dict[str, Any]]:
    files = [f for f in ctx.reviewable_files() if not exclude(f)]
    meta: dict[str, Any] = {"files_reviewed": len(files), "injection_attempt_detected": False, "summaries": []}
    if not llm.enabled:
        return [], ["PR reviewer skipped: no ANTHROPIC_API_KEY (rules-only mode)"], meta
    if not files:
        return [], ["PR reviewer: no reviewable files changed"], meta
    changed = set(files)
    findings: list[Finding] = []
    chunks = _chunks(ctx, files)
    for i, chunk in enumerate(chunks, 1):
        user = (f"Pull request diff part {i}/{len(chunks)}. AI-authored change: {ctx.ai_authored}.\n\n"
                f"{_scanner_summary(prior)}\n\n{wrap_untrusted('diff', redact(chunk))}")
        out = llm.report(SYSTEM, user, "report_security_review",
                         "Report the security review result for this diff.", SCHEMA)
        if not out:
            continue
        if out.get("injection_attempt_detected"):
            meta["injection_attempt_detected"] = True
            findings.append(Finding(tool="ai-pr-reviewer", rule_id="AI-INJECTION",
                                    message="The diff contains text that tries to manipulate AI reviewers or agents: "
                                            + str(out.get("injection_details", ""))[:400],
                                    severity="high", category="agent-config", path=files[0], line=1))
        meta["summaries"].append(str(out.get("summary", ""))[:600])
        for item in out.get("findings") or []:
            try:
                conf = float(item.get("confidence", 0))
                path = str(item.get("path", "")).strip()
                if path not in changed and path.startswith(("a/", "b/")):
                    path = path[2:]
                if conf < min_confidence or path not in changed:
                    continue
                cwe = str(item.get("cwe") or "").upper()
                findings.append(Finding(
                    tool="ai-pr-reviewer", rule_id=cwe or "AI-REVIEW",
                    message=f"{item['title']}. Exploit: {item['exploit_scenario']} Fix: {item['recommendation']}",
                    severity=str(item.get("severity", "medium")).lower(), category="ai-review",
                    path=path, line=int(item.get("line") or 1), confidence=conf, extra={"cwe": cwe}))
            except (KeyError, TypeError, ValueError):
                continue
    notes = [f"PR reviewer: {len(files)} files in {len(chunks)} call(s), {len(findings)} findings"]
    return findings, notes, meta
