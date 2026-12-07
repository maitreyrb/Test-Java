"""Policy-as-code gate: the only component that can pass or block a change.

Agents recommend; this module decides, using a version-controlled YAML policy.
Defaults live in policy/security-gate.yml; a repository can override any key
in .github/security-gate.yml.
"""
from __future__ import annotations

import copy
import fnmatch
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from .findings import SEVERITY_RANK, Finding

DEFAULT_POLICY: dict[str, Any] = {
    "version": 1,
    "mode": "enforce",
    "block_severities": {"default": ["critical", "high"], "ai_authored": ["critical", "high", "medium"]},
    "never_dismissable_categories": ["secret", "malicious-dependency", "agent-config"],
    "llm_triage_categories": ["sast", "ai-review", "ci-config", "dependency"],
    "llm_dismissal": {"enabled": True, "min_confidence": 0.85, "allow_on_ai_authored": False,
                      "max_severity": "high"},
    "uncertain_blocks": True,
    "exception_label": "security-exception-approved",
    "exclude_paths": [],
    "dependency_cooldown_hours": 72,
    "ai_review_min_confidence": 0.7,
    "new_code_only": True,
}


def _merge(base: dict[str, Any], over: dict[str, Any]) -> dict[str, Any]:
    out = copy.deepcopy(base)
    for k, v in (over or {}).items():
        out[k] = _merge(out[k], v) if isinstance(v, dict) and isinstance(out.get(k), dict) else v
    return out


def load_policy(*paths: str | Path | None) -> dict[str, Any]:
    policy = DEFAULT_POLICY
    for p in paths:
        if p and Path(p).is_file():
            policy = _merge(policy, yaml.safe_load(Path(p).read_text()) or {})
    return policy


def excluder(policy: dict[str, Any]):
    globs = policy.get("exclude_paths") or []

    def _excluded(path: str) -> bool:
        return bool(path) and any(fnmatch.fnmatch(path, g) for g in globs)
    return _excluded


@dataclass
class Decision:
    result: str  # pass | fail | pass_with_exception | advisory
    blocking: list[Finding] = field(default_factory=list)
    warnings: list[Finding] = field(default_factory=list)
    dismissed: list[Finding] = field(default_factory=list)
    rejected_dismissals: list[Finding] = field(default_factory=list)
    preexisting: list[Finding] = field(default_factory=list)
    reasons: list[str] = field(default_factory=list)

    @property
    def failed(self) -> bool:
        return self.result == "fail"

    def to_dict(self) -> dict[str, Any]:
        return {"result": self.result, "reasons": self.reasons,
                "counts": {"blocking": len(self.blocking), "warnings": len(self.warnings),
                           "dismissed": len(self.dismissed), "rejected_dismissals": len(self.rejected_dismissals),
                           "preexisting": len(self.preexisting)},
                "blocking": [f.to_dict() for f in self.blocking], "warnings": [f.to_dict() for f in self.warnings],
                "dismissed": [f.to_dict() for f in self.dismissed]}


def decide(findings: list[Finding], policy: dict[str, Any], ai_authored: bool, labels: list[str],
           changed_files: list[str] | None = None) -> Decision:
    block_set = set(policy["block_severities"]["ai_authored" if ai_authored else "default"])
    never = set(policy["never_dismissable_categories"])
    dis = policy["llm_dismissal"]
    max_dismiss = SEVERITY_RANK.get(dis.get("max_severity", "high"), 3)
    excluded = excluder(policy)
    d = Decision(result="pass")
    changed = set(changed_files or [])
    for f in findings:
        if excluded(f.path):
            continue
        # Whole-repo scanners (osv-scanner, zizmor) also report old problems; only code this PR touches can block.
        if policy.get("new_code_only", True) and changed_files is not None and f.path and f.path not in changed:
            d.preexisting.append(f)
            continue
        if f.verdict == "false_positive":
            ok = (dis.get("enabled", True) and f.category not in never
                  and f.confidence >= float(dis.get("min_confidence", 0.85))
                  and (not ai_authored or dis.get("allow_on_ai_authored", False))
                  and SEVERITY_RANK.get(f.severity, 2) <= max_dismiss)
            if ok:
                d.dismissed.append(f)
                continue
            f.triage_reason = f"[AI dismissal rejected by policy] {f.triage_reason}"
            d.rejected_dismissals.append(f)
        if f.verdict == "uncertain" and not policy.get("uncertain_blocks", True):
            d.warnings.append(f)
            continue
        (d.blocking if f.severity in block_set else d.warnings).append(f)
    d.blocking.sort(key=lambda x: -SEVERITY_RANK.get(x.severity, 0))
    d.warnings.sort(key=lambda x: -SEVERITY_RANK.get(x.severity, 0))
    if d.blocking:
        d.reasons.append(f"{len(d.blocking)} finding(s) at blocking severity "
                         f"({', '.join(sorted(block_set, key=lambda s: -SEVERITY_RANK[s]))})"
                         + (" - stricter AI-authored policy applied" if ai_authored else ""))
        if policy.get("exception_label") and policy["exception_label"] in labels:
            d.result = "pass_with_exception"
            d.reasons.append(f"label '{policy['exception_label']}' present: passing with a recorded exception")
        elif policy.get("mode") == "advisory":
            d.result = "advisory"
            d.reasons.append("policy mode is advisory: reporting without blocking")
        else:
            d.result = "fail"
    return d
