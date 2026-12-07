"""Common finding model plus SARIF 2.1.0 read/write helpers.

Every scanner and agent in the gate speaks SARIF, so any tool can be swapped
without touching the triage agent or the policy gate.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Iterable

SEVERITIES = ["info", "low", "medium", "high", "critical"]
SEVERITY_RANK = {s: i for i, s in enumerate(SEVERITIES)}

# Category drives policy: e.g. secrets and malicious packages can never be
# dismissed by an LLM.
TOOL_CATEGORY = {
    "gitleaks": "secret",
    "semgrep": "sast",
    "osv-scanner": "dependency",
    "zizmor": "ci-config",
}

LEVEL_TO_SEVERITY = {"error": "high", "warning": "medium", "note": "low", "none": "info"}
SEVERITY_TO_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}


@dataclass
class Finding:
    tool: str
    rule_id: str
    message: str
    severity: str
    category: str
    path: str = ""
    line: int = 0
    snippet: str = ""
    help_uri: str = ""
    extra: dict[str, Any] = field(default_factory=dict)
    # Filled in by the triage agent.
    verdict: str = "untriaged"  # untriaged | true_positive | false_positive | uncertain | not_eligible
    confidence: float = 0.0
    triage_reason: str = ""
    corroborated_by: list[str] = field(default_factory=list)

    @property
    def fingerprint(self) -> str:
        raw = f"{self.tool}|{self.rule_id}|{self.path}|{self.line}|{self.message[:120]}"
        return hashlib.sha256(raw.encode()).hexdigest()[:16]

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["fingerprint"] = self.fingerprint
        return d

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "Finding":
        d = {k: v for k, v in d.items() if k in cls.__dataclass_fields__}
        return cls(**d)


def normalise_severity(value: Any, default: str = "medium") -> str:
    if value is None:
        return default
    if isinstance(value, (int, float)) or (isinstance(value, str) and value.replace(".", "", 1).isdigit()):
        score = float(value)
        if score >= 9.0:
            return "critical"
        if score >= 7.0:
            return "high"
        if score >= 4.0:
            return "medium"
        if score > 0:
            return "low"
        return "info"
    v = str(value).lower()
    if v in SEVERITY_RANK:
        return v
    if v in LEVEL_TO_SEVERITY:
        return LEVEL_TO_SEVERITY[v]
    return {"moderate": "medium", "error": "high", "warning": "medium"}.get(v, default)


def relativize(uri: str, repo_dir: str | Path | None) -> str:
    """Turn absolute or prefixed SARIF URIs (osv-scanner reports absolute paths) into repo-relative paths."""
    path = uri.removeprefix("file://")
    if not repo_dir or not path:
        return path
    root = str(Path(repo_dir).resolve())
    if path.startswith(root + "/"):
        return path[len(root) + 1:]
    name = Path(root).name
    if path.startswith(name + "/") and not (Path(root) / path).exists() and (Path(root) / path[len(name) + 1:]).exists():
        return path[len(name) + 1:]
    return path


def normalise_sarif_paths(path: str | Path, repo_dir: str | Path) -> int:
    """Rewrite artifact URIs in a SARIF file in place so they are relative to the repository root."""
    p = Path(path)
    try:
        doc = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return 0
    changed = 0
    for run in doc.get("runs", []) or []:
        for res in run.get("results", []) or []:
            for loc in res.get("locations", []) or []:
                art = (loc.get("physicalLocation") or {}).get("artifactLocation") or {}
                if art.get("uri"):
                    new = relativize(art["uri"], repo_dir)
                    if new != art["uri"]:
                        art["uri"] = new
                        art.pop("uriBaseId", None)
                        changed += 1
    if changed:
        p.write_text(json.dumps(doc, indent=2), encoding="utf-8")
    return changed


def _tool_key(name: str) -> str:
    n = name.lower()
    for key in TOOL_CATEGORY:
        if key in n:
            return key
    return n


def load_sarif(path: str | Path, repo_dir: str | Path | None = None) -> list[Finding]:
    """Parse any SARIF file into Findings. Unknown fields are ignored."""
    p = Path(path)
    if not p.exists() or p.stat().st_size == 0:
        return []
    try:
        doc = json.loads(p.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return []
    findings: list[Finding] = []
    for run in doc.get("runs", []) or []:
        driver = (run.get("tool") or {}).get("driver") or {}
        tool_name = driver.get("name", p.stem)
        tool = _tool_key(tool_name)
        rules = {r.get("id"): r for r in driver.get("rules", []) or []}
        for res in run.get("results", []) or []:
            rule_id = res.get("ruleId") or (res.get("rule") or {}).get("id") or "unknown"
            rule = rules.get(rule_id, {})
            props = {**(rule.get("properties") or {}), **(res.get("properties") or {})}
            sev = props.get("aisecgate-severity") or props.get("security-severity")
            level = res.get("level") or (rule.get("defaultConfiguration") or {}).get("level") or "warning"
            severity = normalise_severity(sev, default=LEVEL_TO_SEVERITY.get(level, "medium"))
            if tool == "gitleaks":
                severity = "high"  # every leaked secret is at least high
            if tool == "semgrep" and "." in str(rule_id):
                rule_id = str(rule_id).rsplit(".", 1)[-1]  # drop the config-path prefix
            category = props.get("aisecgate-category") or TOOL_CATEGORY.get(tool, "sast")
            path, line, snippet = "", 0, ""
            locs = res.get("locations") or []
            if locs:
                phys = locs[0].get("physicalLocation") or {}
                path = relativize((phys.get("artifactLocation") or {}).get("uri") or "", repo_dir)
                region = phys.get("region") or {}
                line = int(region.get("startLine") or 0)
                snippet = ((region.get("snippet") or {}).get("text") or "")[:400]
            message = (res.get("message") or {}).get("text") or rule.get("shortDescription", {}).get("text", rule_id)
            help_uri = rule.get("helpUri", "")
            extra = {k: v for k, v in props.items() if not k.startswith("aisecgate-")}
            findings.append(Finding(tool=tool, rule_id=str(rule_id), message=message.strip(), severity=severity,
                                    category=category, path=path, line=line, snippet=snippet,
                                    help_uri=help_uri, extra=extra))
    return findings


def write_sarif(path: str | Path, tool_name: str, findings: Iterable[Finding], information_uri: str = "",
                notes: list[str] | None = None) -> None:
    """Write findings as SARIF 2.1.0, suitable for GitHub code scanning upload."""
    findings = list(findings)
    rules: dict[str, dict[str, Any]] = {}
    results = []
    for f in findings:
        rules.setdefault(f.rule_id, {
            "id": f.rule_id,
            "shortDescription": {"text": f.rule_id},
            "helpUri": f.help_uri or information_uri or "https://github.com/maitreyrb/Test-Java",
            "properties": {"tags": ["security", f.category]},
        })
        result: dict[str, Any] = {
            "ruleId": f.rule_id,
            "level": SEVERITY_TO_LEVEL.get(f.severity, "warning"),
            "message": {"text": f.message},
            "properties": {"aisecgate-severity": f.severity, "aisecgate-category": f.category, **f.extra},
            "partialFingerprints": {"aisecgate/v1": f.fingerprint},
        }
        if f.path:
            region: dict[str, Any] = {"startLine": max(f.line, 1)}
            if f.snippet:
                region["snippet"] = {"text": f.snippet}
            result["locations"] = [{"physicalLocation": {"artifactLocation": {"uri": f.path}, "region": region}}]
        results.append(result)
    run: dict[str, Any] = {
        "tool": {"driver": {"name": tool_name, "informationUri": information_uri or
                            "https://github.com/maitreyrb/Test-Java", "rules": list(rules.values())}},
        "results": results,
    }
    if notes:
        run["invocations"] = [{"executionSuccessful": True,
                               "toolExecutionNotifications": [{"message": {"text": n}, "level": "note"} for n in notes]}]
    doc = {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0", "runs": [run]}
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text(json.dumps(doc, indent=2), encoding="utf-8")


def save_findings_json(path: str | Path, findings: Iterable[Finding], meta: dict[str, Any]) -> None:
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text(json.dumps({"meta": meta, "findings": [f.to_dict() for f in findings]}, indent=2),
                          encoding="utf-8")


def load_findings_json(path: str | Path) -> tuple[dict[str, Any], list[Finding]]:
    doc = json.loads(Path(path).read_text(encoding="utf-8"))
    return doc.get("meta", {}), [Finding.from_dict(d) for d in doc.get("findings", [])]
