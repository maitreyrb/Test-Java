"""Git and pull-request context: changed files, diffs, AI provenance, labels."""
from __future__ import annotations

import fnmatch
import json
import os
import re
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

# Commit trailers / markers that coding agents add. Used to apply a stricter
# policy to agent-written changes (OWASP Agentic ASI09: human-agent trust).
AI_MARKERS = [
    r"co-authored-by:.*\b(claude|anthropic)\b",
    r"co-authored-by:.*\b(copilot|github-copilot)\b",
    r"co-authored-by:.*\b(cursor|cursoragent)\b",
    r"co-authored-by:.*\b(codex|openai|chatgpt)\b",
    r"co-authored-by:.*\b(gemini|jules|google-labs)\b",
    r"co-authored-by:.*\b(devin|windsurf|codeium|amazon q|kiro|cline|aider|junie)\b",
    r"generated with \[?claude code",
    r"\bgenerated (by|with) (ai|copilot|cursor|codex)\b",
    r"^claude-session:",
]
AI_LABELS = {"ai-generated", "ai-assisted", "copilot", "claude", "codex", "agent-authored"}

SKIP_DIFF_GLOBS = [
    "*.lock", "package-lock.json", "pnpm-lock.yaml", "yarn.lock", "poetry.lock", "Cargo.lock", "go.sum",
    "*.min.js", "*.min.css", "*.map", "*.svg", "*.png", "*.jpg", "*.jpeg", "*.gif", "*.ico", "*.pdf",
    "*.woff", "*.woff2", "*.ttf", "vendor/*", "node_modules/*", "dist/*", "build/*",
]


def _git(args: list[str], cwd: str | Path = ".") -> str:
    res = subprocess.run(["git", *args], cwd=cwd, capture_output=True, text=True, errors="replace")
    if res.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)} failed: {res.stderr.strip()[:300]}")
    return res.stdout


@dataclass
class PRContext:
    repo_dir: Path
    base: str
    head: str
    changed_files: list[str] = field(default_factory=list)
    labels: list[str] = field(default_factory=list)
    ai_authored: bool = False
    ai_evidence: list[str] = field(default_factory=list)

    def file_at(self, path: str, ref: str | None = None) -> str | None:
        ref = ref or self.head
        try:
            return _git(["show", f"{ref}:{path}"], cwd=self.repo_dir)
        except RuntimeError:
            return None

    def diff(self, paths: list[str] | None = None, context: int = 3) -> str:
        args = ["diff", f"-U{context}", "--no-color", f"{self.base}...{self.head}", "--"]
        args += paths or []
        return _git(args, cwd=self.repo_dir)

    def reviewable_files(self) -> list[str]:
        return [f for f in self.changed_files if not any(fnmatch.fnmatch(f, g) for g in SKIP_DIFF_GLOBS)]

    def added_lines(self, path: str) -> list[tuple[int, str]]:
        """(line_number_in_head, text) for every added line of a file."""
        out: list[tuple[int, str]] = []
        line_no = 0
        for raw in self.diff([path], context=0).splitlines():
            if raw.startswith("@@"):
                m = re.search(r"\+(\d+)", raw)
                line_no = int(m.group(1)) if m else 0
            elif raw.startswith("+") and not raw.startswith("+++"):
                out.append((line_no, raw[1:]))
                line_no += 1
        return out


def _labels_from_env() -> list[str]:
    raw = os.environ.get("PR_LABELS", "")
    if raw:
        try:
            val = json.loads(raw)
            if isinstance(val, list):
                return [str(v) for v in val]
        except json.JSONDecodeError:
            return [x.strip() for x in raw.split(",") if x.strip()]
    event_path = os.environ.get("GITHUB_EVENT_PATH")
    if event_path and Path(event_path).exists():
        try:
            ev = json.loads(Path(event_path).read_text())
            return [lbl["name"] for lbl in (ev.get("pull_request") or {}).get("labels", [])]
        except (json.JSONDecodeError, KeyError, TypeError):
            return []
    return []


def detect_ai_provenance(repo_dir: Path, base: str, head: str, labels: list[str]) -> tuple[bool, list[str]]:
    evidence: list[str] = []
    for lbl in labels:
        if lbl.lower() in AI_LABELS:
            evidence.append(f"label:{lbl}")
    try:
        log = _git(["log", "--format=%H%x1f%an%x1f%ae%x1f%B%x1e", f"{base}..{head}"], cwd=repo_dir)
    except RuntimeError:
        log = ""
    for entry in log.split("\x1e"):
        parts = entry.strip().split("\x1f")
        if len(parts) < 4:
            continue
        sha, author, email, body = parts
        blob = f"author: {author} <{email}>\n{body}".lower()
        if re.search(r"copilot|claude|devin|codex|cursor|jules|kiro", f"{author} {email}".lower()):
            evidence.append(f"commit {sha[:8]} author {author}")
            continue
        for pat in AI_MARKERS:
            if re.search(pat, blob, flags=re.MULTILINE):
                evidence.append(f"commit {sha[:8]} matches '{pat}'")
                break
    return bool(evidence), evidence


def load_context(repo_dir: str | Path = ".", base: str | None = None, head: str | None = None) -> PRContext:
    repo = Path(repo_dir).resolve()
    base = base or os.environ.get("BASE_SHA") or os.environ.get("GITHUB_BASE_SHA") or "origin/main"
    head = head or os.environ.get("HEAD_SHA") or os.environ.get("GITHUB_HEAD_SHA") or "HEAD"
    try:
        changed = [f for f in _git(["diff", "--name-only", "--diff-filter=ACMR", f"{base}...{head}"], cwd=repo)
                   .splitlines() if f.strip()]
    except RuntimeError:
        changed = []
    labels = _labels_from_env()
    ai, evidence = detect_ai_provenance(repo, base, head, labels)
    return PRContext(repo_dir=repo, base=base, head=head, changed_files=changed, labels=labels,
                     ai_authored=ai, ai_evidence=evidence)
