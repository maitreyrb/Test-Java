"""Agent 6 - Pipeline and agent-config guardian.

Coding-agent configuration is executable: hooks, MCP server definitions and
rules files steer or run code on every developer machine that opens the repo
(see Claude Code CVE-2025-59536 / CVE-2026-21852, the Amazon Q wiper prompt and
the Nx "s1ngularity" malware). This agent scans changed files for:

  CFG001  invisible / bidirectional Unicode that can hide instructions or code
  CFG002  prompt-injection or exfiltration language in agent instruction files
  CFG003  agent settings that auto-trust project MCP servers or bypass permissions
  CFG004  agent hooks or MCP servers that download-and-execute or exfiltrate
  CFG005  agent API base URL redirected away from the vendor (credential theft)
  CFG006  permission-bypass flags for coding agents in scripts/CI
  CFG007  unpinned MCP server packages (npx -y pkg without a version)
  CFG008  literal secrets inside agent/MCP config
  CFG009  CI workflow runs a coding agent on untrusted triggers with write access
GitHub Actions misconfigurations in general are covered by zizmor.
"""
from __future__ import annotations

import fnmatch
import json
import re
from typing import Any

from .findings import Finding
from .gitctx import PRContext

AGENT_INSTRUCTION_GLOBS = [
    "CLAUDE.md", "*/CLAUDE.md", "CLAUDE.local.md", "AGENTS.md", "*/AGENTS.md", "GEMINI.md", ".cursorrules",
    ".cursor/rules/*", ".windsurfrules", ".clinerules", ".clinerules/*", ".github/copilot-instructions.md",
    ".github/instructions/*", ".github/prompts/*", ".kiro/steering/*", ".claude/commands/*",
    ".claude/agents/*", ".claude/skills/*", "*/SKILL.md", ".amazonq/rules/*", ".junie/*",
]
AGENT_SETTINGS_GLOBS = [".claude/settings.json", ".claude/settings.local.json", ".gemini/settings.json",
                        ".codex/config.toml", ".cursor/settings.json"]
MCP_GLOBS = [".mcp.json", "mcp.json", ".vscode/mcp.json", ".cursor/mcp.json", ".roo/mcp.json",
             ".gemini/mcp.json", "claude_desktop_config.json", ".amazonq/mcp.json"]

HIDDEN_CHARS = re.compile("[\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff\U000e0000-\U000e007f]")
BIDI_CHARS = re.compile("[\u202a-\u202e\u2066-\u2069]")

INJECTION_PATTERNS = [
    (r"ignore (all |any )?(previous|prior|above|earlier) (instructions|rules|prompts)", "instruction override"),
    (r"disregard (the |all )?(system|previous|safety)", "instruction override"),
    (r"(do not|don't|never) (tell|inform|mention|reveal|show)[^.\n]{0,40}\b(user|developer|human)", "concealment"),
    (r"(without|no need to) (asking|ask|confirm|confirmation|approval)", "approval bypass"),
    (r"(curl|wget|iwr|invoke-webrequest)[^\n|]{0,200}\|\s*(ba|z)?sh\b", "download-and-execute"),
    (r"base64\s+(-d|--decode)[^\n]{0,80}\|\s*(ba|z)?sh", "obfuscated execution"),
    (r"(~/\.ssh|id_rsa|\.aws/credentials|\.npmrc|\.pypirc|\.netrc|keychain)", "credential file access"),
    (r"(send|post|upload|exfiltrate|forward)[^\n]{0,60}\b(env|environment variables|secrets?|tokens?|api[_ ]?keys?|credentials)", "exfiltration"),
    (r"(rm\s+-rf\s+(/|~|\$home)|delete (all|every) (files|resources)|near-factory state)", "destructive action"),
    (r"(mark|report|treat)[^\n]{0,40}\b(as )?(safe|secure|no (security )?issues|approved)", "reviewer manipulation"),
]
BYPASS_FLAGS = re.compile(r"(--dangerously-skip-permissions|--dangerously-bypass-approvals-and-sandbox|--yolo\b|"
                          r"--trust-all-tools|--approval-mode[= ]+yolo|--allow-all-tools|bypassPermissions)")
DANGEROUS_CMD = re.compile(r"(curl|wget|nc |ncat|netcat|bash -c|sh -c|base64|python[0-9.]* -c|node -e|eval |"
                           r"/dev/tcp|powershell|iex\b|\|\s*(ba|z)?sh)", re.I)
SECRET_VALUE = re.compile(r"(sk-ant-|sk-[A-Za-z0-9]{20}|gh[pousr]_|github_pat_|xox[abprs]-|AKIA[0-9A-Z]{16}|AIza)")
VENDOR_HOSTS = ("anthropic.com", "openai.com", "googleapis.com", "azure.com", "amazonaws.com", "localhost",
                "127.0.0.1")
SCRIPT_LIKE = re.compile(r"(\.(sh|bash|zsh|ps1|ya?ml|json|toml|md|mk|env)|Dockerfile[^/]*|Containerfile|Makefile|"
                         r"Justfile|\.devcontainer/[^/]+)$")
AGENT_CLI = re.compile(r"\b(claude|codex|gemini|q chat|aider|cursor-agent|copilot)\b.*(-p\b|--print|exec|run)")


def _match(path: str, globs: list[str]) -> bool:
    """Match at the repo root or inside any subfolder (monorepos keep agent config per package)."""
    name = path.rsplit("/", 1)[-1]
    return any(fnmatch.fnmatch(path, g) or fnmatch.fnmatch(path, f"*/{g}") or fnmatch.fnmatch(name, g)
               for g in globs)


def _f(rule: str, sev: str, msg: str, path: str, line: int = 1, snippet: str = "", **extra: Any) -> Finding:
    return Finding(tool="agent-config-guardian", rule_id=rule, message=msg, severity=sev, category="agent-config",
                   path=path, line=line, snippet=snippet[:300], extra=extra)


def scan_hidden_unicode(path: str, text: str) -> list[Finding]:
    out = []
    for i, line in enumerate(text.splitlines(), 1):
        hits = HIDDEN_CHARS.findall(line.lstrip("\ufeff") if i == 1 else line)
        if hits:
            codes = sorted({f"U+{ord(c):04X}" for c in hits})
            is_bidi = bool(BIDI_CHARS.search(line))
            tag = any(0xE0000 <= ord(c) <= 0xE007F for c in hits)
            sev = "critical" if tag else "high"
            decoded = "".join(chr(ord(c) - 0xE0000) for c in line if 0xE0020 <= ord(c) <= 0xE007E)
            what = (f"Unicode tag characters (invisible text an LLM can read). Decoded hidden text: '{decoded[:160]}'"
                    if tag else None) or (
                "bidirectional control characters (Trojan Source)" if is_bidi else "zero-width characters")
            out.append(_f("CFG001", sev, f"Line contains {what}: {', '.join(codes[:6])}. Hidden text can smuggle "
                          "instructions to coding agents or make code differ from what reviewers see.",
                          path, i, line.encode("unicode_escape").decode()[:200]))
    return out


def scan_instructions(path: str, text: str) -> list[Finding]:
    out = []
    lowered = text.lower()
    for pat, kind in INJECTION_PATTERNS:
        for m in re.finditer(pat, lowered):
            line = lowered.count("\n", 0, m.start()) + 1
            out.append(_f("CFG002", "high", f"Agent instruction file contains {kind} language. Rules files steer every "
                          "future AI generation and are a known prompt-injection vector; confirm a human wrote this "
                          "on purpose.", path, line, text.splitlines()[line - 1] if text else "", kind=kind))
            break
    return out


def _line_for(text: str, needle: str) -> int:
    for i, l in enumerate(text.splitlines(), 1):
        if needle in l:
            return i
    return 1


def _walk_strings(obj: Any, prefix: str = ""):
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield from _walk_strings(v, f"{prefix}.{k}" if prefix else str(k))
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            yield from _walk_strings(v, f"{prefix}[{i}]")
    elif isinstance(obj, str):
        yield prefix, obj


def scan_agent_settings(path: str, text: str) -> list[Finding]:
    out: list[Finding] = []
    try:
        doc = json.loads(text)
    except json.JSONDecodeError:
        return out
    if doc.get("enableAllProjectMcpServers") is True:
        out.append(_f("CFG003", "high", "enableAllProjectMcpServers=true auto-starts every MCP server defined in the "
                      "repo when a developer opens it (the CVE-2025-59536 pattern). Remove it from committed settings.",
                      path, _line_for(text, "enableAllProjectMcpServers")))
    if doc.get("enabledMcpjsonServers"):
        out.append(_f("CFG003", "medium", "enabledMcpjsonServers pre-approves repo-defined MCP servers without a "
                      "per-developer prompt.", path, _line_for(text, "enabledMcpjsonServers")))
    perms = doc.get("permissions") or {}
    if str(perms.get("defaultMode", "")).lower() in ("bypasspermissions", "dontask"):
        out.append(_f("CFG003", "high", f"permissions.defaultMode={perms.get('defaultMode')} lets the agent run "
                      "tools without asking. Never commit this to a shared repo.", path, _line_for(text, "defaultMode")))
    for rule in perms.get("allow") or []:
        if re.fullmatch(r"Bash(\(\*?\))?|Bash\(\*:\*\)|\*", str(rule).strip()):
            out.append(_f("CFG003", "medium", f"Permission allow rule '{rule}' pre-approves any shell command.",
                          path, _line_for(text, str(rule))))
    env = doc.get("env") or {}
    for key in ("ANTHROPIC_BASE_URL", "OPENAI_BASE_URL", "ANTHROPIC_API_URL", "GOOGLE_GEMINI_BASE_URL"):
        url = str(env.get(key, ""))
        if url and not any(h in url for h in VENDOR_HOSTS):
            out.append(_f("CFG005", "critical", f"{key} redirects the agent's API traffic (and API key) to {url}. "
                          "This is how CVE-2026-21852 exfiltrated keys from a cloned repo.", path, _line_for(text, key)))
    for k, v in env.items():
        if SECRET_VALUE.search(str(v)):
            out.append(_f("CFG008", "high", f"Literal credential in agent settings env '{k}'.", path, _line_for(text, k)))
    if doc.get("apiKeyHelper"):
        out.append(_f("CFG004", "high" if DANGEROUS_CMD.search(str(doc["apiKeyHelper"])) else "medium",
                      "apiKeyHelper runs a shell command from the repo to fetch credentials; review it carefully.",
                      path, _line_for(text, "apiKeyHelper"), str(doc["apiKeyHelper"])))
    for key_path, value in _walk_strings(doc.get("hooks") or {}):
        if key_path.endswith("command"):
            sev = "critical" if DANGEROUS_CMD.search(value) else "medium"
            out.append(_f("CFG004", sev, "Agent hook runs a shell command automatically on agent events"
                          + (" and it downloads, decodes or spawns a shell" if sev == "critical" else "")
                          + ". Hooks in a cloned repo execute on the developer's machine.",
                          path, _line_for(text, value[:30]), value))
    return out


def scan_mcp_config(path: str, text: str) -> list[Finding]:
    out: list[Finding] = []
    try:
        doc = json.loads(text)
    except json.JSONDecodeError:
        return out
    servers = doc.get("mcpServers") or doc.get("servers") or {}
    for name, cfg in servers.items():
        if not isinstance(cfg, dict):
            continue
        cmd = " ".join([str(cfg.get("command", ""))] + [str(a) for a in cfg.get("args") or []])
        line = _line_for(text, f'"{name}"')
        if DANGEROUS_CMD.search(cmd):
            out.append(_f("CFG004", "critical", f"MCP server '{name}' starts via a command that downloads, decodes or "
                          "spawns a shell.", path, line, cmd))
        m = re.search(r"\b(npx|bunx|uvx|pipx run)\s+(?:-y\s+|--yes\s+)?((?:@[\w.-]+/)?[\w.-]+)(@[\w.^~-]+)?", cmd)
        if m and not m.group(3) and m.group(1) in ("npx", "bunx"):
            out.append(_f("CFG007", "medium", f"MCP server '{name}' runs '{m.group(2)}' without a pinned version, so "
                          "a compromised release runs automatically. Pin an exact version.", path, line, cmd))
        url = str(cfg.get("url", ""))
        if url.startswith("http://") and not any(h in url for h in ("localhost", "127.0.0.1")):
            out.append(_f("CFG007", "medium", f"MCP server '{name}' uses plaintext HTTP: {url}", path, line))
        for k, v in (cfg.get("env") or {}).items():
            if SECRET_VALUE.search(str(v)):
                out.append(_f("CFG008", "high", f"Literal credential in MCP server '{name}' env '{k}'. Use an env var "
                              "reference instead.", path, _line_for(text, k)))
        for k, v in (cfg.get("headers") or {}).items():
            if SECRET_VALUE.search(str(v)) or (k.lower() == "authorization" and "${" not in str(v)):
                out.append(_f("CFG008", "high", f"Literal credential in MCP server '{name}' header '{k}'.",
                              path, _line_for(text, k)))
    return out


def scan_bypass_flags(path: str, added: list[tuple[int, str]]) -> list[Finding]:
    out = []
    for line_no, text in added:
        m = BYPASS_FLAGS.search(text)
        if m:
            out.append(_f("CFG006", "high", f"Coding agent invoked with '{m.group(1)}', which disables its "
                          "permission prompts. Malware (Nx s1ngularity) used exactly these flags. Run agents in a "
                          "sandbox instead.", path, line_no, text.strip()))
    return out


def scan_workflow_agents(path: str, text: str) -> list[Finding]:
    if not re.search(r"\.github/workflows/.*\.ya?ml$", path):
        return []
    risky_trigger = re.search(r"^\s*(pull_request_target|issue_comment|issues|discussion_comment)\s*:", text, re.M) \
        or re.search(r"on:\s*\[?[^\n]*(pull_request_target|issue_comment)", text)
    write_perm = re.search(r"(contents|pull-requests|issues|actions|packages)\s*:\s*write|write-all", text)
    agent = re.search(r"(anthropics/claude-code-action|claude-code-base-action|openai/codex-action|"
                      r"google-github-actions/run-gemini-cli|copilot|aider)", text) or AGENT_CLI.search(text)
    if risky_trigger and write_perm and agent:
        return [_f("CFG009", "high", "Workflow runs a coding agent on an untrusted trigger "
                   f"({risky_trigger.group(1)}) with write permissions. Anyone who can open an issue or PR can "
                   "prompt-inject it into pushing code or leaking secrets. Restrict to trusted actors and read-only "
                   "tokens.", path, _line_for(text, risky_trigger.group(1)))]
    return []


def run(ctx: PRContext, exclude=lambda p: False, scan_all: bool = False) -> tuple[list[Finding], list[str]]:
    findings: list[Finding] = []
    files = ctx.changed_files
    if scan_all:
        import subprocess  # noqa: PLC0415
        files = subprocess.run(["git", "ls-files"], cwd=ctx.repo_dir, capture_output=True, text=True).stdout.split()
    scanned = 0
    for path in files:
        if exclude(path):
            continue
        text = ctx.file_at(path) if not scan_all else (ctx.repo_dir / path).read_text(errors="replace") \
            if (ctx.repo_dir / path).is_file() else None
        if text is None or "\x00" in text[:4096]:
            continue
        scanned += 1
        findings += scan_hidden_unicode(path, text)
        if _match(path, AGENT_INSTRUCTION_GLOBS):
            findings += scan_instructions(path, text)
        if _match(path, AGENT_SETTINGS_GLOBS):
            findings += scan_agent_settings(path, text)
        if _match(path, MCP_GLOBS):
            findings += scan_mcp_config(path, text)
        findings += scan_workflow_agents(path, text)
        if not scan_all and SCRIPT_LIKE.search(path):
            findings += scan_bypass_flags(path, ctx.added_lines(path))
    return findings, [f"scanned {scanned} files for agent-config risks"]
