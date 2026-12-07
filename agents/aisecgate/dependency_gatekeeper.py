"""Agent 2 - Dependency gatekeeper.

Checks every dependency a change adds (manifests and `pip/npm install`/`npx`
commands in scripts, Dockerfiles and workflows) before it can reach a laptop
or a build:

  DEP001  package does not exist in the registry (AI-hallucinated name; slopsquatting target)
  DEP002  package was first published less than the cooldown window ago
  DEP003  the chosen version was published less than the cooldown window ago
  DEP004  npm package runs install-time scripts
  DEP005  name is one or two edits away from a popular package (typosquat)
  DEP006  OSV has a malicious-package advisory (MAL-*) for it
  DEP007  version is deprecated
  DEP000  could not verify (network/registry error) - fails closed to "needs review"
"""
from __future__ import annotations

import json
import os
import re
import tomllib
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any
from urllib.parse import quote

import requests

from .findings import Finding
from .gitctx import PRContext

NPM_REGISTRY = os.environ.get("NPM_REGISTRY_URL", "https://registry.npmjs.org")
PYPI_URL = os.environ.get("PYPI_JSON_URL", "https://pypi.org/pypi")
OSV_URL = os.environ.get("OSV_API_URL", "https://api.osv.dev/v1/query")
HTTP_TIMEOUT = 15

POPULAR = {
    "npm": """react react-dom vue angular svelte next nuxt express koa fastify hapi lodash underscore axios
    node-fetch request moment dayjs date-fns chalk commander yargs debug dotenv uuid jsonwebtoken bcrypt bcryptjs
    mongoose sequelize prisma typeorm pg mysql mysql2 redis ioredis socket.io ws cors helmet morgan body-parser
    cookie-parser multer passport webpack vite rollup esbuild babel-core typescript eslint prettier jest mocha
    chai sinon cypress playwright puppeteer jquery bootstrap tailwindcss classnames styled-components zod yup
    joi ajv rxjs redux react-redux mobx graphql apollo-server nodemailer sharp aws-sdk firebase openai
    @anthropic-ai/sdk langchain cross-env rimraf glob minimist semver colors inquirer ora nodemon pm2 tslib
    core-js regenerator-runtime qs form-data cheerio xml2js yaml js-yaml marked highlight.js""".split(),
    "PyPI": """requests urllib3 numpy pandas scipy matplotlib seaborn scikit-learn tensorflow torch keras flask
    django fastapi starlette uvicorn gunicorn celery redis sqlalchemy psycopg2 psycopg2-binary pymysql boto3
    botocore awscli pyyaml jinja2 click typer rich pydantic httpx aiohttp beautifulsoup4 lxml selenium
    playwright pytest tox black flake8 pylint mypy isort ruff setuptools wheel pip virtualenv cryptography
    pyjwt bcrypt paramiko openai anthropic langchain transformers tokenizers huggingface-hub pillow
    opencv-python python-dotenv python-dateutil pytz six certifi idna charset-normalizer attrs packaging
    protobuf grpcio google-auth google-cloud-storage azure-identity azure-storage-blob kubernetes docker
    pymongo elasticsearch tqdm colorama tabulate openpyxl xlrd docutils markdown sphinx""".split(),
}


@dataclass
class DepRef:
    ecosystem: str  # "npm" | "PyPI"
    name: str
    spec: str
    path: str
    line: int
    source: str  # "manifest" | "command"
    changed_version_only: bool = False


# ----------------------------------------------------------------------------- parsing

def _norm_pypi(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


_REQ_RE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[^\]]*\])?\s*(.*)$")


def parse_requirements(text: str) -> dict[str, str]:
    deps: dict[str, str] = {}
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith(("-", "git+", "http:", "https:", "file:", ".")) or "://" in line:
            continue
        m = _REQ_RE.match(line.split(";", 1)[0])
        if m:
            deps[_norm_pypi(m.group(1))] = m.group(3).strip()
    return deps


def parse_pyproject(text: str) -> dict[str, str]:
    try:
        doc = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        return {}
    deps: dict[str, str] = {}
    project = doc.get("project", {})
    reqs = list(project.get("dependencies", []))
    for group in (project.get("optional-dependencies") or {}).values():
        reqs.extend(group)
    deps.update(parse_requirements("\n".join(reqs)))
    poetry = ((doc.get("tool") or {}).get("poetry") or {})
    for section in ("dependencies", "dev-dependencies"):
        for name, spec in (poetry.get(section) or {}).items():
            if name.lower() != "python":
                deps[_norm_pypi(name)] = spec if isinstance(spec, str) else json.dumps(spec)
    return deps


def parse_package_json(text: str) -> dict[str, str]:
    try:
        doc = json.loads(text)
    except json.JSONDecodeError:
        return {}
    deps: dict[str, str] = {}
    for section in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
        for name, spec in (doc.get(section) or {}).items():
            deps[name] = str(spec)
    return deps


MANIFESTS = {
    "package.json": ("npm", parse_package_json),
    "pyproject.toml": ("PyPI", parse_pyproject),
}

_CMD_PATTERNS = [
    ("PyPI", re.compile(r"\b(?:pip3?|python3?\s+-m\s+pip|uv\s+pip|pipx)\s+install\s+(.+)")),
    ("npm", re.compile(r"\b(?:npm\s+(?:install|i|add)|yarn\s+(?:global\s+)?add|pnpm\s+(?:add|install|i))\s+(.+)")),
    ("npm", re.compile(r"\bnpx\s+(.+)")),
    ("npm", re.compile(r"\bbunx?\s+(?:add\s+)?(.+)")),
]
_CMD_FILE_RE = re.compile(r"(\.sh|\.bash|\.ps1|Dockerfile[^/]*|Containerfile|Makefile|\.ya?ml|\.json|\.md)$")


def parse_install_commands(line: str) -> list[tuple[str, str, str]]:
    """Return (ecosystem, name, spec) for packages installed by a shell line."""
    out: list[tuple[str, str, str]] = []
    for eco, pat in _CMD_PATTERNS:
        m = pat.search(line)
        if not m:
            continue
        args = re.split(r"[;&|]", m.group(1))[0].split()
        skip_next = False
        for tok in args:
            tok = tok.strip("'\"`,")
            if skip_next:
                skip_next = False
                continue
            if tok in ("-r", "--requirement", "-c", "--constraint", "-e", "--editable", "-i", "--index-url",
                       "--extra-index-url", "-p", "--package", "--registry", "--prefix", "-t", "--target"):
                skip_next = True
                continue
            if not tok or tok.startswith(("-", "$", ".", "/", "git+", "http")) or "=" == tok[:1]:
                continue
            if eco == "PyPI":
                m2 = _REQ_RE.match(tok)
                if m2 and not tok.endswith((".txt", ".whl", ".tar.gz")):
                    spec = m2.group(3)
                    out.append((eco, _norm_pypi(m2.group(1)), "" if "$" in spec or "{" in spec else spec))
            else:
                if tok.endswith((".js", ".ts", ".json", ".tgz")):
                    continue
                name, _, ver = tok[1:].partition("@") if tok.startswith("@") else tok.partition("@")
                name = "@" + name if tok.startswith("@") else name
                ver = "" if "$" in ver or "{" in ver else ver
                if re.match(r"^(@[a-z0-9._-]+/)?[a-z0-9][a-z0-9._-]*$", name, re.I):
                    out.append((eco, name, ver))
            if eco == "npm" and pat.pattern.startswith(r"\bnpx"):
                break  # npx runs only the first positional package
    return out


def _line_of(text: str, needle: str) -> int:
    for i, line in enumerate(text.splitlines(), 1):
        if needle in line:
            return i
    return 1


def _markdown_code_lines(text: str) -> set[int]:
    lines, inside = set(), False
    for i, line in enumerate(text.splitlines(), 1):
        if line.lstrip().startswith(("```", "~~~")):
            inside = not inside
            continue
        if inside or line.startswith(("    $ ", "$ ")):
            lines.add(i)
    return lines


def collect_new_dependencies(ctx: PRContext, exclude=lambda p: False) -> list[DepRef]:
    refs: dict[tuple[str, str], DepRef] = {}
    for path in ctx.changed_files:
        if exclude(path):
            continue
        base_name = path.rsplit("/", 1)[-1]
        parser = None
        if base_name in MANIFESTS:
            eco, parser = MANIFESTS[base_name]
        elif re.match(r"requirements.*\.(txt|in)$", base_name):
            eco, parser = "PyPI", parse_requirements
        if parser:
            head_text = ctx.file_at(path) or ""
            base_text = ctx.file_at(path, ctx.base) or ""
            head_deps, base_deps = parser(head_text), parser(base_text)
            for name, spec in head_deps.items():
                if name not in base_deps or base_deps[name] != spec:
                    refs[(eco, name)] = DepRef(eco, name, spec, path, _line_of(head_text, name.split("/")[-1]),
                                               "manifest", changed_version_only=name in base_deps)
        if _CMD_FILE_RE.search(base_name):
            code_lines = _markdown_code_lines(ctx.file_at(path) or "") if base_name.endswith(".md") else None
            for line_no, text in ctx.added_lines(path):
                if code_lines is not None and line_no not in code_lines:
                    continue  # in Markdown only fenced code blocks are commands, not prose
                for eco2, name, spec in parse_install_commands(text):
                    refs.setdefault((eco2, name), DepRef(eco2, name, spec, path, line_no, "command"))
    return list(refs.values())


# ----------------------------------------------------------------------------- checks

def _levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def typosquat_target(ecosystem: str, name: str) -> str | None:
    popular = POPULAR.get(ecosystem, [])
    norm = _norm_pypi(name) if ecosystem == "PyPI" else name.lower()
    if norm in popular:
        return None
    for p in popular:
        limit = 1 if len(p) <= 5 else 2
        if abs(len(p) - len(norm)) <= limit and _levenshtein(norm, p) <= limit:
            return p
        # combosquat / scope confusion, e.g. "requests-secure" or "@reactjs/react"
        bare = norm.split("/")[-1]
        if bare != norm and bare == p:
            return p
    return None


def _parse_time(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


def _hours_since(ts: datetime | None) -> float | None:
    if ts is None:
        return None
    return (datetime.now(timezone.utc) - ts).total_seconds() / 3600


def _pick_npm_version(meta: dict[str, Any], spec: str) -> str | None:
    versions = meta.get("versions") or {}
    exact = re.sub(r"^[=v]", "", spec.strip())
    if exact in versions:
        return exact
    m = re.search(r"(\d+\.\d+\.\d+[^\s,]*)", spec)
    if m and m.group(1) in versions and spec.strip().startswith(("^", "~", ">=")):
        # ranges resolve to the newest match; latest is the conservative choice to age-check
        return (meta.get("dist-tags") or {}).get("latest") or m.group(1)
    return (meta.get("dist-tags") or {}).get("latest")


class RegistryClient:
    def __init__(self, session: requests.Session | None = None):
        self.s = session or requests.Session()
        self.s.headers["User-Agent"] = "aisecgate-dependency-gatekeeper/0.1"

    def npm(self, name: str) -> tuple[int, dict[str, Any] | None]:
        r = self.s.get(f"{NPM_REGISTRY}/{quote(name, safe='@')}", timeout=HTTP_TIMEOUT)
        return r.status_code, (r.json() if r.status_code == 200 else None)

    def pypi(self, name: str) -> tuple[int, dict[str, Any] | None]:
        r = self.s.get(f"{PYPI_URL}/{quote(name)}/json", timeout=HTTP_TIMEOUT)
        return r.status_code, (r.json() if r.status_code == 200 else None)

    def osv_malicious(self, ecosystem: str, name: str) -> list[str]:
        r = self.s.post(OSV_URL, json={"package": {"name": name, "ecosystem": ecosystem}}, timeout=HTTP_TIMEOUT)
        r.raise_for_status()
        return [v["id"] for v in (r.json().get("vulns") or []) if str(v.get("id", "")).startswith("MAL-")]


def check_dependency(ref: DepRef, reg: RegistryClient, cooldown_hours: float) -> list[Finding]:
    found: list[Finding] = []
    where = dict(path=ref.path, line=ref.line, snippet=f"{ref.name} {ref.spec}".strip())
    label = f"{ref.ecosystem} package '{ref.name}'"

    def add(rule: str, sev: str, msg: str, category: str = "dependency", **extra):
        found.append(Finding(tool="dependency-gatekeeper", rule_id=rule, message=msg, severity=sev,
                             category=category, extra={"package": ref.name, "ecosystem": ref.ecosystem,
                                                       "source": ref.source, **extra}, **where))

    try:
        status, meta = reg.npm(ref.name) if ref.ecosystem == "npm" else reg.pypi(ref.name)
    except requests.RequestException as exc:
        add("DEP000", "medium", f"Could not verify {label} against the registry ({type(exc).__name__}). "
            "Treat as unverified until checked.")
        return found
    if status == 404:
        add("DEP001", "critical",
            f"{label} does not exist in the registry. This is a common AI hallucination: an attacker can register "
            "the name and ship malware to anyone who installs it (slopsquatting). Confirm the correct package name.",
            category="malicious-dependency")
        return found
    if status != 200 or meta is None:
        add("DEP000", "medium", f"Registry returned HTTP {status} for {label}; could not verify.")
        return found

    if ref.ecosystem == "npm":
        n_releases = len(meta.get("versions") or {})
        created = _parse_time((meta.get("time") or {}).get("created"))
        version = _pick_npm_version(meta, ref.spec)
        v_time = _parse_time((meta.get("time") or {}).get(version or ""))
        vmeta = (meta.get("versions") or {}).get(version or "", {})
        scripts = [k for k in ("preinstall", "install", "postinstall") if k in (vmeta.get("scripts") or {})]
        if scripts:
            add("DEP004", "medium", f"{label}@{version} runs install-time scripts ({', '.join(scripts)}). "
                "Install scripts are the main malware delivery path on npm; allowlist it explicitly if needed.")
        if vmeta.get("deprecated"):
            add("DEP007", "low", f"{label}@{version} is deprecated: {str(vmeta['deprecated'])[:160]}")
    else:
        uploads = [_parse_time(f.get("upload_time_iso_8601")) for files in (meta.get("releases") or {}).values()
                   for f in files]
        uploads = [u for u in uploads if u]
        created = min(uploads) if uploads else None
        n_releases = len([v for v, files in (meta.get("releases") or {}).items() if files])
        version = (meta.get("info") or {}).get("version")
        exact = re.match(r"^==\s*([^\s,;]+)$", ref.spec.strip())
        if exact:
            version = exact.group(1)
        v_files = (meta.get("releases") or {}).get(version or "", [])
        v_times = [_parse_time(f.get("upload_time_iso_8601")) for f in v_files]
        v_time = min([t for t in v_times if t], default=None)
        if exact and version not in (meta.get("releases") or {}):
            add("DEP001", "high", f"{label} has no version {version}. The pinned version may be hallucinated.",
                category="malicious-dependency")

    age = _hours_since(created)
    if age is not None and age < cooldown_hours and not ref.changed_version_only:
        add("DEP002", "high", f"{label} was first published {age:.0f}h ago (cooldown {cooldown_hours:.0f}h). "
            "Brand-new packages are the favourite vehicle for malware and slopsquatting; wait or review manually.",
            age_hours=round(age, 1))
    v_age = _hours_since(v_time) if (ref.spec or ref.source == "manifest") else None  # unpinned command: skip
    if v_age is not None and v_age < cooldown_hours:
        add("DEP003", "medium", f"{label} version {version} was published {v_age:.0f}h ago "
            f"(cooldown {cooldown_hours:.0f}h). Compromised releases are usually pulled within days.",
            age_hours=round(v_age, 1))

    target = typosquat_target(ref.ecosystem, ref.name)
    if target and not ref.changed_version_only:
        # Typosquats are young and thin. An established package with a long release history that merely
        # looks similar (e.g. httpx2 vs httpx) is reported for awareness but does not block.
        established = (age is not None and age > 180 * 24) and n_releases >= 10
        add("DEP005", "low" if established else "high",
            f"{label} is very close to the popular package '{target}'. "
            + ("It is established (%d releases, first published %.0f days ago), so this is informational."
               % (n_releases, age / 24) if established else
               "Possible typosquat or AI misspelling; confirm this is the package you intended."),
            similar_to=target, releases=n_releases)

    try:
        mal = reg.osv_malicious(ref.ecosystem, ref.name)
        if mal:
            add("DEP006", "critical", f"{label} has malicious-package advisories in OSV: {', '.join(mal[:5])}.",
                category="malicious-dependency", advisories=mal)
    except requests.RequestException as exc:
        add("DEP000", "low", f"OSV malware lookup failed for {label} ({type(exc).__name__}).")
    return found


def run(ctx: PRContext, cooldown_hours: float = 72, exclude=lambda p: False,
        reg: RegistryClient | None = None) -> tuple[list[Finding], list[str]]:
    reg = reg or RegistryClient()
    refs = collect_new_dependencies(ctx, exclude)
    findings: list[Finding] = []
    for ref in refs:
        findings.extend(check_dependency(ref, reg, cooldown_hours))
    notes = [f"checked {len(refs)} new or changed dependencies: " + ", ".join(f"{r.ecosystem}:{r.name}" for r in refs)]
    return findings, notes
