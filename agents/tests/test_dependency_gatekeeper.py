from datetime import datetime, timedelta, timezone

import requests

from aisecgate import dependency_gatekeeper as dg
from aisecgate.gitctx import load_context


def iso(hours_ago):
    return (datetime.now(timezone.utc) - timedelta(hours=hours_ago)).isoformat().replace("+00:00", "Z")


class FakeRegistry:
    def __init__(self, npm=None, pypi=None, mal=None, fail=False):
        self._npm, self._pypi, self._mal, self.fail = npm or {}, pypi or {}, mal or {}, fail

    def npm(self, name):
        if self.fail:
            raise requests.ConnectionError("offline")
        return (200, self._npm[name]) if name in self._npm else (404, None)

    def pypi(self, name):
        if self.fail:
            raise requests.ConnectionError("offline")
        return (200, self._pypi[name]) if name in self._pypi else (404, None)

    def osv_malicious(self, eco, name):
        return self._mal.get(name, [])


def pypi_meta(created_h, version="1.0.0", version_h=None):
    return {"info": {"version": version},
            "releases": {"0.1.0": [{"upload_time_iso_8601": iso(created_h)}],
                         version: [{"upload_time_iso_8601": iso(version_h if version_h is not None else created_h)}]}}


def npm_meta(created_h, version="1.0.0", scripts=None):
    return {"dist-tags": {"latest": version}, "time": {"created": iso(created_h), version: iso(created_h)},
            "versions": {version: {"scripts": scripts or {}}}}


def rules(findings):
    return sorted(f.rule_id for f in findings)


def test_parsers():
    assert dg.parse_requirements("Flask==3.0\n# c\nrequests>=2 ; python_version>'3'\n-r other.txt\n") == \
        {"flask": "==3.0", "requests": ">=2"}
    assert dg.parse_package_json('{"dependencies":{"a":"^1"},"devDependencies":{"@s/b":"2"}}') == \
        {"a": "^1", "@s/b": "2"}
    assert dg.parse_pyproject('[project]\ndependencies=["httpx>=0.27"]\n') == {"httpx": ">=0.27"}


def test_install_command_parsing():
    assert dg.parse_install_commands("RUN pip install --no-cache-dir flask==3.0 reqeusts") == \
        [("PyPI", "flask", "==3.0"), ("PyPI", "reqeusts", "")]
    assert dg.parse_install_commands("npx -y @modelcontextprotocol/server-github") == \
        [("npm", "@modelcontextprotocol/server-github", "")]
    assert dg.parse_install_commands("npm i left-pad@1.3.0 && npm test") == [("npm", "left-pad", "1.3.0")]
    assert dg.parse_install_commands('pip install "semgrep==${SEMGREP_VERSION}"') == [("PyPI", "semgrep", "")]
    assert dg.parse_install_commands("pip install -r requirements.txt") == []


def test_typosquat():
    assert dg.typosquat_target("PyPI", "reqeusts") == "requests"
    assert dg.typosquat_target("npm", "expres") == "express"
    assert dg.typosquat_target("npm", "react") is None
    assert dg.typosquat_target("npm", "left-pad") is None


def ref(name, eco="PyPI", spec=""):
    return dg.DepRef(eco, name, spec, "requirements.txt", 3, "manifest")


def test_hallucinated_package_is_critical():
    out = dg.check_dependency(ref("flask-jwt-securex-utils"), FakeRegistry(), 72)
    assert rules(out) == ["DEP001"]
    assert out[0].severity == "critical" and out[0].category == "malicious-dependency"


def test_new_package_and_version_cooldown():
    out = dg.check_dependency(ref("shiny-new-lib"), FakeRegistry(pypi={"shiny-new-lib": pypi_meta(5)}), 72)
    assert "DEP002" in rules(out) and "DEP003" in rules(out)


def test_old_package_is_clean():
    assert dg.check_dependency(ref("flask"), FakeRegistry(pypi={"flask": pypi_meta(9000)}), 72) == []


def test_npm_install_scripts_and_malware():
    reg = FakeRegistry(npm={"evil-pkg": npm_meta(500, scripts={"postinstall": "node x.js"})},
                       mal={"evil-pkg": ["MAL-2025-1234"]})
    out = dg.check_dependency(ref("evil-pkg", "npm", "^1.0.0"), reg, 72)
    assert rules(out) == ["DEP004", "DEP006"]
    assert [f for f in out if f.rule_id == "DEP006"][0].severity == "critical"


def test_network_failure_fails_closed_to_review():
    out = dg.check_dependency(ref("flask"), FakeRegistry(fail=True), 72)
    assert rules(out) == ["DEP000"]


def test_collects_only_new_dependencies(make_repo):
    repo, base, head = make_repo(
        {"requirements.txt": "flask==3.0\n"},
        {"requirements.txt": "flask==3.0\nreqeusts==2.31.0\n",
         "Dockerfile": "FROM python:3.13\nRUN pip install totally-made-up-sdk\n",
         "package.json": '{"dependencies": {"expres": "^4.0.0"}}'})
    ctx = load_context(repo, base, head)
    names = sorted(r.name for r in dg.collect_new_dependencies(ctx))
    assert names == ["expres", "reqeusts", "totally-made-up-sdk"]
    findings, _ = dg.run(ctx, 72, reg=FakeRegistry(npm={"expres": npm_meta(20000)},
                                                    pypi={"reqeusts": pypi_meta(20000, "2.31.0")}))
    by = {(f.extra["package"], f.rule_id) for f in findings}
    assert ("reqeusts", "DEP005") in by and ("expres", "DEP005") in by
    assert ("totally-made-up-sdk", "DEP001") in by


def test_markdown_prose_is_not_a_command(make_repo):
    repo, base, head = make_repo({}, {"docs/setup.md": "Run `pip install` or `npx` lines added to scripts.\n\n"
                                                        "```bash\npip install totally-made-up-sdk\n```\n"})
    names = [r.name for r in dg.collect_new_dependencies(load_context(repo, base, head))]
    assert names == ["totally-made-up-sdk"]


def test_established_lookalike_is_informational():
    meta = {"info": {"version": "2.17.1"},
            "releases": {f"2.{i}.0": [{"upload_time_iso_8601": iso(5000 - i)}] for i in range(12)}}
    meta["releases"]["2.17.1"] = [{"upload_time_iso_8601": iso(100)}]
    out = dg.check_dependency(ref("httpx2", spec="==2.17.1"), FakeRegistry(pypi={"httpx2": meta}), 72)
    assert [(f.rule_id, f.severity) for f in out] == [("DEP005", "low")]
