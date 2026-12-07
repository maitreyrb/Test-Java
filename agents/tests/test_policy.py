from aisecgate.findings import Finding
from aisecgate.policy import DEFAULT_POLICY, decide, load_policy


def f(sev, cat="sast", verdict="untriaged", conf=0.0, path="app.py"):
    return Finding("t", "r", "m", sev, cat, path, 1, verdict=verdict, confidence=conf)


def test_high_blocks_medium_warns():
    d = decide([f("high"), f("medium")], DEFAULT_POLICY, ai_authored=False, labels=[])
    assert d.result == "fail" and len(d.blocking) == 1 and len(d.warnings) == 1


def test_ai_authored_blocks_medium():
    assert decide([f("medium")], DEFAULT_POLICY, ai_authored=True, labels=[]).result == "fail"


def test_confident_dismissal_accepted_for_sast():
    d = decide([f("high", verdict="false_positive", conf=0.9)], DEFAULT_POLICY, False, [])
    assert d.result == "pass" and len(d.dismissed) == 1


def test_dismissal_rejected_when_unsafe():
    cases = [
        (f("high", cat="secret", verdict="false_positive", conf=0.99), False),        # never dismissable
        (f("high", verdict="false_positive", conf=0.6), False),                      # low confidence
        (f("critical", verdict="false_positive", conf=0.99), False),                 # above max_severity
        (f("high", verdict="false_positive", conf=0.99), True),                      # AI-authored change
    ]
    for finding, ai in cases:
        d = decide([finding], DEFAULT_POLICY, ai, [])
        assert d.result == "fail" and not d.dismissed and d.rejected_dismissals


def test_exception_label_and_advisory_mode():
    assert decide([f("critical")], DEFAULT_POLICY, False, ["security-exception-approved"]).result == \
        "pass_with_exception"
    advisory = {**DEFAULT_POLICY, "mode": "advisory"}
    assert decide([f("critical")], advisory, False, []).result == "advisory"


def test_excluded_paths_and_repo_override(tmp_path):
    over = tmp_path / "repo.yml"
    over.write_text("exclude_paths: ['tests/**']\nblock_severities: {default: [critical]}\n")
    pol = load_policy(None, over)
    assert pol["llm_dismissal"]["min_confidence"] == 0.85  # untouched keys keep defaults
    d = decide([f("high"), f("critical", path="tests/x.py")], pol, False, [])
    assert d.result == "pass" and len(d.warnings) == 1


def test_new_code_only_keeps_backlog_visible_but_not_blocking():
    old = f("critical", cat="dependency", path="pom.xml")
    new = f("high", path="src/App.java")
    d = decide([old, new], DEFAULT_POLICY, False, [], changed_files=["src/App.java"])
    assert d.result == "fail" and d.blocking == [new] and d.preexisting == [old]
    d2 = decide([old], DEFAULT_POLICY, False, [], changed_files=["README.md"])
    assert d2.result == "pass" and len(d2.preexisting) == 1


def test_absolute_sarif_paths_become_repo_relative(tmp_path):
    import json
    from aisecgate.findings import load_sarif, normalise_sarif_paths
    repo = tmp_path / "target"
    repo.mkdir()
    (repo / "pom.xml").write_text("<project/>")
    sarif = tmp_path / "osv.sarif"
    sarif.write_text(json.dumps({"runs": [{"tool": {"driver": {"name": "osv-scanner"}}, "results": [
        {"ruleId": "CVE-1", "level": "error", "message": {"text": "x"},
         "locations": [{"physicalLocation": {"artifactLocation": {"uri": f"file://{repo}/pom.xml"}}}]}]}]}))
    assert load_sarif(sarif, repo)[0].path == "pom.xml"
    assert normalise_sarif_paths(sarif, repo) == 1
    assert load_sarif(sarif)[0].path == "pom.xml"
