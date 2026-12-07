import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))


def git(cwd, *args):
    return subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, text=True).stdout.strip()


@pytest.fixture
def make_repo(tmp_path):
    """make_repo(base_files, head_files, message) -> (path, base_sha, head_sha)."""

    def _make(base: dict[str, str], head: dict[str, str], message: str = "change"):
        repo = tmp_path / "repo"
        repo.mkdir()
        git(repo, "init", "-q", "-b", "main")
        git(repo, "config", "user.email", "dev@example.com")
        git(repo, "config", "user.name", "Dev")
        for path, content in {"README.md": "demo\n", **base}.items():
            p = repo / path
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(content, encoding="utf-8")
        git(repo, "add", "-A")
        git(repo, "commit", "-q", "-m", "base")
        base_sha = git(repo, "rev-parse", "HEAD")
        for path, content in head.items():
            p = repo / path
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(content, encoding="utf-8")
        git(repo, "add", "-A")
        git(repo, "commit", "-q", "-m", message)
        return repo, base_sha, git(repo, "rev-parse", "HEAD")

    return _make


class FakeBlock:
    def __init__(self, name, data):
        self.type = "tool_use"
        self.name = name
        self.input = data


class FakeResponse:
    def __init__(self, name, data):
        self.content = [FakeBlock(name, data)]
        self.usage = type("U", (), {"input_tokens": 100, "output_tokens": 50})()


class FakeAnthropic:
    """Stands in for anthropic.Anthropic; returns queued tool inputs in order."""

    def __init__(self, *outputs):
        self.outputs = list(outputs)
        self.requests = []
        self.messages = self

    def create(self, **kwargs):
        self.requests.append(kwargs)
        name = kwargs["tool_choice"]["name"]
        return FakeResponse(name, self.outputs.pop(0) if self.outputs else {})
