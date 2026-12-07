"""CLI: python -m aisecgate <deps|config|reason|decide> ...

  deps    Agent 2  dependency gatekeeper           -> SARIF
  config  Agent 6  pipeline/agent-config guardian  -> SARIF
  reason  Agents 3+4  Claude PR review + triage     -> SARIF + triaged.json
  decide  Policy gate + report                      -> decision.json, report.md, exit code
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from . import config_guardian, dependency_gatekeeper, pr_reviewer, triage
from .findings import load_findings_json, save_findings_json, write_sarif
from .gitctx import load_context
from .llm import ClaudeClient
from .policy import decide, excluder, load_policy
from .report import render

INFO = "https://github.com/maitreyrb/Test-Java"


def _common(p: argparse.ArgumentParser) -> None:
    p.add_argument("--repo", default=".", help="path to the repository under test")
    p.add_argument("--base", default=None, help="base commit (default $BASE_SHA)")
    p.add_argument("--head", default=None, help="head commit (default $HEAD_SHA)")
    p.add_argument("--policy", action="append", default=[], help="policy YAML; later files override earlier")


def _policy(args) -> dict:
    return load_policy(*args.policy)


def cmd_deps(args) -> int:
    pol = _policy(args)
    ctx = load_context(args.repo, args.base, args.head)
    findings, notes = dependency_gatekeeper.run(ctx, float(pol["dependency_cooldown_hours"]), excluder(pol))
    write_sarif(args.out, "dependency-gatekeeper", findings, INFO, notes)
    print(f"dependency-gatekeeper: {len(findings)} findings; {notes[0]}")
    return 0


def cmd_config(args) -> int:
    pol = _policy(args)
    ctx = load_context(args.repo, args.base, args.head)
    findings, notes = config_guardian.run(ctx, excluder(pol), scan_all=args.all)
    write_sarif(args.out, "agent-config-guardian", findings, INFO, notes)
    print(f"agent-config-guardian: {len(findings)} findings; {notes[0]}")
    return 0


def cmd_reason(args) -> int:
    pol = _policy(args)
    ctx = load_context(args.repo, args.base, args.head)
    llm = ClaudeClient(model=args.model)
    excl = excluder(pol)
    prior = triage.load_all(args.sarif_dir, ctx.repo_dir)
    review, notes, review_meta = pr_reviewer.run(ctx, llm, prior, float(pol["ai_review_min_confidence"]), excl)
    write_sarif(Path(args.sarif_dir) / "ai-pr-reviewer.sarif", "ai-pr-reviewer", review, INFO, notes)
    findings, triage_meta = triage.run(ctx, llm, args.sarif_dir, pol["llm_triage_categories"], excl)
    meta = {"ai_authored": ctx.ai_authored, "ai_evidence": ctx.ai_evidence, "labels": ctx.labels,
            "changed_files": ctx.changed_files, "llm": llm.stats(), "review": review_meta,
            "triage": triage_meta, "injection_attempt_detected": review_meta.get("injection_attempt_detected"),
            "notes": notes}
    save_findings_json(args.out, findings, meta)
    print(f"reason: {len(review)} AI review findings, {triage_meta}; llm={llm.stats()}")
    return 0


def cmd_decide(args) -> int:
    pol = _policy(args)
    meta, findings = load_findings_json(args.triaged)
    labels = meta.get("labels") or []
    env_labels = os.environ.get("PR_LABELS")
    if env_labels:  # labels can change after the reason job ran (e.g. exception label added)
        try:
            labels = json.loads(env_labels)
        except json.JSONDecodeError:
            pass
    status_dir = Path(args.status_dir) if args.status_dir else None
    if status_dir and status_dir.is_dir():
        meta["tool_status"] = {p.stem: p.read_text().strip() for p in sorted(status_dir.glob("*.txt"))}
    changed = meta.get("changed_files")
    decision = decide(findings, pol, bool(meta.get("ai_authored")), labels,
                      changed if isinstance(changed, list) else None)
    Path(args.decision).parent.mkdir(parents=True, exist_ok=True)
    Path(args.decision).write_text(json.dumps({**decision.to_dict(), "meta": meta}, indent=2))
    md = render(decision, meta, pol)
    Path(args.report).write_text(md)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as fh:
            fh.write(md + "\n")
    print(f"decision: {decision.result} - " + "; ".join(decision.reasons or ["no blocking findings"]))
    return 1 if (decision.failed and args.enforce) else 0


def cmd_normalize(args) -> int:
    from .findings import normalise_sarif_paths  # noqa: PLC0415
    for f in args.files:
        n = normalise_sarif_paths(f, args.repo)
        if n:
            print(f"normalised {n} paths in {f}")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="aisecgate")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("deps", help="dependency gatekeeper")
    _common(p)
    p.add_argument("--out", required=True)
    p.set_defaults(fn=cmd_deps)
    p = sub.add_parser("config", help="agent-config guardian")
    _common(p)
    p.add_argument("--out", required=True)
    p.add_argument("--all", action="store_true", help="scan every tracked file, not just the diff")
    p.set_defaults(fn=cmd_config)
    p = sub.add_parser("reason", help="Claude PR review + triage")
    _common(p)
    p.add_argument("--sarif-dir", required=True)
    p.add_argument("--out", required=True)
    p.add_argument("--model", default=None)
    p.set_defaults(fn=cmd_reason)
    p = sub.add_parser("decide", help="policy gate")
    _common(p)
    p.add_argument("--triaged", required=True)
    p.add_argument("--decision", required=True)
    p.add_argument("--report", required=True)
    p.add_argument("--status-dir", default=None)
    p.add_argument("--enforce", action="store_true", help="exit 1 when the policy blocks")
    p.set_defaults(fn=cmd_decide)
    p = sub.add_parser("normalize", help="make SARIF paths repo-relative")
    p.add_argument("--repo", default=".")
    p.add_argument("files", nargs="+")
    p.set_defaults(fn=cmd_normalize)
    args = ap.parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
