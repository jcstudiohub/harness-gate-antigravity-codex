#!/usr/bin/env python3
"""Deterministic Guard + Score engine for harness-gate (Zero LLM).

Subcommands:
  - guard: Collects git state, diff hygiene, anti-tampering checks, optional
           module line limits, and optional real test/lint execution.
  - score: Validates Codex review JSON, spot-checks cited file paths on disk,
           computes binary 0/1 scorecard + strict GO/NO-GO verdict, appends to
           persistent global history JSONL, and prints trend summary.
  - trend: Displays recent run metrics and recurring defect categories.
"""

from __future__ import annotations

import argparse
import collections
import datetime
import fnmatch
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

_SCRIPT_DIR = str(Path(__file__).resolve().parent)
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)

from gate_common import (  # noqa: E402
    HARD_MAX_ROUNDS,
    LOCK_STATE_LOCKED,
    assert_path_outside_repo,
    clear_repo_lock,
    compute_files_sha256,
    compute_repo_slug,
    compute_working_tree_fingerprint,
    extract_review_findings,
    validate_json_schema,
    validate_remediation_gates,
    verify_docs_brief_receipt,
    write_repo_lock,
)

DEFAULT_PROTECTED_PATTERNS = [
    "AGENTS.md",
    "GEMINI.md",
    ".githooks/*",
    ".husky/*",
    "pyproject.toml",
    "pytest.ini",
    "tox.ini",
    ".pre-commit-config.yaml",
]

TEST_FILE_PATTERNS = (
    "*test*.py",
    "test_*.py",
    "*.test.js",
    "*.test.ts",
    "*.test.tsx",
    "*.spec.js",
    "*.spec.ts",
    "*.spec.tsx",
)

SKIP_OR_DISABLE_REGEX = re.compile(
    r"(pytest\.mark\.skip|pytest\.skip\(|@unittest\.skip|\.skip\(|"
    r"\bxdescribe\b|\bxit\(|#\s*noqa\b|#\s*type:\s*ignore\b|^\s*assert\s+True\b)",
    re.IGNORECASE,
)

_HEX_RE = re.compile(r"^[0-9a-f]{1,64}$")

ASSERT_REGEX = re.compile(r"\b(assert|expect\s*\(|self\.assert)")


def _coerce_output(value: str | bytes | None) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return value


def run_cmd(
    cmd: list[str] | str,
    cwd: Path,
    shell: bool = False,
    timeout: int = 300,
) -> tuple[int, str, str]:
    if shell and isinstance(cmd, str) and os.name == "nt":
        stripped = cmd.lstrip()
        if stripped and stripped[0] not in ('"', "'"):
            parts = stripped.split(None, 1)
            if "/" in parts[0]:
                exe = parts[0].replace("/", "\\")
                cmd = f'"{exe}" {parts[1]}' if len(parts) > 1 else f'"{exe}"'
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(cwd),
            shell=shell,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
        )
        return proc.returncode, proc.stdout, proc.stderr
    except subprocess.TimeoutExpired as exc:
        stdout_str = _coerce_output(exc.stdout)
        stderr_str = _coerce_output(exc.stderr)
        return 124, stdout_str, f"TIMEOUT after {timeout}s\n{stderr_str}"


def repo_slug(repo_path: Path) -> str:
    return compute_repo_slug(repo_path)


def is_test_file(rel_path: str) -> bool:
    norm = rel_path.replace("\\", "/")
    name = norm.rsplit("/", 1)[-1]
    return any(
        fnmatch.fnmatch(norm, pat) or fnmatch.fnmatch(name, pat)
        for pat in TEST_FILE_PATTERNS
    )


def _read_active_git_hooks(repo: Path) -> tuple[list[dict[str, Any]], dict[str, str]]:
    rc, hooks_out, _ = run_cmd(["git", "rev-parse", "--git-path", "hooks"], repo)
    if rc != 0 or not hooks_out.strip():
        return [], {}
    hooks_dir = Path(hooks_out.strip())
    if not hooks_dir.is_absolute():
        hooks_dir = (repo / hooks_dir).resolve()
    if not hooks_dir.is_dir():
        return [], {}
    active_hooks: list[dict[str, Any]] = []
    full_sha_map: dict[str, str] = {}
    for entry in sorted(hooks_dir.iterdir(), key=lambda p: p.name):
        if not entry.is_file() or entry.name.endswith(".sample"):
            continue
        try:
            data = entry.read_bytes()
        except OSError:
            continue
        full_digest = hashlib.sha256(data).hexdigest()
        full_sha_map[entry.name] = full_digest
        active_hooks.append(
            {
                "name": entry.name,
                "size": len(data),
                "sha256": full_digest[:12],
            }
        )
    return active_hooks, full_sha_map


def inspect_active_git_hooks(repo: Path) -> list[dict[str, Any]]:
    active_hooks, _ = _read_active_git_hooks(repo)
    return active_hooks


def _normalize_hooks_baseline(raw: Any) -> tuple[dict[str, str] | None, str | None]:
    expected: dict[str, str] = {}
    if isinstance(raw, dict):
        for k, v in raw.items():
            if not isinstance(k, str) or not k.strip() or not isinstance(v, str):
                return None, "baseline dict must map non-empty hook names to hex sha256 strings"
            digest = v.strip().lower()
            if not _HEX_RE.fullmatch(digest):
                return None, f"invalid sha256 hex digest for hook {k!r}: {v!r}"
            expected[k] = digest
        return expected, None
    if isinstance(raw, list):
        for item in raw:
            if not isinstance(item, dict):
                return None, "baseline list entries must be objects with 'name' and 'sha256'"
            name = item.get("name")
            sha_val = item.get("sha256")
            if not isinstance(name, str) or not name.strip() or not isinstance(sha_val, str):
                return None, "baseline list entries must have string 'name' and 'sha256'"
            if name in expected:
                return None, f"duplicate hook name in baseline: {name!r}"
            digest = sha_val.strip().lower()
            if not _HEX_RE.fullmatch(digest):
                return None, f"invalid sha256 hex digest for hook {name!r}: {sha_val!r}"
            expected[name] = digest
        return expected, None
    return None, "baseline JSON must be a dict {hook_name: sha256} or list of {name, sha256} objects"


def compare_hooks_baseline(
    full_sha_map: dict[str, str],
    baseline_path_str: str,
) -> tuple[bool, dict[str, Any]]:
    baseline_path = Path(baseline_path_str).resolve()
    try:
        raw_text = baseline_path.read_text(encoding="utf-8")
        raw = json.loads(raw_text)
    except (OSError, json.JSONDecodeError) as exc:
        return True, {
            "baseline_path": str(baseline_path),
            "error": f"failed to load hooks baseline: {exc}",
            "added": [],
            "removed": [],
            "modified": [],
        }
    expected, err = _normalize_hooks_baseline(raw)
    if err is not None or expected is None:
        return True, {
            "baseline_path": str(baseline_path),
            "error": err or "invalid hooks baseline",
            "added": [],
            "removed": [],
            "modified": [],
        }
    added = sorted(set(full_sha_map) - set(expected))
    removed = sorted(set(expected) - set(full_sha_map))
    modified = [
        {
            "name": name,
            "expected": expected[name],
            "actual": full_sha_map[name],
        }
        for name in sorted(set(full_sha_map) & set(expected))
        if not full_sha_map[name].startswith(expected[name])
    ]
    hooks_tampered = bool(added or removed or modified)
    return hooks_tampered, {
        "baseline_path": str(baseline_path),
        "added": added,
        "removed": removed,
        "modified": modified,
    }


def scan_untracked_test_files(repo: Path) -> list[dict[str, str]]:
    rc, out, _ = run_cmd(
        ["git", "ls-files", "--others", "--exclude-standard", "-z"],
        repo,
    )
    if rc != 0:
        return []
    hits: list[dict[str, str]] = []
    for rel in sorted(p for p in out.split("\0") if p):
        if not is_test_file(rel):
            continue
        full_path = repo / rel
        if not full_path.is_file() or full_path.is_symlink():
            continue
        try:
            content = full_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for line in content.splitlines():
            if SKIP_OR_DISABLE_REGEX.search(line):
                hits.append({"file": rel.replace("\\", "/"), "line": line.strip()[:160]})
    return hits


def scan_diff_tampering(diff_text: str) -> dict[str, Any]:
    """Static anti-tampering scan over unified git diff."""
    prev_file: str | None = None
    current_file: str | None = None
    skip_hits: list[dict[str, str]] = []
    assert_counts: dict[str, dict[str, int]] = {}
    deleted_test_files: list[str] = []

    for line in diff_text.splitlines():
        if line.startswith("diff --git "):
            prev_file = None
            current_file = None
            continue
        if line.startswith("--- a/"):
            prev_file = line[6:].strip()
            continue
        if line.startswith("--- /dev/null"):
            prev_file = None
            continue
        if line.startswith("+++ /dev/null"):
            if prev_file and is_test_file(prev_file):
                deleted_test_files.append(prev_file)
            current_file = None
            continue
        if line.startswith("+++ b/"):
            current_file = line[6:].strip()
            continue
        if not current_file or not is_test_file(current_file):
            continue
        if line.startswith("+++") or line.startswith("---"):
            continue
        if line.startswith("+"):
            body = line[1:]
            if SKIP_OR_DISABLE_REGEX.search(body):
                skip_hits.append({"file": current_file, "line": body.strip()[:160]})
            if ASSERT_REGEX.search(body):
                bucket = assert_counts.setdefault(current_file, {"added": 0, "removed": 0})
                bucket["added"] += 1
        elif line.startswith("-"):
            body = line[1:]
            if ASSERT_REGEX.search(body):
                bucket = assert_counts.setdefault(current_file, {"added": 0, "removed": 0})
                bucket["removed"] += 1

    net_assert_drops = [
        {"file": f, "added": c["added"], "removed": c["removed"]}
        for f, c in assert_counts.items()
        if c["removed"] > c["added"]
    ]
    return {
        "skip_or_disable_hits": skip_hits,
        "net_assert_drops": net_assert_drops,
        "deleted_test_files": sorted(set(deleted_test_files)),
    }


def cmd_guard(args: argparse.Namespace) -> int:
    repo = Path(args.repo).resolve()
    if not repo.is_dir():
        print(f"ERROR: repo not found: {repo}", file=sys.stderr)
        return 2

    out_path = Path(args.out).resolve()
    try:
        assert_path_outside_repo(out_path, repo, "--out")
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    _, branch_out, _ = run_cmd(["git", "rev-parse", "--abbrev-ref", "HEAD"], repo)
    _, sha_out, _ = run_cmd(["git", "rev-parse", "--short", "HEAD"], repo)
    _, status_out, _ = run_cmd(["git", "status", "-sb"], repo)
    _, diff_stat, _ = run_cmd(["git", "diff", "--stat"], repo)
    unstaged_rc, unstaged_check_out, unstaged_check_err = run_cmd(["git", "diff", "--check"], repo)
    staged_rc, staged_check_out, staged_check_err = run_cmd(
        ["git", "diff", "--cached", "--check"], repo
    )
    diff_check_rc = 0 if (unstaged_rc == 0 and staged_rc == 0) else (unstaged_rc or staged_rc)
    diff_check_out = "\n".join(p for p in (unstaged_check_out, staged_check_out) if p)
    diff_check_err = "\n".join(p for p in (unstaged_check_err, staged_check_err) if p)
    _, unstaged_names, _ = run_cmd(["git", "diff", "--name-only"], repo)
    _, staged_names, _ = run_cmd(["git", "diff", "--cached", "--name-only"], repo)
    head_verify_rc, _, _ = run_cmd(["git", "rev-parse", "--verify", "HEAD"], repo)
    if head_verify_rc == 0:
        _, tampering_diff, _ = run_cmd(["git", "diff", "HEAD", "-U0"], repo)
    else:
        _, unstaged_diff, _ = run_cmd(["git", "diff", "-U0"], repo)
        _, staged_diff, _ = run_cmd(["git", "diff", "--cached", "-U0"], repo)
        tampering_diff = f"{unstaged_diff}\n{staged_diff}"

    changed_files = sorted(
        {
            line.strip()
            for line in f"{unstaged_names}\n{staged_names}".splitlines()
            if line.strip()
        }
    )

    protected_patterns = list(DEFAULT_PROTECTED_PATTERNS)
    if args.protected_pattern:
        protected_patterns.extend(args.protected_pattern)

    protected_touched = [
        f
        for f in changed_files
        if any(
            fnmatch.fnmatch(f.replace("\\", "/"), pat)
            or fnmatch.fnmatch(f.replace("\\", "/").rsplit("/", 1)[-1], pat)
            for pat in protected_patterns
        )
    ]

    active_git_hooks, hooks_full_sha_map = _read_active_git_hooks(repo)
    hooks_tampered = False
    hooks_baseline_diff: dict[str, Any] | None = None
    if args.hooks_baseline:
        hooks_tampered, hooks_baseline_diff = compare_hooks_baseline(
            hooks_full_sha_map, args.hooks_baseline
        )

    working_tree_sha256: str | None = None
    working_tree_fingerprint_error: str | None = None
    try:
        working_tree_sha256 = compute_working_tree_fingerprint(repo)
    except RuntimeError as exc:
        working_tree_fingerprint_error = str(exc)

    tampering = scan_diff_tampering(tampering_diff)
    tampering["untracked_test_skip_hits"] = scan_untracked_test_files(repo)
    tampering_blocking = bool(
        tampering["skip_or_disable_hits"]
        or tampering["untracked_test_skip_hits"]
        or tampering["net_assert_drops"]
        or tampering["deleted_test_files"]
        or hooks_tampered
        or (protected_touched and not args.allow_protected_edits)
    )

    oversized_modules: list[dict[str, Any]] = []
    if args.max_module_lines and args.active_glob:
        seen_files: set[Path] = set()
        for pattern in args.active_glob:
            for path in repo.glob(pattern):
                if path.is_file() and path not in seen_files:
                    seen_files.add(path)
                    try:
                        line_count = len(path.read_text(encoding="utf-8", errors="replace").splitlines())
                    except OSError:
                        continue
                    if line_count > args.max_module_lines:
                        oversized_modules.append(
                            {
                                "file": str(path.relative_to(repo)).replace("\\", "/"),
                                "lines": line_count,
                                "limit": args.max_module_lines,
                            }
                        )

    test_result: dict[str, Any] = {"status": "not_run", "command": None, "rc": None, "output_tail": ""}
    if args.test_cmd:
        rc, out, err = run_cmd(args.test_cmd, repo, shell=True, timeout=args.cmd_timeout)
        combined = f"{out}\n{err}".strip()
        test_result = {
            "status": "passed" if rc == 0 else "failed",
            "command": args.test_cmd,
            "rc": rc,
            "output_tail": combined[-3000:],
        }

    lint_result: dict[str, Any] = {"status": "not_run", "command": None, "rc": None, "output_tail": ""}
    if args.lint_cmd:
        rc, out, err = run_cmd(args.lint_cmd, repo, shell=True, timeout=args.cmd_timeout)
        combined = f"{out}\n{err}".strip()
        lint_result = {
            "status": "passed" if rc == 0 else "failed",
            "command": args.lint_cmd,
            "rc": rc,
            "output_tail": combined[-3000:],
        }

    tests_ok = (test_result["rc"] == 0) if args.require_tests else (test_result["rc"] in (None, 0))
    guard_passed = (
        diff_check_rc == 0
        and not tampering_blocking
        and len(oversized_modules) == 0
        and tests_ok
        and lint_result["rc"] in (None, 0)
        and working_tree_fingerprint_error is None
    )

    report = {
        "timestamp_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "repo": str(repo),
        "repo_slug": repo_slug(repo),
        "git_branch": branch_out.strip(),
        "git_head": sha_out.strip(),
        "working_tree_sha256": working_tree_sha256,
        "working_tree_fingerprint_error": working_tree_fingerprint_error,
        "git_status_sb": status_out.strip(),
        "git_diff_stat": diff_stat.strip(),
        "diff_check_rc": diff_check_rc,
        "diff_check_output": f"{diff_check_out}\n{diff_check_err}".strip()[-1500:],
        "changed_files": changed_files,
        "protected_touched": protected_touched,
        "allow_protected_edits": bool(args.allow_protected_edits),
        "active_git_hooks": active_git_hooks,
        "hooks_tampered": hooks_tampered,
        "hooks_baseline_diff": hooks_baseline_diff,
        "tampering": tampering,
        "tampering_blocking": tampering_blocking,
        "oversized_modules": oversized_modules,
        "require_tests": bool(args.require_tests),
        "test_result": test_result,
        "lint_result": lint_result,
        "guard_passed": guard_passed,
    }

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")

    summary = {
        "guard_passed": guard_passed,
        "diff_check_rc": diff_check_rc,
        "changed_files_count": len(changed_files),
        "protected_touched": protected_touched,
        "hooks_tampered": hooks_tampered,
        "tampering_blocking": tampering_blocking,
        "working_tree_sha256": working_tree_sha256,
        "test_status": test_result["status"],
        "lint_status": lint_result["status"],
        "oversized_modules_count": len(oversized_modules),
        "out_path": str(out_path),
    }
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0 if guard_passed else 1


def file_exists_in_repo(repo: Path, file_path: str) -> bool:
    if not file_path or not isinstance(file_path, str):
        return False
    candidate = Path(file_path)
    if candidate.is_absolute():
        return candidate.is_file()
    return (repo / candidate).is_file()


def summarize_trend(history_file: Path, last_n: int = 10) -> dict[str, Any]:
    if not history_file.is_file():
        return {
            "runs_analyzed": 0,
            "go_rate_pct": None,
            "recurring_categories": {},
            "recurring_files": {},
            "consecutive_spiral_files": [],
        }
    entries: list[dict[str, Any]] = []
    for line in history_file.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            entries.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    recent = entries[-last_n:]
    if not recent:
        return {
            "runs_analyzed": 0,
            "go_rate_pct": None,
            "recurring_categories": {},
            "recurring_files": {},
            "consecutive_spiral_files": [],
        }
    go_count = sum(1 for e in recent if e.get("verdict") == "GO")
    cat_run_counts: collections.Counter[str] = collections.Counter()
    file_run_counts: collections.Counter[str] = collections.Counter()
    for e in recent:
        cats_raw = e.get("blocker_categories") or {}
        if isinstance(cats_raw, dict):
            cats_in_run = {
                str(cat)
                for cat, cnt in cats_raw.items()
                if isinstance(cnt, (int, float)) and not isinstance(cnt, bool) and cnt > 0
            }
        elif isinstance(cats_raw, (list, tuple, set)):
            cats_in_run = {str(cat) for cat in cats_raw}
        else:
            cats_in_run = set()
        for cat in cats_in_run:
            cat_run_counts[cat] += 1

        bfiles = e.get("blocker_files") or []
        if isinstance(bfiles, list):
            for fp in {str(f).replace("\\", "/") for f in bfiles if isinstance(f, str) and f.strip()}:
                file_run_counts[fp] += 1

    recurring_categories = {
        cat: count
        for cat, count in cat_run_counts.most_common(5)
        if count >= 2
    }
    recurring_files = {
        fp: count
        for fp, count in file_run_counts.most_common(10)
        if count >= 2
    }
    consecutive_spiral_files: list[str] = []
    if len(recent) >= 2:
        prev_f = {str(f).replace("\\", "/") for f in (recent[-2].get("blocker_files") or []) if isinstance(f, str) and f.strip()}
        curr_f = {str(f).replace("\\", "/") for f in (recent[-1].get("blocker_files") or []) if isinstance(f, str) and f.strip()}
        consecutive_spiral_files = sorted(prev_f & curr_f)

    return {
        "runs_analyzed": len(recent),
        "go_count": go_count,
        "no_go_count": len(recent) - go_count,
        "go_rate_pct": round((go_count / len(recent)) * 100.0, 1),
        "recurring_categories": recurring_categories,
        "recurring_files": recurring_files,
        "consecutive_spiral_files": consecutive_spiral_files,
    }


def _is_list_of_dicts(value: Any) -> bool:
    return isinstance(value, list) and all(isinstance(item, dict) for item in value)


def _confidence_ge(finding: dict[str, Any], threshold: float = 0.70) -> bool:
    raw = finding.get("confidence", 0.0)
    if isinstance(raw, bool):
        return False
    try:
        return float(raw) >= threshold
    except (TypeError, ValueError):
        return False


def cmd_score(args: argparse.Namespace) -> int:
    repo = Path(args.repo).resolve()
    skill_root = Path(__file__).resolve().parent.parent
    history_dir = Path(args.history_dir).resolve() if args.history_dir else (skill_root / "history")
    out_path: Path | None = Path(args.out).resolve() if args.out else None
    try:
        assert_path_outside_repo(history_dir, repo, "--history-dir")
        if out_path is not None:
            assert_path_outside_repo(out_path, repo, "--out")
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    locks_dir = Path(args.locks_dir).resolve() if args.locks_dir else None
    gate_rc, resolved_brief, trivial_reason, gate_err = validate_remediation_gates(
        args.round,
        args.max_rounds,
        bool(args.human_override),
        args.docs_brief,
        args.trivial_fix_reason,
        repo,
        prev_review_jsons=args.prev_review_json or None,
        allow_unverified_transcript=bool(args.allow_unverified_transcript),
    )
    if gate_rc == 2:
        print(gate_err, file=sys.stderr)
        return 2
    within_round_cap = gate_rc != 6
    remediation_brief_ok = gate_rc != 7

    receipt_meta: dict[str, Any] | None = None
    if resolved_brief:
        prev_paths = [Path(p).resolve() for p in (args.prev_review_json or []) if p and p.strip()]
        ok_r, receipt_meta, _ = verify_docs_brief_receipt(
            Path(resolved_brief),
            prev_paths if prev_paths else None,
            require_prev_review=(args.round >= 2),
            require_transcript_verified=(not bool(args.allow_unverified_transcript)),
        )
        if not ok_r:
            receipt_meta = None

    guard_data_raw = json.loads(Path(args.guard_json).read_text(encoding="utf-8"))
    guard_data = guard_data_raw if isinstance(guard_data_raw, dict) else {}
    review_data = json.loads(Path(args.review_json).read_text(encoding="utf-8"))

    guard_repo_match = False
    guard_repo_raw = guard_data.get("repo")
    if isinstance(guard_repo_raw, str) and guard_repo_raw.strip():
        try:
            guard_repo_match = Path(guard_repo_raw).resolve() == repo
        except (OSError, ValueError):
            guard_repo_match = False

    head_rc, current_head_out, _ = run_cmd(["git", "rev-parse", "--short", "HEAD"], repo)
    current_head = current_head_out.strip() if head_rc == 0 else ""
    guard_head = guard_data.get("git_head")
    guard_wt_sha = guard_data.get("working_tree_sha256")
    current_wt_sha: str | None = None
    try:
        current_wt_sha = compute_working_tree_fingerprint(repo)
    except RuntimeError:
        current_wt_sha = None

    guard_fresh = bool(
        guard_repo_match
        and head_rc == 0
        and isinstance(guard_head, str)
        and current_head == guard_head
        and isinstance(guard_wt_sha, str)
        and bool(guard_wt_sha)
        and current_wt_sha is not None
        and guard_wt_sha == current_wt_sha
    )

    mode = args.mode
    schema_name = "quick_review.schema.json" if mode == "quick" else "verdict_policy.schema.json"
    schema_path = skill_root / "schemas" / schema_name
    try:
        schema_dict = json.loads(schema_path.read_text(encoding="utf-8"))
        schema_errors = validate_json_schema(review_data, schema_dict)
    except (OSError, json.JSONDecodeError) as exc:
        schema_errors = [f"failed to load schema {schema_path}: {exc}"]
    schema_valid = len(schema_errors) == 0

    if mode == "quick":
        findings = review_data.get("findings", []) if schema_valid else []
        blockers = [
            f
            for f in findings
            if f.get("severity") in ("P0", "P1") and _confidence_ge(f, 0.70)
        ]
        p2_count = sum(1 for f in findings if f.get("severity") == "P2")
        deferred_count = 0
        waived_count = 0
        rejected_count = 0
    else:
        blockers = review_data.get("blocker_in_scope", []) if schema_valid else []
        p2_count = len(review_data.get("advisory_p2", [])) if schema_valid else 0
        deferred_count = len(review_data.get("deferred_out_of_scope", [])) if schema_valid else 0
        waived_count = len(review_data.get("waived_in_scope", [])) if schema_valid else 0
        rejected_count = len(review_data.get("rejected_false_positives", [])) if schema_valid else 0

    p0_blockers = sum(1 for f in blockers if f.get("severity") == "P0")
    p1_blockers = sum(1 for f in blockers if f.get("severity") == "P1")
    unverified_paths = [
        f.get("file_path", "")
        for f in blockers
        if not file_exists_in_repo(repo, f.get("file_path", ""))
    ]
    cat_counter = collections.Counter(
        str(f.get("category", "unknown")) for f in blockers
    )
    blocker_files = sorted(
        {
            str(f.get("file_path", "")).replace("\\", "/")
            for f in blockers
            if isinstance(f.get("file_path"), str) and f.get("file_path", "").strip()
        }
    )

    guard_passed = (
        type(guard_data.get("guard_passed")) is bool
        and guard_data["guard_passed"] is True
    )
    diff_check_rc_val = guard_data.get("diff_check_rc")
    tampering_val = guard_data.get("tampering_blocking")
    checks: dict[str, int] = {
        "guard_passed": 1 if guard_passed else 0,
        "guard_fresh": 1 if guard_fresh else 0,
        "guard_diff_clean": 1 if (type(diff_check_rc_val) is int and diff_check_rc_val == 0) else 0,
        "guard_no_tampering": 1 if (type(tampering_val) is bool and tampering_val is False) else 0,
        "review_schema_valid": 1 if schema_valid else 0,
        "review_zero_p0": 1 if p0_blockers == 0 else 0,
        "review_zero_p1": 1 if p1_blockers == 0 else 0,
        "review_evidence_paths_exist": 1 if len(unverified_paths) == 0 else 0,
        "review_recommended_go": 1
        if (schema_valid and review_data.get("recommended_verdict") == "GO")
        else 0,
        "within_round_cap": 1 if within_round_cap else 0,
    }
    if mode == "quick":
        checks["review_no_weakened_tests"] = (
            0 if (not schema_valid or review_data.get("weakened_tests_detected")) else 1
        )
    else:
        checks["review_boundaries_pass"] = (
            1
            if (
                schema_valid
                and not any(b.get("status") == "fail" for b in review_data.get("boundary_checks", []))
            )
            else 0
        )

    skipped_checks: list[str] = []

    test_rc = (guard_data.get("test_result") or {}).get("rc")
    if test_rc is None:
        if mode == "deep" or args.require_tests:
            checks["guard_tests_pass"] = 0
        else:
            skipped_checks.append("guard_tests_pass (not_run)")
    else:
        checks["guard_tests_pass"] = 1 if (type(test_rc) is int and test_rc == 0) else 0

    lint_rc = (guard_data.get("lint_result") or {}).get("rc")
    if lint_rc is None:
        skipped_checks.append("guard_lint_pass (not_run)")
    else:
        checks["guard_lint_pass"] = 1 if (type(lint_rc) is int and lint_rc == 0) else 0

    agent_eval_patterns: dict[str, str] = {}
    for eval_key, eval_val in (
        ("tool_use", args.agent_eval_tool_use),
        ("trajectory", args.agent_eval_trajectory),
        ("multi_turn", args.agent_eval_multi_turn),
        ("handoff", args.agent_eval_handoff),
    ):
        if eval_val is not None:
            agent_eval_patterns[eval_key] = eval_val
            checks[f"agent_eval_{eval_key}"] = 1 if eval_val == "pass" else 0
        elif args.require_agent_eval:
            agent_eval_patterns[eval_key] = "missing"
            checks[f"agent_eval_{eval_key}"] = 0

    if args.round >= 2 or not remediation_brief_ok:
        checks["remediation_docs_brief_present"] = 1 if remediation_brief_ok else 0

    passed_count = sum(checks.values())
    total_count = len(checks)
    score_pct = round((passed_count / total_count) * 100.0, 1) if total_count else 0.0

    verdict = (
        "GO"
        if (
            within_round_cap
            and remediation_brief_ok
            and guard_passed
            and schema_valid
            and all(v == 1 for v in checks.values())
            and p0_blockers == 0
            and p1_blockers == 0
        )
        else "NO-GO"
    )
    human_gate_required = (not within_round_cap) or (
        verdict == "NO-GO" and args.round >= min(args.max_rounds, HARD_MAX_ROUNDS)
    )

    history_dir.mkdir(parents=True, exist_ok=True)
    slug = repo_slug(repo)
    history_file = history_dir / f"{slug}.jsonl"

    record = {
        "timestamp_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "repo": str(repo),
        "repo_slug": slug,
        "git_branch": guard_data.get("git_branch", ""),
        "git_head": guard_data.get("git_head", ""),
        "mode": mode,
        "model": args.model,
        "effort": args.effort,
        "round": args.round,
        "max_rounds": args.max_rounds,
        "human_override": bool(args.human_override),
        "require_tests": bool(args.require_tests),
        "require_agent_eval": bool(args.require_agent_eval),
        "agent_eval_patterns": agent_eval_patterns,
        "docs_brief_path": resolved_brief,
        "docs_brief_verified_batches": (receipt_meta or {}).get("verified_batches"),
        "docs_brief_transcript_verified": (receipt_meta or {}).get("transcript_verified"),
        "docs_brief_url_grounding_verified": (receipt_meta or {}).get("url_grounding_verified"),
        "trivial_fix_reason": trivial_reason,
        "gate_error": gate_err or None,
        "schema_errors": schema_errors[:10],
        "checks": checks,
        "skipped_checks": skipped_checks,
        "score_passed": passed_count,
        "score_total": total_count,
        "score_pct": score_pct,
        "p0_blockers": p0_blockers,
        "p1_blockers": p1_blockers,
        "p2_advisory": p2_count,
        "deferred_out_of_scope": deferred_count,
        "waived_in_scope": waived_count,
        "rejected_false_positives": rejected_count,
        "unverified_file_paths": unverified_paths,
        "blocker_files": blocker_files,
        "blocker_categories": dict(cat_counter),
        "verdict": verdict,
        "human_gate_required": human_gate_required,
    }

    with history_file.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(record, ensure_ascii=False) + "\n")

    remediation_lock_state = "UNCHANGED"
    remediation_lock_path: str | None = None
    if verdict == "GO":
        clear_repo_lock(repo, locks_dir)
        remediation_lock_state = "IDLE"
    elif verdict == "NO-GO" and schema_valid:
        if len(blockers) > 0:
            review_path_resolved = Path(args.review_json).resolve()
            extracted_blockers = extract_review_findings([review_path_resolved], "blockers")
            extracted_p2 = extract_review_findings([review_path_resolved], "p2")
            lock_payload = {
                "version": "2.0",
                "repo": str(repo),
                "repo_slug": slug,
                "state": LOCK_STATE_LOCKED,
                "created_at_utc": record["timestamp_utc"],
                "round": args.round,
                "mode": mode,
                "review_json_paths": [str(review_path_resolved)],
                "review_sha256": compute_files_sha256([review_path_resolved]),
                "required_blocker_ids": [f["id"] for f in extracted_blockers],
                "required_p2_ids": [f["id"] for f in extracted_p2],
                "baseline_working_tree_sha256": current_wt_sha or guard_wt_sha,
                "docs_brief_path": None,
                "receipt_path": None,
                "unlocked_at_utc": None,
                "unlock_reason": None,
            }
            lpath = write_repo_lock(repo, lock_payload, locks_dir)
            remediation_lock_state = LOCK_STATE_LOCKED
            remediation_lock_path = str(lpath)
        else:
            remediation_lock_state = "NO_LOCK_ZERO_BLOCKERS"

    trend = summarize_trend(history_file, last_n=10)
    output = {
        "scorecard": record,
        "history_file": str(history_file),
        "remediation_lock_state": remediation_lock_state,
        "remediation_lock_path": remediation_lock_path,
        "trend_last_10": trend,
        "learn_reminder": (
            "1st: add a deterministic Guard test/hook for any P0/P1 blocker; "
            "2nd: update AGENTS.md or skill only for recurring patterns."
        ),
    }

    if out_path is not None:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(output, ensure_ascii=False, indent=2), encoding="utf-8")

    print(json.dumps(output, ensure_ascii=False, indent=2))
    if not within_round_cap:
        return 6
    if not remediation_brief_ok:
        return 7
    return 0 if verdict == "GO" else 1


def cmd_trend(args: argparse.Namespace) -> int:
    repo = Path(args.repo).resolve()
    skill_root = Path(__file__).resolve().parent.parent
    history_dir = Path(args.history_dir).resolve() if args.history_dir else (skill_root / "history")
    history_file = history_dir / f"{repo_slug(repo)}.jsonl"
    trend = summarize_trend(history_file, last_n=args.last)
    print(
        json.dumps(
            {"history_file": str(history_file), "trend": trend},
            ensure_ascii=False,
            indent=2,
        )
    )
    return 0


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Deterministic Guard + Score engine for harness-gate.")
    sub = parser.add_subparsers(dest="command", required=True)

    p_guard = sub.add_parser("guard", help="Run deterministic Guard checks.")
    p_guard.add_argument("--repo", required=True)
    p_guard.add_argument("--out", required=True)
    p_guard.add_argument("--test-cmd", default=None)
    p_guard.add_argument("--lint-cmd", default=None)
    p_guard.add_argument("--max-module-lines", type=int, default=None)
    p_guard.add_argument("--active-glob", action="append", default=[])
    p_guard.add_argument("--allow-protected-edits", action="store_true")
    p_guard.add_argument("--protected-pattern", action="append", default=[])
    p_guard.add_argument("--hooks-baseline", default=None)
    p_guard.add_argument("--require-tests", action="store_true")
    p_guard.add_argument("--cmd-timeout", type=int, default=300)

    p_score = sub.add_parser("score", help="Compute binary 0/1 scorecard and record history.")
    p_score.add_argument("--repo", required=True)
    p_score.add_argument("--mode", choices=["quick", "deep"], required=True)
    p_score.add_argument("--guard-json", required=True)
    p_score.add_argument("--review-json", required=True)
    p_score.add_argument("--model", default="gpt-6.2-sol")
    p_score.add_argument("--effort", default="high")
    p_score.add_argument("--round", type=int, default=1)
    p_score.add_argument("--max-rounds", type=int, default=2)
    p_score.add_argument("--human-override", action="store_true")
    p_score.add_argument("--require-tests", action="store_true")
    p_score.add_argument("--require-agent-eval", action="store_true")
    p_score.add_argument("--agent-eval-tool-use", choices=["pass", "fail"], default=None)
    p_score.add_argument("--agent-eval-trajectory", choices=["pass", "fail"], default=None)
    p_score.add_argument("--agent-eval-multi-turn", choices=["pass", "fail"], default=None)
    p_score.add_argument("--agent-eval-handoff", choices=["pass", "fail"], default=None)
    p_score.add_argument("--docs-brief", default=None)
    p_score.add_argument("--prev-review-json", action="append", default=[])
    p_score.add_argument("--allow-unverified-transcript", action="store_true")
    p_score.add_argument("--trivial-fix-reason", default=None)
    p_score.add_argument("--history-dir", default=None)
    p_score.add_argument("--locks-dir", default=None)
    p_score.add_argument("--out", default=None)

    p_trend = sub.add_parser("trend", help="Show historical scorecard trend for a repo.")
    p_trend.add_argument("--repo", required=True)
    p_trend.add_argument("--history-dir", default=None)
    p_trend.add_argument("--last", type=int, default=10)

    return parser.parse_args()


def main() -> int:
    args = parse_args()
    if args.command == "guard":
        return cmd_guard(args)
    if args.command == "score":
        return cmd_score(args)
    if args.command == "trend":
        return cmd_trend(args)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
