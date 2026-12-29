#!/usr/bin/env python3
"""Antigravity PreToolUse hook enforcing Default-FAIL Docs-First remediation locks.

Fast path (<5 ms): when no active ``LOCKED_AWAITING_DOCS_FIRST`` lock file exists
under ``<skill_root>/locks/``, emits ``{"decision": "allow"}`` and exits ``0``.

When an active lock exists for a repository:
  - Denies file-edit tools targeting any path inside the locked repository
    (while allowing writes outside the repo, such as <SCRATCH> / artifacts).
  - Denies mutating shell patterns in ``run_command`` targeting the locked repo
    (while allowing harness CLI commands and read-only git/test inspection).
  - Fail-closed wrapper: catches ANY exception while an active lock exists and
    exits ``0`` with ``{"decision": "deny", "reason": ...}`` so Antigravity's
    fail-open user-hook default cannot be triggered by malformed payloads.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path
from typing import Any

_SCRIPT_DIR = str(Path(__file__).resolve().parent)
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)

from gate_common import LOCK_STATE_LOCKED, default_locks_dir, is_path_inside  # noqa: E402

_EDIT_TOOLS = frozenset(
    {
        "edit_file",
        "write_file",
        "write_to_file",
        "replace_file_content",
        "multi_replace_file_content",
    }
)

_SAFE_HARNESS_RE = re.compile(
    r"\b(?:docs_brief_gate\.py|score_gate\.py|run_codex_review\.py|docs_first_workflow\.py)\b",
    re.IGNORECASE,
)

_MUTATING_SHELL_PATTERNS = (
    re.compile(r"(?<![0-9&])>>?\s*[^\s&|]+"),
    re.compile(r"\b(?:Out-File|Set-Content|Add-Content|New-Item|Remove-Item|Move-Item|Copy-Item)\b", re.IGNORECASE),
    re.compile(r"\b(?:sed|perl)\s+-i\b", re.IGNORECASE),
    re.compile(r"\bopen\s*\([^)]*['\"][wax+]", re.IGNORECASE),
    re.compile(r"\.(?:write_text|write_bytes|writeFileSync|writeFile)\s*\(", re.IGNORECASE),
    re.compile(r"\bshutil\.(?:copy|copy2|move|rmtree)\s*\(", re.IGNORECASE),
    re.compile(r"\bgit\s+(?:apply|checkout\s+--|restore|reset\s+--hard|clean\s+-f)\b", re.IGNORECASE),
    re.compile(r"\bpatch\s+-p", re.IGNORECASE),
)


def _emit(decision: str, reason: str | None = None) -> int:
    payload: dict[str, Any] = {"decision": decision}
    if reason:
        payload["reason"] = reason
    sys.stdout.write(json.dumps(payload, ensure_ascii=False) + "\n")
    sys.stdout.flush()
    return 0


def _load_active_locks(locks_dir: Path) -> list[dict[str, Any]]:
    if not locks_dir.is_dir():
        return []
    active: list[dict[str, Any]] = []
    for entry in locks_dir.iterdir():
        if not entry.is_file() or not entry.name.endswith(".lock.json"):
            continue
        try:
            data = json.loads(entry.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            # Treat corrupt lock file as active fail-closed sentinel
            active.append({"_corrupt": True, "_path": str(entry)})
            continue
        if isinstance(data, dict) and data.get("state") == LOCK_STATE_LOCKED:
            active.append(data)
    return active


def _resolve_target_path(raw: str, cwd: str | None) -> Path:
    p = Path(raw)
    if not p.is_absolute() and cwd:
        p = Path(cwd) / p
    return p.resolve()


def _find_matching_lock_for_path(
    target_path: Path, active_locks: list[dict[str, Any]]
) -> dict[str, Any] | None:
    for lock in active_locks:
        if lock.get("_corrupt"):
            return lock
        repo_str = lock.get("repo")
        if isinstance(repo_str, str) and repo_str.strip():
            try:
                if is_path_inside(target_path, Path(repo_str)):
                    return lock
            except (OSError, ValueError):
                return lock
    return None


def _command_targets_locked_repo(
    cmd: str,
    cwd: str | None,
    workspace_paths: list[str],
    active_locks: list[dict[str, Any]],
) -> dict[str, Any] | None:
    for lock in active_locks:
        if lock.get("_corrupt"):
            return lock
        repo_str = lock.get("repo")
        if not isinstance(repo_str, str) or not repo_str.strip():
            continue
        repo_path = Path(repo_str).resolve()
        if cwd:
            try:
                if is_path_inside(Path(cwd), repo_path):
                    return lock
            except (OSError, ValueError):
                pass
        for wp in workspace_paths:
            if isinstance(wp, str) and wp.strip():
                try:
                    if is_path_inside(Path(wp), repo_path) or is_path_inside(repo_path, Path(wp)):
                        return lock
                except (OSError, ValueError):
                    pass
        norm_cmd = cmd.replace("\\", "/").lower()
        norm_repo = str(repo_path).replace("\\", "/").lower()
        if norm_repo and norm_repo in norm_cmd:
            return lock
    return None


def _deny_message(lock: dict[str, Any], action_desc: str) -> str:
    if lock.get("_corrupt"):
        return (
            f"HARNESS-GATE REMEDIATION LOCK (fail-closed): corrupt lock file {lock.get('_path')}. "
            "Inspect or clear the lock before editing."
        )
    repo = lock.get("repo", "<repo>")
    rev_sha = str(lock.get("review_sha256", ""))[:12]
    blockers = lock.get("required_blocker_ids") or []
    return (
        f"HARNESS-GATE REMEDIATION LOCK ACTIVE for {repo} (review_sha={rev_sha}, "
        f"blockers={len(blockers)}). Blocked {action_desc} BEFORE Docs-First verification. "
        "Run `run_workflow` with `docs_first_workflow.py` (or `docs_brief_gate.py plan` -> "
        "research subagents -> `docs_brief_gate.py assemble`) to unlock, or "
        "`docs_brief_gate.py unlock-trivial --repo ... --reason ...` for a <=2 line typo fix."
    )


def _evaluate(payload: dict[str, Any], active_locks: list[dict[str, Any]]) -> tuple[str, str | None]:
    tool_call = payload.get("toolCall")
    if not isinstance(tool_call, dict):
        return "deny", "Harness-gate lock check failed: missing toolCall object in PreToolUse payload."

    tool_name = str(tool_call.get("name") or "").strip().lower()
    args = tool_call.get("args")
    if not isinstance(args, dict):
        args = {}

    cwd = payload.get("cwd") if isinstance(payload.get("cwd"), str) else None
    artifact_dir = (
        payload.get("artifactDirectoryPath")
        if isinstance(payload.get("artifactDirectoryPath"), str)
        else None
    )
    workspace_paths = (
        payload.get("workspacePaths")
        if isinstance(payload.get("workspacePaths"), list)
        else []
    )

    if tool_name in _EDIT_TOOLS:
        raw_path = (
            args.get("Path")
            or args.get("path")
            or args.get("TargetFile")
            or args.get("target_file")
        )
        if not isinstance(raw_path, str) or not raw_path.strip():
            return "deny", f"Harness-gate lock active: {tool_name} missing target path."
        target_path = _resolve_target_path(raw_path, cwd)
        if artifact_dir:
            try:
                if is_path_inside(target_path, Path(artifact_dir)):
                    return "allow", None
            except (OSError, ValueError):
                pass
        matched_lock = _find_matching_lock_for_path(target_path, active_locks)
        if matched_lock is not None:
            return "deny", _deny_message(matched_lock, f"{tool_name}({target_path.name})")
        return "allow", None

    if tool_name == "run_command":
        cmd = str(args.get("CommandLine") or args.get("command") or "")
        if not cmd.strip():
            return "allow", None
        if _SAFE_HARNESS_RE.search(cmd):
            return "allow", None
        matched_lock = _command_targets_locked_repo(cmd, cwd, workspace_paths, active_locks)
        if matched_lock is None:
            return "allow", None
        for pat in _MUTATING_SHELL_PATTERNS:
            if pat.search(cmd):
                # Allow redirection strictly into artifactDirectoryPath / scratch
                if artifact_dir and artifact_dir.replace("\\", "/").lower() in cmd.replace("\\", "/").lower():
                    continue
                return "deny", _deny_message(matched_lock, "mutating run_command")
        return "allow", None

    return "allow", None


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--locks-dir", default=None)
    ns, _ = parser.parse_known_args(argv)
    return ns


def main(argv: list[str] | None = None) -> int:
    ns = parse_args(argv if argv is not None else sys.argv[1:])
    locks_dir = Path(ns.locks_dir).resolve() if ns.locks_dir else default_locks_dir()

    # Fast path: zero lock files -> instant allow (no stdin parse needed)
    active_locks = _load_active_locks(locks_dir)
    if not active_locks:
        return _emit("allow")

    # Active lock exists -> fail-closed on any exception (always exit 0 with deny JSON)
    try:
        raw_stdin = sys.stdin.read()
        if not raw_stdin.strip():
            return _emit(
                "deny",
                "Harness-gate PreToolUse lock active: empty stdin payload (fail-closed).",
            )
        payload = json.loads(raw_stdin)
        if not isinstance(payload, dict):
            return _emit(
                "deny",
                "Harness-gate PreToolUse lock active: non-object stdin JSON (fail-closed).",
            )
        decision, reason = _evaluate(payload, active_locks)
        return _emit(decision, reason)
    except Exception as exc:
        return _emit(
            "deny",
            f"Harness-gate PreToolUse lock active: unexpected error ({type(exc).__name__}: {exc}) — fail-closed.",
        )


if __name__ == "__main__":
    raise SystemExit(main())
