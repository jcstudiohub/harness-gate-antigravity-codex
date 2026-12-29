#!/usr/bin/env python3
"""Shared stdlib-only validators and helpers for harness-gate scripts.

Single source of truth imported by ``docs_brief_gate.py``,
``remediation_lock_hook.py``, ``run_codex_review.py``, and ``score_gate.py``
to eliminate drift in path-containment checks, working-tree fingerprinting,
finding extraction, remediation lock state, Docs-First receipt verification,
and strict JSON Schema validation.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import re
import subprocess
import tempfile
from pathlib import Path
from typing import Any

HARD_MAX_ROUNDS = 2
HARD_MAX_PER_BATCH = 4

LOCK_STATE_LOCKED = "LOCKED_AWAITING_DOCS_FIRST"
LOCK_STATE_VERIFIED = "RESEARCH_VERIFIED"
LOCK_STATE_TRIVIAL = "UNLOCKED_TRIVIAL"
LOCK_STATE_HUMAN = "UNLOCKED_HUMAN"

_MIN_DOCS_BRIEF_CHARS = 80
_MIN_TRIVIAL_REASON_CHARS = 12
_GIT_TIMEOUT_SECONDS = 60
_HASH_CHUNK_BYTES = 65536
_NON_EMPTY_STRING_KEYS = frozenset({"file_path", "evidence", "boundary"})


def _normalize_path(path: Path) -> Path:
    resolved = path.resolve()
    if os.name == "nt":
        return Path(os.path.normcase(str(resolved)))
    return resolved


def is_path_inside(child: Path, parent: Path) -> bool:
    """Return True if ``child`` equals or is located inside ``parent``."""
    return _normalize_path(child).is_relative_to(_normalize_path(parent))


def assert_path_outside_repo(path: Path, repo_path: Path, label: str) -> None:
    """Raise ValueError when ``path`` resolves inside ``repo_path``."""
    if is_path_inside(path, repo_path):
        raise ValueError(
            f"{label} must be outside the target repository ({repo_path}): {path}"
        )


def compute_repo_slug(repo_path: Path) -> str:
    """Return a collision-resistant, OS-aware repository slug (<basename>_<sha8>)."""
    resolved = repo_path.resolve()
    raw = resolved.name.lower()
    slug = re.sub(r"[^a-z0-9_-]+", "_", raw).strip("_") or "repo"
    resolved_key = str(resolved).lower() if os.name == "nt" else str(resolved)
    digest = hashlib.sha256(resolved_key.encode("utf-8")).hexdigest()[:8]
    return f"{slug}_{digest}"


def compute_files_sha256(paths: list[Path]) -> str:
    """Compute a deterministic SHA-256 over a sorted set of file contents."""
    hasher = hashlib.sha256()
    normalized = sorted(
        ((p.resolve().name, p.resolve()) for p in paths),
        key=lambda item: (item[0], str(item[1])),
    )
    for name, path in normalized:
        raw = path.read_bytes()
        hasher.update(f"{len(name)}:{name}:{len(raw)}:".encode("utf-8"))
        hasher.update(raw)
        hasher.update(b"\n")
    return hasher.hexdigest()


def extract_review_findings(
    review_paths: list[Path], scope: str = "all"
) -> list[dict[str, Any]]:
    """Extract normalized findings from 1+ Codex review JSONs (quick/deep/slice)."""
    extracted: list[dict[str, Any]] = []
    q_idx = 0
    s_idx = 0
    d_idx = 0

    for rp in review_paths:
        data = json.loads(rp.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError(f"Review JSON must be an object: {rp}")

        # Deep verdict format
        if "blocker_in_scope" in data and "advisory_p2" in data:
            if scope in ("blockers", "all"):
                for item in data.get("blocker_in_scope") or []:
                    if not isinstance(item, dict):
                        continue
                    d_idx += 1
                    fid = str(item.get("id") or f"D-BLK-{d_idx:03d}").strip()
                    extracted.append(
                        {
                            "id": fid,
                            "severity": str(item.get("severity", "P1")),
                            "file_path": str(item.get("file_path", "")).replace("\\", "/"),
                            "line_range": str(item.get("line_range", "")),
                            "evidence": str(item.get("evidence", "")),
                            "summary": str(item.get("summary", "")),
                            "suggested_fix": str(item.get("suggested_fix", "")),
                            "source_review": rp.name,
                        }
                    )
            if scope in ("p2", "all"):
                for item in data.get("advisory_p2") or []:
                    if not isinstance(item, dict):
                        continue
                    d_idx += 1
                    fid = str(item.get("id") or f"D-P2-{d_idx:03d}").strip()
                    extracted.append(
                        {
                            "id": fid,
                            "severity": "P2",
                            "file_path": str(item.get("file_path", "")).replace("\\", "/"),
                            "line_range": str(item.get("line_range", "")),
                            "evidence": str(item.get("evidence", "")),
                            "summary": str(item.get("summary", "")),
                            "suggested_fix": str(item.get("suggested_fix", "")),
                            "source_review": rp.name,
                        }
                    )
            continue

        # Quick review or Slice EGDP format
        if "findings" in data and isinstance(data.get("findings"), list):
            is_slice = "slice_name" in data
            for item in data["findings"]:
                if not isinstance(item, dict):
                    continue
                sev = str(item.get("severity", "P2"))
                conf_raw = item.get("confidence", 0.0)
                conf = (
                    float(conf_raw)
                    if isinstance(conf_raw, (int, float))
                    and not isinstance(conf_raw, bool)
                    else 0.0
                )
                is_blocker = sev in ("P0", "P1") and conf >= 0.70
                is_p2 = sev == "P2"
                if scope == "blockers" and not is_blocker:
                    continue
                if scope == "p2" and not is_p2:
                    continue
                if scope == "all" and not (is_blocker or is_p2):
                    continue
                if is_slice:
                    s_idx += 1
                    fid = str(item.get("id") or f"S-{s_idx:03d}").strip()
                else:
                    q_idx += 1
                    fid = str(item.get("id") or f"Q-{q_idx:03d}").strip()
                extracted.append(
                    {
                        "id": fid,
                        "severity": sev,
                        "file_path": str(item.get("file_path", "")).replace("\\", "/"),
                        "line_range": str(item.get("line_range", "")),
                        "evidence": str(item.get("evidence", "")),
                        "summary": str(item.get("summary", "")),
                        "suggested_fix": str(item.get("suggested_fix", "")),
                        "source_review": rp.name,
                    }
                )
            continue

        raise ValueError(f"Unrecognized review JSON format: {rp}")

    seen_ids: set[str] = set()
    for item in extracted:
        base_id = item["id"]
        candidate = base_id
        suffix = 2
        while candidate in seen_ids:
            candidate = f"{base_id}_{suffix}"
            suffix += 1
        item["id"] = candidate
        seen_ids.add(candidate)

    return extracted


def default_locks_dir() -> Path:
    return Path(__file__).resolve().parent.parent / "locks"


def get_lock_path(repo_path: Path, locks_dir: Path | None = None) -> Path:
    base = locks_dir.resolve() if locks_dir is not None else default_locks_dir()
    return base / f"{compute_repo_slug(repo_path)}.lock.json"


def read_repo_lock(
    repo_path: Path, locks_dir: Path | None = None
) -> dict[str, Any] | None:
    lock_path = get_lock_path(repo_path, locks_dir)
    if not lock_path.is_file():
        return None
    try:
        data = json.loads(lock_path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else None
    except (OSError, json.JSONDecodeError):
        return None


def write_repo_lock(
    repo_path: Path, payload: dict[str, Any], locks_dir: Path | None = None
) -> Path:
    lock_path = get_lock_path(repo_path, locks_dir)
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    serialized = json.dumps(payload, ensure_ascii=False, indent=2)
    fd, tmp_name = tempfile.mkstemp(
        prefix=".lock_", suffix=".tmp", dir=str(lock_path.parent)
    )
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(serialized)
        os.replace(str(tmp_path), str(lock_path))
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    return lock_path


def clear_repo_lock(repo_path: Path, locks_dir: Path | None = None) -> bool:
    lock_path = get_lock_path(repo_path, locks_dir)
    if not lock_path.exists():
        return False
    try:
        lock_path.unlink()
        return True
    except OSError:
        return False


def verify_docs_brief_receipt(
    brief_path: Path,
    prev_review_paths: list[Path] | None = None,
    *,
    require_prev_review: bool = True,
    require_transcript_verified: bool = True,
) -> tuple[bool, dict[str, Any] | None, str]:
    """Verify a Docs-First brief against its sibling ``.receipt.json`` SHA-256."""
    if not brief_path.is_file():
        return False, None, f"--docs-brief file not found: {brief_path}"
    receipt_path = brief_path.with_suffix(".receipt.json")
    if not receipt_path.is_file():
        return (
            False,
            None,
            f"missing Docs-First receipt ({receipt_path}); generate the brief with "
            "`docs_first_workflow.py` (run_workflow) or `docs_brief_gate.py plan` -> "
            "research subagents -> `docs_brief_gate.py assemble`",
        )
    try:
        receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return False, None, f"invalid receipt JSON ({receipt_path}): {exc}"
    if not isinstance(receipt, dict):
        return False, None, f"receipt must be a JSON object ({receipt_path})"

    try:
        live_sha = hashlib.sha256(brief_path.read_bytes()).hexdigest()
    except OSError as exc:
        return False, None, f"could not read --docs-brief ({brief_path}): {exc}"

    if receipt.get("docs_brief_sha256") != live_sha:
        return (
            False,
            None,
            f"--docs-brief SHA-256 mismatch against {receipt_path} (file was modified after assemble)",
        )

    batch_count = receipt.get("batch_count")
    verified_batches = receipt.get("verified_batches")
    subagent_ids = receipt.get("subagent_ids")
    finding_ids = receipt.get("finding_ids")

    if (
        type(batch_count) is not int
        or type(verified_batches) is not int
        or batch_count < 1
        or verified_batches != batch_count
    ):
        return False, None, f"invalid batch verification counts in {receipt_path}"
    if (
        not isinstance(subagent_ids, list)
        or len(subagent_ids) != batch_count
        or len({str(s) for s in subagent_ids if isinstance(s, str) and s.strip()}) != batch_count
    ):
        return False, None, f"subagent_ids in {receipt_path} are missing or not distinct"
    if not isinstance(finding_ids, list) or len(finding_ids) < 1:
        return False, None, f"finding_ids in {receipt_path} must be non-empty"

    max_per_batch = receipt.get("max_per_batch")
    if (
        type(max_per_batch) is not int
        or max_per_batch < 1
        or max_per_batch > HARD_MAX_PER_BATCH
    ):
        return (
            False,
            None,
            f"invalid max_per_batch ({max_per_batch!r}) in {receipt_path}; must be 1..{HARD_MAX_PER_BATCH}",
        )

    batch_sizes = receipt.get("batch_sizes")
    if batch_sizes is not None:
        if not isinstance(batch_sizes, list) or len(batch_sizes) != batch_count:
            return False, None, f"invalid batch_sizes in {receipt_path}"
        for sz in batch_sizes:
            if type(sz) is not int or sz < 1 or sz > HARD_MAX_PER_BATCH:
                return (
                    False,
                    None,
                    f"batch size {sz!r} in {receipt_path} exceeds hard cap ({HARD_MAX_PER_BATCH})",
                )

    if receipt.get("retroactive_edit_detected") is True:
        return (
            False,
            None,
            f"retroactive edit detected in {receipt_path} (repository was modified before Docs-First completed)",
        )

    if require_transcript_verified:
        if receipt.get("transcript_verified") is not True:
            return (
                False,
                None,
                f"transcript_verified is not true in {receipt_path}; run assemble with "
                "`--transcript-mode strict` (or pass `--allow-unverified-transcript` outside Antigravity)",
            )
        if receipt.get("url_grounding_verified") is not True:
            return (
                False,
                None,
                f"url_grounding_verified is not true in {receipt_path}; every cited URL must be grounded in subagent tool outputs",
            )

    if require_prev_review and not prev_review_paths:
        return (
            False,
            None,
            "--prev-review-json is required on --round >= 2 to verify receipt provenance and blocker coverage",
        )

    if prev_review_paths:
        for rp in prev_review_paths:
            if not rp.is_file():
                return False, None, f"--prev-review-json file not found: {rp}"
        expected_prev_sha = compute_files_sha256(prev_review_paths)
        if receipt.get("prev_review_sha256") != expected_prev_sha:
            return (
                False,
                None,
                f"prev_review_sha256 mismatch in {receipt_path} (brief was built for a different review report)",
            )
        try:
            expected_blockers = extract_review_findings(prev_review_paths, "blockers")
        except (OSError, json.JSONDecodeError, ValueError) as exc:
            return False, None, f"failed to extract blockers from --prev-review-json: {exc}"
        expected_blocker_ids = {f["id"] for f in expected_blockers}
        covered_ids = {str(fid) for fid in finding_ids}
        missing_blockers = sorted(expected_blocker_ids - covered_ids)
        if missing_blockers:
            return (
                False,
                None,
                f"receipt {receipt_path} omits P0/P1 blocker(s) from --prev-review-json: {missing_blockers}",
            )

    return True, receipt, ""


def _run_git(
    repo_path: Path,
    args: list[str],
    timeout: int = _GIT_TIMEOUT_SECONDS,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args],
        cwd=str(repo_path),
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
    )


def _update_section(hasher: "hashlib._Hash", tag: str, payload: str) -> None:
    encoded_tag = tag.encode("utf-8")
    encoded_payload = payload.encode("utf-8", errors="replace")
    hasher.update(f"{len(encoded_tag)}:".encode("ascii"))
    hasher.update(encoded_tag)
    hasher.update(f":{len(encoded_payload)}:".encode("ascii"))
    hasher.update(encoded_payload)
    hasher.update(b"\n")


def _hash_untracked_file(full_path: Path) -> str:
    if full_path.is_symlink():
        try:
            target = os.readlink(full_path)
            return f"symlink:{target}"
        except OSError as exc:
            return f"symlink-error:{type(exc).__name__}:{exc.errno}"
    if not full_path.exists():
        return "missing"
    if not full_path.is_file():
        return "non-file"
    file_hasher = hashlib.sha256()
    try:
        with full_path.open("rb") as handle:
            while True:
                chunk = handle.read(_HASH_CHUNK_BYTES)
                if not chunk:
                    break
                file_hasher.update(chunk)
    except OSError as exc:
        return f"read-error:{type(exc).__name__}:{exc.errno}"
    return f"file:{file_hasher.hexdigest()}"


def compute_working_tree_fingerprint(repo_path: Path) -> str:
    """Compute a deterministic SHA-256 fingerprint of the repo working tree.

    Covers ``HEAD`` (if present), ``git status --porcelain=v1 -uall``,
    ``git diff HEAD`` (or unstaged + cached diffs when unborn), and the
    contents of all untracked non-ignored files.
    """
    hasher = hashlib.sha256()

    try:
        head_proc = _run_git(repo_path, ["rev-parse", "--verify", "HEAD"])
        has_head = head_proc.returncode == 0
        _update_section(
            hasher,
            "HEAD",
            head_proc.stdout.strip() if has_head else "UNBORN",
        )

        status_proc = _run_git(repo_path, ["status", "--porcelain=v1", "-uall"])
        if status_proc.returncode != 0:
            raise RuntimeError(
                f"git status failed (rc={status_proc.returncode}): "
                f"{status_proc.stderr.strip()}"
            )
        _update_section(hasher, "STATUS", status_proc.stdout)

        if has_head:
            diff_proc = _run_git(repo_path, ["diff", "HEAD"])
            if diff_proc.returncode != 0:
                raise RuntimeError(
                    f"git diff HEAD failed (rc={diff_proc.returncode}): "
                    f"{diff_proc.stderr.strip()}"
                )
            _update_section(hasher, "DIFF_HEAD", diff_proc.stdout)
        else:
            diff_unstaged = _run_git(repo_path, ["diff"])
            if diff_unstaged.returncode != 0:
                raise RuntimeError(
                    f"git diff failed (rc={diff_unstaged.returncode}): "
                    f"{diff_unstaged.stderr.strip()}"
                )
            diff_cached = _run_git(repo_path, ["diff", "--cached"])
            if diff_cached.returncode != 0:
                raise RuntimeError(
                    f"git diff --cached failed (rc={diff_cached.returncode}): "
                    f"{diff_cached.stderr.strip()}"
                )
            _update_section(hasher, "DIFF_UNSTAGED", diff_unstaged.stdout)
            _update_section(hasher, "DIFF_CACHED", diff_cached.stdout)

        untracked_proc = _run_git(
            repo_path, ["ls-files", "--others", "--exclude-standard", "-z"]
        )
        if untracked_proc.returncode != 0:
            raise RuntimeError(
                f"git ls-files failed (rc={untracked_proc.returncode}): "
                f"{untracked_proc.stderr.strip()}"
            )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise RuntimeError(f"git command error while fingerprinting {repo_path}: {exc}") from exc

    untracked_paths = sorted(
        p for p in untracked_proc.stdout.split("\0") if p
    )
    for rel in untracked_paths:
        digest = _hash_untracked_file(repo_path / rel)
        _update_section(hasher, f"UNTRACKED:{rel}", digest)

    return hasher.hexdigest()


def check_trivial_diff(repo_path: Path) -> tuple[bool, str]:
    """Return ``(True, "")`` only for a single tracked text file with <= 2/+/- lines."""
    try:
        untracked_proc = _run_git(
            repo_path, ["ls-files", "--others", "--exclude-standard", "-z"]
        )
        if untracked_proc.returncode != 0:
            return (
                False,
                f"git ls-files failed (rc={untracked_proc.returncode}): "
                f"{untracked_proc.stderr.strip() or 'unknown error'}",
            )
        if any(p for p in untracked_proc.stdout.split("\0") if p):
            return False, "untracked files present"

        head_proc = _run_git(repo_path, ["rev-parse", "--verify", "HEAD"])
        has_head = head_proc.returncode == 0

        diff_cmds = (
            [["diff", "HEAD", "--numstat"]]
            if has_head
            else [["diff", "--numstat"], ["diff", "--cached", "--numstat"]]
        )

        numstat_outputs: list[str] = []
        for args in diff_cmds:
            proc = _run_git(repo_path, args)
            if proc.returncode != 0:
                return (
                    False,
                    f"git {' '.join(args)} failed (rc={proc.returncode}): "
                    f"{proc.stderr.strip() or 'unknown error'}",
                )
            numstat_outputs.append(proc.stdout)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return False, f"git command failed: {exc}"

    changed_files: set[str] = set()
    total_added = 0
    total_deleted = 0

    for output in numstat_outputs:
        for line in output.splitlines():
            if not line:
                continue
            parts = line.split("\t", 2)
            if len(parts) != 3 or not parts[2]:
                return False, f"malformed numstat line: {line!r}"
            added_s, deleted_s, rel_path = parts
            if added_s == "-" or deleted_s == "-":
                return False, f"binary diff entry present: {rel_path}"
            if not (
                added_s.isascii()
                and added_s.isdigit()
                and deleted_s.isascii()
                and deleted_s.isdigit()
            ):
                return False, f"malformed numstat counts: {line!r}"
            changed_files.add(rel_path)
            total_added += int(added_s)
            total_deleted += int(deleted_s)

    if len(changed_files) != 1:
        return False, f"expected exactly 1 changed file, found {len(changed_files)}"
    if total_added > 2 or total_deleted > 2:
        return (
            False,
            f"diff too large (added={total_added}, deleted={total_deleted}; max 2 each)",
        )
    if (total_added + total_deleted) == 0:
        return False, "no changed lines found"
    return True, ""


def validate_remediation_gates(
    round_num: int,
    max_rounds: int,
    human_override: bool,
    docs_brief: str | None,
    trivial_fix_reason: str | None,
    repo_path: Path,
    prev_review_jsons: list[str] | None = None,
    allow_unverified_transcript: bool = False,
) -> tuple[int, str | None, str | None, str]:
    """Validate round-cap and Docs-First remediation gates.

    Returns ``(exit_code, resolved_docs_brief, normalized_trivial_reason, error_message)``.
    ``exit_code == 0`` means all gates passed.
    """
    if round_num < 1 or max_rounds < 1:
        return 2, None, None, "ERROR: --round and --max-rounds must be >= 1."

    if (
        round_num > min(max_rounds, HARD_MAX_ROUNDS)
        or max_rounds > HARD_MAX_ROUNDS
    ) and not human_override:
        return (
            6,
            None,
            None,
            f"ERROR [HUMAN GATE REQUIRED]: round={round_num}, max_rounds={max_rounds} "
            f"exceeds hard cap ({HARD_MAX_ROUNDS}). Escalate to human operator or pass "
            f"--human-override.",
        )

    prev_paths = [Path(p).resolve() for p in (prev_review_jsons or []) if p and p.strip()]
    resolved_brief: str | None = None
    if docs_brief is not None and docs_brief.strip():
        brief_path = Path(docs_brief).resolve()
        if is_path_inside(brief_path, repo_path):
            return (
                7,
                None,
                None,
                "ERROR [DOCS-FIRST GATE]: --docs-brief must live outside the target "
                f"repository (e.g. <SCRATCH>/docs_brief_r<round>.md), got: {brief_path}",
            )
        ok_rcpt, _, rcpt_err = verify_docs_brief_receipt(
            brief_path,
            prev_paths if prev_paths else None,
            require_prev_review=(round_num >= 2),
            require_transcript_verified=(not allow_unverified_transcript),
        )
        if ok_rcpt:
            resolved_brief = str(brief_path)
        elif round_num >= 2:
            return (
                7,
                None,
                None,
                f"ERROR [DOCS-FIRST GATE]: {rcpt_err}",
            )

    normalized_reason = (trivial_fix_reason or "").strip() or None
    if round_num >= 2 and not resolved_brief:
        if not normalized_reason or len(normalized_reason) < _MIN_TRIVIAL_REASON_CHARS:
            return (
                7,
                None,
                None,
                "ERROR [DOCS-FIRST GATE]: --round >= 2 requires --docs-brief + --prev-review-json "
                "(assembled via `docs_first_workflow.py` or `docs_brief_gate.py assemble` with valid "
                f".receipt.json, outside repo) OR --trivial-fix-reason (>= {_MIN_TRIVIAL_REASON_CHARS} "
                "chars) for a <= 2 line fix in 1 file.",
            )
        if not repo_path.is_dir():
            return 2, None, None, f"ERROR: repo directory not found: {repo_path}"
        ok_diff, diff_err = check_trivial_diff(repo_path)
        if not ok_diff:
            return (
                7,
                None,
                None,
                f"ERROR [DOCS-FIRST GATE]: --trivial-fix-reason rejected ({diff_err}).",
            )

    return 0, resolved_brief, normalized_reason, ""


def _is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _matches_json_type(value: Any, expected: str) -> bool:
    if expected == "object":
        return isinstance(value, dict)
    if expected == "array":
        return isinstance(value, list)
    if expected == "string":
        return isinstance(value, str)
    if expected == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if expected == "number":
        return _is_number(value) and math.isfinite(float(value))
    if expected == "boolean":
        return isinstance(value, bool)
    if expected == "null":
        return value is None
    return False


def _json_equal(left: Any, right: Any) -> bool:
    if isinstance(left, bool) or isinstance(right, bool):
        return type(left) is type(right) and left == right
    if _is_number(left) and _is_number(right):
        return left == right
    return type(left) is type(right) and left == right


def _extract_key_name(path: str) -> str | None:
    if not path or path == "$" or path.endswith("]"):
        return None
    if "." not in path:
        return None
    return path.rsplit(".", 1)[-1]


def _validate_node(
    data: Any,
    schema: dict[str, Any],
    path: str,
    key_name: str | None,
    errors: list[str],
) -> None:
    schema_type = schema.get("type")
    if schema_type is not None:
        expected_types = (
            [schema_type] if isinstance(schema_type, str) else list(schema_type)
        )
        if not any(_matches_json_type(data, t) for t in expected_types):
            expected_label = (
                expected_types[0]
                if len(expected_types) == 1
                else f"one of {expected_types}"
            )
            errors.append(
                f"{path}: expected {expected_label}, got {type(data).__name__} ({data!r})"
            )
            return

    if "enum" in schema:
        allowed = schema["enum"]
        if not any(_json_equal(data, opt) for opt in allowed):
            errors.append(f"{path}: value {data!r} is not in enum {allowed!r}")

    if isinstance(data, dict):
        properties = schema.get("properties")
        props_map = properties if isinstance(properties, dict) else {}

        required = schema.get("required")
        if isinstance(required, list):
            for req_key in required:
                if req_key not in data:
                    errors.append(f"{path}: missing required key {req_key!r}")

        if schema.get("additionalProperties") is False:
            for extra_key in data:
                if extra_key not in props_map:
                    errors.append(f"{path}: unexpected additional key {extra_key!r}")

        for prop_key, prop_schema in props_map.items():
            if prop_key in data and isinstance(prop_schema, dict):
                _validate_node(
                    data[prop_key],
                    prop_schema,
                    f"{path}.{prop_key}",
                    prop_key,
                    errors,
                )
        return

    if isinstance(data, list):
        items_schema = schema.get("items")
        if isinstance(items_schema, dict):
            for idx, item in enumerate(data):
                _validate_node(
                    item,
                    items_schema,
                    f"{path}[{idx}]",
                    None,
                    errors,
                )
        return

    if key_name == "confidence" and _is_number(data):
        fval = float(data)
        if not (math.isfinite(fval) and 0.0 <= fval <= 1.0):
            errors.append(
                f"{path}: confidence must be between 0.0 and 1.0, got {data!r}"
            )
    elif key_name in _NON_EMPTY_STRING_KEYS and isinstance(data, str):
        if len(data.strip()) == 0:
            errors.append(f"{path}: must be a non-empty string")


def validate_json_schema(
    data: Any, schema: dict[str, Any], path: str = "$"
) -> list[str]:
    """Recursively validate ``data`` against a strict JSON Schema subset.

    Returns a list of error strings (empty list indicates valid data).
    """
    errors: list[str] = []
    if not isinstance(schema, dict):
        return [f"{path}: schema must be a JSON object"]
    _validate_node(data, schema, path, _extract_key_name(path), errors)
    return errors
