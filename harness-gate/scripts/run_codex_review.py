#!/usr/bin/env python3
"""Hardened non-interactive Codex CLI runner for harness-gate.

Enforces read-only sandbox, ephemeral execution, strict JSON Schema output,
UTF-8 prompt piping with explicit EOF (avoiding Windows PowerShell 5.1 stdin
hangs, mojibake, and NativeCommandError stderr crashes).
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

_SCRIPTS_DIR = str(Path(__file__).resolve().parent)
if _SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, _SCRIPTS_DIR)

from gate_common import (  # noqa: E402
    assert_path_outside_repo,
    validate_json_schema,
    validate_remediation_gates,
)


def resolve_codex_binary() -> str:
    """Resolve codex executable on PATH (preferring .exe or .cmd over .ps1 on Windows)."""
    candidates = ("codex.exe", "codex.cmd", "codex") if os.name == "nt" else ("codex",)
    for name in candidates:
        found = shutil.which(name)
        if found:
            return found
    raise FileNotFoundError(
        "Codex CLI not found in PATH. Install with `npm install -g @openai/codex` "
        "and authenticate with `codex login`."
    )


def preflight_login(codex_bin: str) -> None:
    """Verify Codex CLI authentication before invoking exec."""
    proc = subprocess.run(
        [codex_bin, "login", "status"],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
    )
    combined = f"{proc.stdout}\n{proc.stderr}".strip()
    if proc.returncode != 0 or "logged in" not in combined.lower():
        tail = combined[-1000:] if combined else "(empty output)"
        raise RuntimeError(
            f"Codex CLI login preflight failed (rc={proc.returncode}): {tail}"
        )


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Run Codex CLI in strict read-only, ephemeral, schema-enforced mode."
    )
    parser.add_argument("--repo", required=True, help="Target repository directory.")
    parser.add_argument(
        "--model",
        default="gpt-6.2-sol",
        help="Codex model slug (e.g., gpt-6.2-sol, gpt-6.3-astra, gpt-6-luna).",
    )
    parser.add_argument(
        "--effort",
        default="high",
        help="Reasoning effort (low, medium, high, xhigh).",
    )
    parser.add_argument(
        "--schema",
        required=True,
        help="Path to JSON Schema file for --output-schema.",
    )
    parser.add_argument(
        "--prompt-file",
        required=True,
        help="Path to UTF-8 text file containing the review prompt.",
    )
    parser.add_argument(
        "--out",
        required=True,
        help="Destination path for Codex final structured JSON (-o).",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=600,
        help="Subprocess timeout in seconds (default: 600).",
    )
    parser.add_argument(
        "--max-doc-bytes",
        type=int,
        default=None,
        help="Optional override for project_doc_max_bytes via deprecated -c (default: None; omitted).",
    )
    parser.add_argument(
        "--skip-preflight",
        action="store_true",
        help="Skip `codex login status` check (use for subsequent calls in a batch).",
    )
    parser.add_argument(
        "--round",
        type=int,
        default=1,
        help="Review/remediation round number (default: 1).",
    )
    parser.add_argument(
        "--max-rounds",
        type=int,
        default=2,
        help="Maximum allowed review rounds before requiring human gate (default: 2).",
    )
    parser.add_argument(
        "--docs-brief",
        default=None,
        help="Path to <SCRATCH>/docs_brief_r<round>.md assembled via docs_brief_gate.py (required when --round >= 2 unless --trivial-fix-reason is set).",
    )
    parser.add_argument(
        "--prev-review-json",
        action="append",
        default=[],
        help="Previous round review JSON path(s) to verify against the Docs-First receipt SHA-256 (required on --round >= 2).",
    )
    parser.add_argument(
        "--allow-unverified-transcript",
        action="store_true",
        help="Portability escape hatch for non-Antigravity runners without local transcript.jsonl.",
    )
    parser.add_argument(
        "--trivial-fix-reason",
        default=None,
        help="Explicit justification for skipping --docs-brief on a 1-2 line trivial typo/syntax fix with no external API.",
    )
    parser.add_argument(
        "--human-override",
        action="store_true",
        help="Explicit human approval to run beyond --max-rounds.",
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()

    repo_path = Path(args.repo).resolve()
    gate_rc, resolved_brief, trivial_reason, gate_err = validate_remediation_gates(
        args.round,
        args.max_rounds,
        bool(args.human_override),
        args.docs_brief,
        args.trivial_fix_reason,
        repo_path,
        prev_review_jsons=args.prev_review_json or None,
        allow_unverified_transcript=bool(args.allow_unverified_transcript),
    )
    if gate_rc != 0:
        if gate_err:
            print(gate_err, file=sys.stderr)
        return gate_rc

    schema_path = Path(args.schema).resolve()
    prompt_path = Path(args.prompt_file).resolve()
    out_path = Path(args.out).resolve()

    if not repo_path.is_dir():
        print(f"ERROR: repo directory not found: {repo_path}", file=sys.stderr)
        return 2
    try:
        assert_path_outside_repo(out_path, repo_path, "--out")
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    if not schema_path.is_file():
        print(f"ERROR: schema file not found: {schema_path}", file=sys.stderr)
        return 2
    try:
        schema_dict = json.loads(schema_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"ERROR: invalid schema JSON ({schema_path}): {exc}", file=sys.stderr)
        return 2
    if not isinstance(schema_dict, dict):
        print(
            f"ERROR: schema file must contain a JSON object ({schema_path}).",
            file=sys.stderr,
        )
        return 2
    if not prompt_path.is_file():
        print(f"ERROR: prompt file not found: {prompt_path}", file=sys.stderr)
        return 2

    try:
        codex_bin = resolve_codex_binary()
    except FileNotFoundError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    if not args.skip_preflight:
        try:
            preflight_login(codex_bin)
        except Exception as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 3

    prompt_text = prompt_path.read_text(encoding="utf-8")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    if out_path.exists():
        out_path.unlink()

    cmd = [
        codex_bin,
        "exec",
        "-C",
        str(repo_path),
        "-m",
        args.model,
        "--effort",
        args.effort,
        "-s",
        "read-only",
        "--ephemeral",
        "--no-read-memories",
        "--color",
        "never",
        "--output-schema",
        str(schema_path),
        "-o",
        str(out_path),
    ]
    if args.max_doc_bytes is not None:
        cmd.extend(["-c", f"project_doc_max_bytes={args.max_doc_bytes}"])
    cmd.append("-")

    started = time.monotonic()
    try:
        proc = subprocess.run(
            cmd,
            input=prompt_text,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=args.timeout,
        )
    except subprocess.TimeoutExpired:
        print(
            f"ERROR: Codex CLI timed out after {args.timeout}s "
            f"(model={args.model}, effort={args.effort}).",
            file=sys.stderr,
        )
        return 124

    elapsed = round(time.monotonic() - started, 2)

    if proc.returncode != 0:
        err_tail = (proc.stderr or proc.stdout or "").strip()[-4000:]
        print(
            f"ERROR: Codex CLI exited with code {proc.returncode} after {elapsed}s.\n"
            f"--- stderr/stdout tail ---\n{err_tail}",
            file=sys.stderr,
        )
        return proc.returncode

    if not out_path.is_file() or out_path.stat().st_size == 0:
        err_tail = (proc.stderr or proc.stdout or "").strip()[-2000:]
        print(
            f"ERROR: Codex CLI succeeded (rc=0) but output file is missing/empty: {out_path}\n"
            f"--- stderr/stdout tail ---\n{err_tail}",
            file=sys.stderr,
        )
        return 4

    try:
        parsed = json.loads(out_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        print(
            f"ERROR: Output file is not valid JSON ({out_path}): {exc}",
            file=sys.stderr,
        )
        return 5

    schema_errors = validate_json_schema(parsed, schema_dict)
    if schema_errors:
        max_shown = 20
        shown = schema_errors[:max_shown]
        details = "\n".join(f"  - {err}" for err in shown)
        if len(schema_errors) > max_shown:
            details += f"\n  ... and {len(schema_errors) - max_shown} more error(s)"
        details = details[:4000]
        print(
            f"ERROR: Output JSON failed schema validation ({out_path}):\n{details}",
            file=sys.stderr,
        )
        return 5

    meta = {
        "status": "ok",
        "codex_bin": codex_bin,
        "model": args.model,
        "effort": args.effort,
        "round": args.round,
        "max_rounds": args.max_rounds,
        "docs_brief": resolved_brief,
        "docs_brief_receipt_verified": bool(resolved_brief),
        "trivial_fix_reason": trivial_reason,
        "human_override": bool(args.human_override),
        "elapsed_sec": elapsed,
        "out_path": str(out_path),
        "top_level_keys": sorted(parsed.keys()) if isinstance(parsed, dict) else [],
    }
    print(json.dumps(meta, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
