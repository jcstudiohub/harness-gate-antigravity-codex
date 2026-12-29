#!/usr/bin/env python3
"""Deterministic Docs-First planning, transcript auditing, and receipt assembly (Zero LLM).

Subcommands:
  - plan:     Reads 1+ Codex review JSONs, detects recurring spiral files from
              scorecard history, groups findings by file/parent dir into bounded
              batches (<= max-per-batch), and writes manifest.json plus
              batch_k_prompt.md files with the mandatory Critical Auditor prompt.
  - assemble: Audits each batch's brief and (optionally/auto) subagent
              transcript.jsonl structured tool_calls, enforces 100% finding
              coverage, real external docs/search usage, and KEEP_SUGGESTED vs
              REPLACE_WITH_STRUCTURAL verdicts, then emits docs_brief_r<N>.md
              and a SHA-256-bound docs_brief_r<N>.receipt.json.
"""

from __future__ import annotations

import argparse
import collections
import datetime
import hashlib
import json
import os
import re
import sys
import urllib.parse
from pathlib import Path
from typing import Any

_SCRIPT_DIR = str(Path(__file__).resolve().parent)
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)

from gate_common import (  # noqa: E402
    assert_path_outside_repo,
    compute_files_sha256,
    compute_repo_slug,
)

_URL_RE = re.compile(r"https://[^\s\)\]>\"'`]+", re.IGNORECASE)
_PLACEHOLDER_HOSTS = frozenset(
    {
        "example.com",
        "www.example.com",
        "example.org",
        "www.example.org",
        "example.net",
        "localhost",
        "127.0.0.1",
        "placeholder",
        "placeholder.com",
        "your-docs-url.com",
    }
)
_WRITE_OR_EXEC_TOOLS = frozenset(
    {
        "write_file",
        "edit_file",
        "run_command",
        "write_to_file",
        "replace_file_content",
        "multi_replace_file_content",
    }
)
_EXTERNAL_SEARCH_SUBSTRINGS = (
    "search_docs",
    "get_doc",
    "developerknowledge",
)


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _canonical_json_sha256(obj: dict[str, Any]) -> str:
    encoded = json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return _sha256_bytes(encoded)


def _parse_iso_utc(raw: str | None) -> datetime.datetime | None:
    if not raw or not isinstance(raw, str):
        return None
    s = raw.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.datetime.fromisoformat(s)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=datetime.timezone.utc)
    return dt.astimezone(datetime.timezone.utc)


def _extract_findings(review_paths: list[Path], scope: str) -> list[dict[str, Any]]:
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
                conf = float(conf_raw) if isinstance(conf_raw, (int, float)) and not isinstance(conf_raw, bool) else 0.0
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

    # Deduplicate IDs deterministically if multiple review files collided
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


def _detect_spiral_files(history_file: Path, last_n: int = 10) -> list[str]:
    if not history_file.is_file():
        return []
    entries: list[dict[str, Any]] = []
    for line in history_file.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
            if isinstance(obj, dict):
                entries.append(obj)
        except json.JSONDecodeError:
            continue
    recent = entries[-last_n:]
    file_runs: collections.Counter[str] = collections.Counter()
    for entry in recent:
        files = entry.get("blocker_files") or []
        if isinstance(files, list):
            for f in {str(x).replace("\\", "/") for x in files if isinstance(x, str) and x.strip()}:
                file_runs[f] += 1
    return sorted(f for f, cnt in file_runs.items() if cnt >= 2)


def _group_into_batches(findings: list[dict[str, Any]], max_per_batch: int) -> list[list[dict[str, Any]]]:
    by_file: dict[str, list[dict[str, Any]]] = collections.defaultdict(list)
    for item in findings:
        by_file[item["file_path"]].append(item)

    # Sort files by parent directory then file path so related domain files cluster together
    sorted_files = sorted(
        by_file.keys(),
        key=lambda fp: (fp.rsplit("/", 1)[0] if "/" in fp else "", fp),
    )

    batches: list[list[dict[str, Any]]] = []
    current: list[dict[str, Any]] = []
    current_dir: str | None = None

    for fp in sorted_files:
        fdir = fp.rsplit("/", 1)[0] if "/" in fp else ""
        items = by_file[fp]
        # Split oversized single-file lists into chunks <= max_per_batch
        chunks = [items[i : i + max_per_batch] for i in range(0, len(items), max_per_batch)]
        for chunk in chunks:
            if current and (
                len(current) + len(chunk) > max_per_batch
                or (current_dir is not None and fdir != current_dir and len(current) >= max(1, max_per_batch // 2))
            ):
                batches.append(current)
                current = []
            current.extend(chunk)
            current_dir = fdir
            if len(current) >= max_per_batch:
                batches.append(current)
                current = []
                current_dir = None

    if current:
        batches.append(current)
    return batches


def _render_batch_prompt(
    batch_id: int,
    total_batches: int,
    repo: Path,
    round_num: int,
    findings: list[dict[str, Any]],
    spiral_files: set[str],
) -> str:
    batch_files = sorted({f["file_path"] for f in findings})
    batch_spirals = [fp for fp in batch_files if fp in spiral_files]

    lines = [
        f"# Docs-First Critical Audit Prompt — Batch {batch_id}/{total_batches} (Round {round_num})",
        "",
        "## Mandatory Identity & Mandate (Read-Only Research Subagent — Helium High)",
        "You are a **Critical Technical Solution Auditor** — NOT a code summarizer and NOT a rubber-stamp for the external reviewer's suggestions.",
        f"Target repository (read-only): `{repo}`",
        "",
        "### Obligations for EVERY Finding Below",
        "1. **Inspect real code & installed versions** in the repository using read-only file reads.",
        "2. **Consult official primary documentation** for every impacted library, SDK, CLI, or API (via `search_web` or official docs MCP such as `gemini_search_docs` / `developerknowledge_*`). Mark `N/A (pure internal contract)` ONLY when the issue involves zero external library/API.",
        "3. **Research current production best practices** on the web/official docs (at least 1 real external search/doc tool call is REQUIRED for this batch; NEVER invent URLs from memory or use placeholders like `example.com`).",
        "4. **Critically judge the reviewer's suggested fix** against official docs and best practices, issuing an explicit verdict:",
        "   - `KEEP_SUGGESTED` — confirmed by official docs and best practices as the best root-cause fix; OR",
        "   - `REPLACE_WITH_STRUCTURAL` — the reviewer's suggestion is a local patch/suboptimal; specify the superior structural fix backed by sources.",
        "",
        "### Hard Prohibitions",
        "- NEVER edit, write, or execute commands that modify files.",
        "- NEVER skip external documentation/web search.",
        "- NEVER omit any finding ID listed below.",
        "- NEVER approve stacking ad-hoc exceptions without evaluating the underlying rule.",
    ]

    if batch_spirals:
        lines.extend(
            [
                "",
                "## [SPIRAL ALERT] Recurring Blocker Files Detected",
                f"The following file(s) returned with P0/P1 blockers across multiple runs: `{', '.join(batch_spirals)}`.",
                "For every finding in a `[SPIRAL ALERT]` file, you MUST perform external architecture/best-practices research (`N/A` is FORBIDDEN in `Best practices:`) and explicitly evaluate whether a structural redesign (`REPLACE_WITH_STRUCTURAL`) is required instead of another local patch.",
            ]
        )

    lines.extend(["", "## Findings Assigned to This Batch", ""])
    for item in findings:
        spiral_tag = " **[SPIRAL ALERT]**" if item["file_path"] in spiral_files else ""
        lines.extend(
            [
                f"### `{item['id']}` ({item['severity']}){spiral_tag}",
                f"- **File:** `{item['file_path']}` (`{item['line_range']}`)",
                f"- **Summary:** {item['summary']}",
                f"- **Reviewer evidence:** {item['evidence']}",
                f"- **Reviewer suggested fix:** {item['suggested_fix']}",
                "",
            ]
        )

    lines.extend(
        [
            "## Required Output Format (EXACT — parsed mechanically by `docs_brief_gate.py assemble`)",
            "Return one `## Finding: <ID>` section for EVERY finding above using these exact field labels:",
            "",
            "```markdown",
            "## Finding: <ID>",
            "- File: `<file_path>` (`<line_range>`)",
            "- Suggested fix evaluated: <concise technical evaluation of reviewer suggestion, >= 10 chars>",
            "- Official docs: <https://real-primary-doc-url OR N/A (pure internal contract)>",
            "- Best practices: <https://real-reference-url OR N/A (pure internal contract — FORBIDDEN on [SPIRAL ALERT] or external API)>",
            "- Verdict: KEEP_SUGGESTED | REPLACE_WITH_STRUCTURAL — <root-cause justification >= 20 chars>",
            "```",
        ]
    )
    return "\n".join(lines) + "\n"


def cmd_plan(args: argparse.Namespace) -> int:
    repo = Path(args.repo).resolve()
    if not repo.is_dir():
        print(f"ERROR: repo directory not found: {repo}", file=sys.stderr)
        return 2

    out_dir = Path(args.out_dir).resolve()
    try:
        assert_path_outside_repo(out_dir, repo, "--out-dir")
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    if args.max_per_batch < 1:
        print("ERROR: --max-per-batch must be >= 1.", file=sys.stderr)
        return 2

    review_paths = [Path(p).resolve() for p in args.prev_review_json]
    for rp in review_paths:
        if not rp.is_file():
            print(f"ERROR: review JSON not found: {rp}", file=sys.stderr)
            return 2

    try:
        findings = _extract_findings(review_paths, args.scope)
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        print(f"ERROR: failed to parse review JSON: {exc}", file=sys.stderr)
        return 2

    if not findings:
        print(
            f"ERROR: no findings matched scope={args.scope!r} in provided review JSON(s).",
            file=sys.stderr,
        )
        return 2

    skill_root = Path(__file__).resolve().parent.parent
    history_dir = Path(args.history_dir).resolve() if args.history_dir else (skill_root / "history")
    slug = compute_repo_slug(repo)
    spiral_files = _detect_spiral_files(history_dir / f"{slug}.jsonl", last_n=10)
    spiral_set = set(spiral_files)

    batches_raw = _group_into_batches(findings, args.max_per_batch)
    out_dir.mkdir(parents=True, exist_ok=True)

    batch_entries: list[dict[str, Any]] = []
    prompt_files: list[str] = []
    for idx, batch_findings in enumerate(batches_raw, start=1):
        prompt_path = out_dir / f"batch_{idx}_prompt.md"
        prompt_text = _render_batch_prompt(
            batch_id=idx,
            total_batches=len(batches_raw),
            repo=repo,
            round_num=args.round,
            findings=batch_findings,
            spiral_files=spiral_set,
        )
        prompt_path.write_text(prompt_text, encoding="utf-8")
        prompt_files.append(str(prompt_path))
        b_files = sorted({f["file_path"] for f in batch_findings})
        batch_entries.append(
            {
                "batch_id": idx,
                "prompt_file": str(prompt_path),
                "files": b_files,
                "finding_ids": [f["id"] for f in batch_findings],
                "spiral_files": [fp for fp in b_files if fp in spiral_set],
                "findings": batch_findings,
            }
        )

    manifest_core = {
        "version": "1.1",
        "created_at_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "repo": str(repo),
        "repo_slug": slug,
        "round": args.round,
        "scope": args.scope,
        "max_per_batch": args.max_per_batch,
        "prev_review_files": [str(rp) for rp in review_paths],
        "prev_review_sha256": compute_files_sha256(review_paths),
        "spiral_files": spiral_files,
        "batches": batch_entries,
    }
    manifest = dict(manifest_core)
    manifest["manifest_sha256"] = _canonical_json_sha256(manifest_core)

    manifest_path = out_dir / "manifest.json"
    manifest_path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")

    summary = {
        "status": "ok",
        "batch_count": len(batch_entries),
        "total_findings": len(findings),
        "spiral_files": spiral_files,
        "manifest_path": str(manifest_path),
        "manifest_sha256": manifest["manifest_sha256"],
        "prev_review_sha256": manifest["prev_review_sha256"],
        "prompt_files": prompt_files,
    }
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0


def _strip_file_uri(raw: str) -> Path:
    s = raw.strip()
    if s.lower().startswith("file:///"):
        parsed = urllib.parse.urlparse(s)
        unquoted = urllib.parse.unquote(parsed.path)
        if os.name == "nt" and unquoted.startswith("/") and len(unquoted) >= 3 and unquoted[2] == ":":
            unquoted = unquoted[1:]
        return Path(unquoted).resolve()
    return Path(s).resolve()


def _discover_transcript(subagent_id: str, explicit_path: str | None) -> Path | None:
    if explicit_path:
        p = _strip_file_uri(explicit_path)
        return p if p.is_file() else None
    home = Path.home()
    for product in ("antigravity", "antigravity-cli", "antigravity-ide"):
        candidate = home / ".gemini" / product / "brain" / subagent_id / ".system_generated" / "logs" / "transcript.jsonl"
        if candidate.is_file():
            return candidate.resolve()
    return None


def _is_external_search_tool_call(tc: dict[str, Any]) -> bool:
    name = str(tc.get("name") or "").strip().lower()
    if not name:
        return False
    if name == "search_web":
        return True
    if any(sub in name for sub in _EXTERNAL_SEARCH_SUBSTRINGS):
        return True
    if name == "call_mcp_tool":
        args = tc.get("args")
        if isinstance(args, dict):
            tool_name = str(args.get("ToolName") or args.get("tool_name") or "").lower()
            if any(sub in tool_name for sub in _EXTERNAL_SEARCH_SUBSTRINGS):
                return True
    return False


def _audit_transcript(
    transcript_path: Path,
    manifest_created_at: datetime.datetime,
    min_external_searches: int,
) -> tuple[bool, int, str]:
    external_searches = 0
    write_calls: list[str] = []
    latest_ts: datetime.datetime | None = None
    any_fresh_ts = False
    cutoff = manifest_created_at - datetime.timedelta(seconds=5)

    try:
        lines = transcript_path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError as exc:
        return False, 0, f"could not read transcript {transcript_path}: {exc}"

    for line in lines:
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(obj, dict):
            continue
        ts = _parse_iso_utc(obj.get("created_at"))
        if ts is not None:
            if latest_ts is None or ts > latest_ts:
                latest_ts = ts
            if ts >= cutoff:
                any_fresh_ts = True
        tool_calls = obj.get("tool_calls")
        if not isinstance(tool_calls, list):
            continue
        for tc in tool_calls:
            if not isinstance(tc, dict):
                continue
            tname = str(tc.get("name") or "").strip()
            if tname.lower() in _WRITE_OR_EXEC_TOOLS:
                write_calls.append(tname)
            if _is_external_search_tool_call(tc):
                external_searches += 1

    if latest_ts is None or not any_fresh_ts:
        return (
            False,
            external_searches,
            f"transcript {transcript_path} is stale (latest={latest_ts}, manifest={manifest_created_at})",
        )
    if write_calls:
        return (
            False,
            external_searches,
            f"read-only research transcript executed forbidden write/exec tool(s): {sorted(set(write_calls))}",
        )
    if external_searches < min_external_searches:
        return (
            False,
            external_searches,
            f"insufficient external search/docs tool calls in {transcript_path} "
            f"(found {external_searches}, required >= {min_external_searches})",
        )
    return True, external_searches, ""


def _extract_valid_urls(text: str) -> list[str]:
    valid: list[str] = []
    for raw_url in _URL_RE.findall(text):
        cleaned = raw_url.rstrip(".,;:)")
        parsed = urllib.parse.urlparse(cleaned)
        host = (parsed.hostname or "").lower()
        if not host or host in _PLACEHOLDER_HOSTS or "example.com" in host or "placeholder" in host:
            continue
        if "." not in host:
            continue
        valid.append(cleaned)
    return valid


def _is_valid_na_internal(text: str) -> bool:
    return bool(re.match(r"^\s*N/A\s*\(\s*pure\b", text, re.IGNORECASE))


def _parse_finding_cards(md_text: str) -> dict[str, dict[str, str]]:
    cards: dict[str, dict[str, str]] = {}
    current_id: str | None = None
    buf: list[str] = []

    def flush() -> None:
        if current_id is None:
            return
        body = "\n".join(buf)
        fields: dict[str, str] = {"_raw": body}
        for label in ("Suggested fix evaluated", "Official docs", "Best practices", "Verdict"):
            m = re.search(rf"(?im)^\s*(?:-\s*)?(?:\*\*)?{re.escape(label)}(?:\*\*)?\s*:\s*(.+)$", body)
            if m:
                fields[label] = m.group(1).strip()
        cards[current_id] = fields

    for line in md_text.splitlines():
        m = re.match(r"^\s*##\s+Finding:\s*`?([A-Za-z0-9_.-]+)`?\s*$", line)
        if m:
            flush()
            current_id = m.group(1).strip()
            buf = []
        elif current_id is not None:
            buf.append(line)
    flush()
    return cards


def _validate_batch_brief(
    batch_entry: dict[str, Any],
    brief_text: str,
) -> tuple[bool, str]:
    cards = _parse_finding_cards(brief_text)
    expected_ids = batch_entry["finding_ids"]
    spiral_set = set(batch_entry.get("spiral_files") or [])
    findings_by_id = {f["id"]: f for f in batch_entry.get("findings") or []}

    batch_has_real_url = False
    for fid in expected_ids:
        if fid not in cards:
            return False, f"batch {batch_entry['batch_id']}: missing '## Finding: {fid}' section"
        card = cards[fid]
        fmeta = findings_by_id.get(fid, {})
        is_spiral = fmeta.get("file_path", "") in spiral_set

        sfe = card.get("Suggested fix evaluated", "")
        if len(sfe.strip()) < 10:
            return False, f"finding {fid}: 'Suggested fix evaluated:' missing or < 10 chars"

        off_docs = card.get("Official docs", "")
        off_urls = _extract_valid_urls(off_docs)
        if off_urls:
            batch_has_real_url = True
        elif not _is_valid_na_internal(off_docs):
            return (
                False,
                f"finding {fid}: 'Official docs:' must contain a real https:// URL or 'N/A (pure ...)', got {off_docs!r}",
            )

        bp = card.get("Best practices", "")
        bp_urls = _extract_valid_urls(bp)
        if bp_urls:
            batch_has_real_url = True
        else:
            if is_spiral or not _is_valid_na_internal(bp):
                reason = "FORBIDDEN on [SPIRAL ALERT] file" if is_spiral else "must be a real https:// URL or 'N/A (pure ...)'"
                return False, f"finding {fid}: 'Best practices:' invalid ({reason}), got {bp!r}"

        verdict_val = card.get("Verdict", "")
        m_v = re.match(r"^\s*(KEEP_SUGGESTED|REPLACE_WITH_STRUCTURAL)\b(.*)$", verdict_val)
        if not m_v:
            return (
                False,
                f"finding {fid}: 'Verdict:' must start with KEEP_SUGGESTED or REPLACE_WITH_STRUCTURAL, got {verdict_val!r}",
            )
        justification = re.sub(r"^[\s\-—:|]+", "", m_v.group(2)).strip()
        if len(justification) < 20:
            return (
                False,
                f"finding {fid}: 'Verdict:' justification too short (< 20 chars): {justification!r}",
            )

    if not batch_has_real_url:
        return (
            False,
            f"batch {batch_entry['batch_id']}: requires at least 1 real non-placeholder https:// URL in Official docs or Best practices",
        )
    return True, ""


def cmd_assemble(args: argparse.Namespace) -> int:
    repo = Path(args.repo).resolve()
    if not repo.is_dir():
        print(f"ERROR: repo directory not found: {repo}", file=sys.stderr)
        return 2

    out_path = Path(args.out).resolve()
    try:
        assert_path_outside_repo(out_path, repo, "--out")
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    manifest_path = Path(args.manifest).resolve()
    if not manifest_path.is_file():
        print(f"ERROR [DOCS-FIRST GATE]: manifest not found: {manifest_path}", file=sys.stderr)
        return 7

    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"ERROR [DOCS-FIRST GATE]: invalid manifest JSON: {exc}", file=sys.stderr)
        return 7

    recorded_sha = manifest.get("manifest_sha256")
    core = {k: v for k, v in manifest.items() if k != "manifest_sha256"}
    if not recorded_sha or recorded_sha != _canonical_json_sha256(core):
        print("ERROR [DOCS-FIRST GATE]: manifest_sha256 integrity check failed.", file=sys.stderr)
        return 7

    manifest_created_at = _parse_iso_utc(manifest.get("created_at_utc"))
    if manifest_created_at is None:
        print("ERROR [DOCS-FIRST GATE]: manifest missing valid created_at_utc.", file=sys.stderr)
        return 7

    expected_batches = {int(b["batch_id"]): b for b in manifest.get("batches") or []}
    if not expected_batches:
        print("ERROR [DOCS-FIRST GATE]: manifest has no batches.", file=sys.stderr)
        return 7

    parsed_specs: dict[int, tuple[str, Path, str | None]] = {}
    seen_subagents: set[str] = set()

    for raw_spec in args.batch:
        parts = raw_spec.split("|")
        if len(parts) not in (3, 4):
            print(
                f"ERROR [DOCS-FIRST GATE]: invalid --batch format (expected 'batch_id|subagent_id|brief_md[|transcript_path]'): {raw_spec!r}",
                file=sys.stderr,
            )
            return 7
        try:
            bid = int(parts[0].strip())
        except ValueError:
            print(f"ERROR [DOCS-FIRST GATE]: invalid batch_id in --batch: {raw_spec!r}", file=sys.stderr)
            return 7
        sub_id = parts[1].strip()
        brief_p = Path(parts[2].strip()).resolve()
        transcript_arg = parts[3].strip() if len(parts) == 4 and parts[3].strip() else None

        if not sub_id:
            print(f"ERROR [DOCS-FIRST GATE]: empty subagent_id for batch {bid}.", file=sys.stderr)
            return 7
        if bid in parsed_specs:
            print(f"ERROR [DOCS-FIRST GATE]: duplicate batch_id {bid}.", file=sys.stderr)
            return 7
        if sub_id in seen_subagents:
            print(
                f"ERROR [DOCS-FIRST GATE]: duplicate subagent_id {sub_id!r} across batches (each batch requires a distinct research subagent).",
                file=sys.stderr,
            )
            return 7
        try:
            assert_path_outside_repo(brief_p, repo, f"batch {bid} brief")
        except ValueError as exc:
            print(f"ERROR [DOCS-FIRST GATE]: {exc}", file=sys.stderr)
            return 7
        if not brief_p.is_file():
            print(f"ERROR [DOCS-FIRST GATE]: batch {bid} brief file not found: {brief_p}", file=sys.stderr)
            return 7

        seen_subagents.add(sub_id)
        parsed_specs[bid] = (sub_id, brief_p, transcript_arg)

    if set(parsed_specs.keys()) != set(expected_batches.keys()):
        missing = sorted(set(expected_batches.keys()) - set(parsed_specs.keys()))
        extra = sorted(set(parsed_specs.keys()) - set(expected_batches.keys()))
        print(
            f"ERROR [DOCS-FIRST GATE]: batch coverage mismatch (missing={missing}, extra={extra}).",
            file=sys.stderr,
        )
        return 7

    assembled_sections: list[str] = [
        f"# Docs-First Research Brief — Round {manifest.get('round')} ({manifest.get('scope')})",
        "",
        f"- **Repository:** `{manifest.get('repo')}`",
        f"- **Manifest SHA-256:** `{recorded_sha}`",
        f"- **Previous Review SHA-256:** `{manifest.get('prev_review_sha256')}`",
        f"- **Batches Verified:** `{len(expected_batches)}`",
        "",
    ]

    transcript_verified_all = args.transcript_mode != "off"
    external_search_total = 0
    subagent_ids_ordered: list[str] = []
    all_finding_ids: list[str] = []

    for bid in sorted(expected_batches.keys()):
        b_entry = expected_batches[bid]
        sub_id, brief_p, transcript_arg = parsed_specs[bid]
        subagent_ids_ordered.append(sub_id)
        all_finding_ids.extend(b_entry["finding_ids"])

        brief_text = brief_p.read_text(encoding="utf-8", errors="replace").strip()
        ok_brief, brief_err = _validate_batch_brief(b_entry, brief_text)
        if not ok_brief:
            print(f"ERROR [DOCS-FIRST GATE]: {brief_err}", file=sys.stderr)
            return 7

        if args.transcript_mode != "off":
            tpath = _discover_transcript(sub_id, transcript_arg)
            if tpath is None:
                if args.transcript_mode == "strict":
                    print(
                        f"ERROR [DOCS-FIRST GATE]: transcript.jsonl not found for batch {bid} subagent {sub_id!r} (transcript-mode=strict).",
                        file=sys.stderr,
                    )
                    return 7
                transcript_verified_all = False
            else:
                min_searches = max(1, len(b_entry.get("spiral_files") or []))
                ok_tr, searches, tr_err = _audit_transcript(tpath, manifest_created_at, min_searches)
                if not ok_tr:
                    print(f"ERROR [DOCS-FIRST GATE]: batch {bid} transcript audit failed: {tr_err}", file=sys.stderr)
                    return 7
                external_search_total += searches

        assembled_sections.extend(
            [
                f"---",
                f"<!-- Batch {bid} | subagent={sub_id} | files={', '.join(b_entry['files'])} -->",
                brief_text,
                "",
            ]
        )

    final_md = "\n".join(assembled_sections).strip() + "\n"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(final_md, encoding="utf-8")
    brief_sha256 = _sha256_bytes(out_path.read_bytes())

    receipt = {
        "version": "1.1",
        "assembled_at_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "repo": str(repo),
        "round": manifest.get("round"),
        "scope": manifest.get("scope"),
        "docs_brief_path": str(out_path),
        "docs_brief_sha256": brief_sha256,
        "manifest_sha256": recorded_sha,
        "prev_review_sha256": manifest.get("prev_review_sha256"),
        "batch_count": len(expected_batches),
        "verified_batches": len(expected_batches),
        "finding_ids": all_finding_ids,
        "subagent_ids": subagent_ids_ordered,
        "transcript_mode": args.transcript_mode,
        "transcript_verified": transcript_verified_all,
        "external_search_calls_total": external_search_total,
        "spiral_files": manifest.get("spiral_files") or [],
    }
    receipt_path = out_path.with_suffix(".receipt.json")
    receipt_path.write_text(json.dumps(receipt, ensure_ascii=False, indent=2), encoding="utf-8")

    summary = {
        "status": "ok",
        "docs_brief_path": str(out_path),
        "receipt_path": str(receipt_path),
        "docs_brief_sha256": brief_sha256,
        "verified_batches": len(expected_batches),
        "finding_count": len(all_finding_ids),
        "transcript_verified": transcript_verified_all,
        "external_search_calls_total": external_search_total,
    }
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Deterministic Docs-First planner & assembler for harness-gate.")
    sub = parser.add_subparsers(dest="command", required=True)

    p_plan = sub.add_parser("plan", help="Split previous review findings into bounded Docs-First batches.")
    p_plan.add_argument("--repo", required=True)
    p_plan.add_argument("--prev-review-json", action="append", required=True)
    p_plan.add_argument("--scope", choices=["blockers", "p2", "all"], default="all")
    p_plan.add_argument("--max-per-batch", type=int, default=4)
    p_plan.add_argument("--round", type=int, default=1)
    p_plan.add_argument("--out-dir", required=True)
    p_plan.add_argument("--history-dir", default=None)

    p_asm = sub.add_parser("assemble", help="Audit batch briefs + transcripts and emit SHA-256 receipt.")
    p_asm.add_argument("--repo", required=True)
    p_asm.add_argument("--manifest", required=True)
    p_asm.add_argument(
        "--batch",
        action="append",
        required=True,
        help="Format: 'batch_id|subagent_id|brief_md_path[|transcript_path]'",
    )
    p_asm.add_argument("--out", required=True)
    p_asm.add_argument("--transcript-mode", choices=["auto", "strict", "off"], default="auto")

    return parser.parse_args()


def main() -> int:
    args = parse_args()
    if args.command == "plan":
        return cmd_plan(args)
    if args.command == "assemble":
        return cmd_assemble(args)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
