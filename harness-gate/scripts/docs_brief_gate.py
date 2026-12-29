#!/usr/bin/env python3
"""Deterministic Docs-First planning, transcript grounding, lock control, and receipt assembly (Zero LLM).

Subcommands:
  - plan:           Reads 1+ Codex review JSONs, enforces HARD_MAX_PER_BATCH (<= 4),
                    blocks --scope p2 when P0/P1 blockers exist, detects recurring spiral
                    files from scorecard history, groups findings by file/parent dir, and
                    writes manifest.json + batch_k_prompt.md with the Critical Auditor mandate.
  - assemble:       Audits each batch brief and subagent transcript_full.jsonl/transcript.jsonl
                    structured tool_calls + real tool outputs (Tool-Output URL Grounding),
                    enforces >= 1 external search per distinct file, 100% finding coverage,
                    grounded URLs, evidence_quote + rejected_alternatives + verdicts, and
                    anti-retroactive working-tree baseline integrity; emits docs_brief_r<N>.md,
                    docs_brief_r<N>.receipt.json, and unlocks the repo remediation lock.
  - unlock-trivial: Explicitly unlocks a repo lock for a trivial <= 2 line / 1 file typo fix.
  - unlock-human:   Explicitly unlocks a repo lock under human operator instruction.
  - lock-status:    Prints the current remediation lock JSON for a repo.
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
    HARD_MAX_PER_BATCH,
    LOCK_STATE_HUMAN,
    LOCK_STATE_LOCKED,
    LOCK_STATE_TRIVIAL,
    LOCK_STATE_VERIFIED,
    assert_path_outside_repo,
    compute_files_sha256,
    compute_repo_slug,
    compute_working_tree_fingerprint,
    extract_review_findings,
    read_repo_lock,
    write_repo_lock,
)

_URL_RE = re.compile(r"https://[^\s\)\]>\"'`]+", re.IGNORECASE)
_MD_SOURCE_LINK_RE = re.compile(r"\[([a-z0-9.-]+\.[a-z]{2,})\]\((https://[^)\s]+)\)", re.IGNORECASE)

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
_REDIRECT_HOSTS_EXCLUDED_FROM_DOMAIN_WILDCARD = frozenset(
    {
        "vertexaisearch.cloud.google.com",
    }
)
_PUBLIC_TWO_LABEL_SUFFIXES = frozenset(
    {
        "co.uk",
        "com.br",
        "com.au",
        "co.jp",
        "org.uk",
        "gov.uk",
        "net.br",
        "org.br",
        "gov.br",
    }
)
_WRITE_TOOLS = frozenset(
    {
        "write_file",
        "edit_file",
        "write_to_file",
        "replace_file_content",
        "multi_replace_file_content",
    }
)
_MUTATING_CMD_PATTERNS = (
    re.compile(r"(?<![0-9&])>>?\s*[^\s&|]+"),
    re.compile(r"\b(?:Out-File|Set-Content|Add-Content|New-Item|Remove-Item|Move-Item|Copy-Item)\b", re.IGNORECASE),
    re.compile(r"\b(?:sed|perl)\s+-i\b", re.IGNORECASE),
    re.compile(r"\bopen\s*\([^)]*['\"][wax+]", re.IGNORECASE),
    re.compile(r"\.(?:write_text|write_bytes|writeFileSync|writeFile)\s*\(", re.IGNORECASE),
    re.compile(r"\bgit\s+(?:apply|checkout\s+--|restore|reset\s+--hard|clean\s+-f)\b", re.IGNORECASE),
    re.compile(r"\bpatch\s+-p", re.IGNORECASE),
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


def _normalize_host(host: str) -> str:
    h = host.strip().lower().rstrip(".")
    if h.startswith("www."):
        h = h[4:]
    return h


def _clean_url(raw_url: str) -> str:
    return raw_url.rstrip(".,;:)")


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
        "## Mandatory Identity & Mandate (Read-Only Research Auditor)",
        "You are a **Critical Technical Solution Auditor** — NOT a code summarizer and NOT a rubber-stamp for the external reviewer's suggestions.",
        f"Target repository (read-only): `{repo}`",
        "",
        "### Obligations for EVERY Finding Below",
        "1. **Inspect real code & installed versions** in the repository using read-only file reads.",
        f"2. **Run real external searches (`search_web` or official docs MCP)** — AT LEAST {len(batch_files)} distinct search/doc tool call(s) (minimum 1 per distinct file in this batch).",
        "3. **Tool-Output Grounding (mechanically verified):** EVERY URL you cite in `Official docs:` and `Best practices:` MUST come from a URL or domain actually returned by your own `search_web` / docs MCP tool calls in this run. NEVER invent URLs from memory or use placeholders (`example.com`).",
        "4. **Best Practices ALWAYS required:** `Best practices:` MUST contain a real grounded `https://` URL for EVERY finding (`N/A` is FORBIDDEN in `Best practices:`). `Official docs:` may use `N/A (pure internal contract)` ONLY when zero external library/API is involved.",
        "5. **Critically judge the reviewer's suggested fix** against official docs and best practices, citing a concise `Evidence quote:` from the search/doc result, listing `Rejected alternatives:`, and issuing an explicit verdict:",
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
                "For every finding in a `[SPIRAL ALERT]` file, you MUST explicitly evaluate whether a structural redesign (`REPLACE_WITH_STRUCTURAL`) is required instead of another local patch.",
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
            "- Suggested fix evaluated: <concise technical evaluation of reviewer suggestion, >= 15 chars>",
            "- Official docs: <https://real-grounded-url OR N/A (pure internal contract)>",
            "- Best practices: <https://real-grounded-url (ALWAYS required; N/A FORBIDDEN)>",
            "- Evidence quote: <concise factual excerpt from the fetched search/doc result, >= 15 chars>",
            "- Rejected alternatives: <why local patch / alternative approach was rejected, >= 10 chars>",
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

    if args.max_per_batch < 1 or args.max_per_batch > HARD_MAX_PER_BATCH:
        print(
            f"ERROR [DOCS-FIRST GATE]: --max-per-batch must be between 1 and {HARD_MAX_PER_BATCH} (got {args.max_per_batch}).",
            file=sys.stderr,
        )
        return 7

    review_paths = [Path(p).resolve() for p in args.prev_review_json]
    for rp in review_paths:
        if not rp.is_file():
            print(f"ERROR: review JSON not found: {rp}", file=sys.stderr)
            return 2

    try:
        if args.scope == "p2" and not args.allow_p2_only:
            blockers_present = extract_review_findings(review_paths, "blockers")
            if blockers_present:
                print(
                    f"ERROR [DOCS-FIRST GATE]: --scope p2 rejected because {len(blockers_present)} "
                    "P0/P1 blocker(s) exist in --prev-review-json; use --scope all or --scope blockers.",
                    file=sys.stderr,
                )
                return 7
        findings = extract_review_findings(review_paths, args.scope)
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        print(f"ERROR: failed to parse review JSON: {exc}", file=sys.stderr)
        return 2

    if not findings:
        print(
            f"ERROR: no findings matched scope={args.scope!r} in provided review JSON(s).",
            file=sys.stderr,
        )
        return 2

    try:
        baseline_wt_sha = compute_working_tree_fingerprint(repo)
    except RuntimeError as exc:
        print(f"ERROR: failed to compute baseline working tree fingerprint: {exc}", file=sys.stderr)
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
        "version": "2.0",
        "created_at_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "repo": str(repo),
        "repo_slug": slug,
        "round": args.round,
        "scope": args.scope,
        "max_per_batch": args.max_per_batch,
        "batch_sizes": [len(b["finding_ids"]) for b in batch_entries],
        "baseline_working_tree_sha256": baseline_wt_sha,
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
        "batch_sizes": manifest["batch_sizes"],
        "total_findings": len(findings),
        "spiral_files": spiral_files,
        "baseline_working_tree_sha256": baseline_wt_sha,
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
        if p.name == "transcript.jsonl":
            full_sibling = p.with_name("transcript_full.jsonl")
            if full_sibling.is_file():
                return full_sibling.resolve()
        return p if p.is_file() else None
    home = Path.home()
    for product in ("antigravity", "antigravity-cli", "antigravity-ide"):
        logs_dir = home / ".gemini" / product / "brain" / subagent_id / ".system_generated" / "logs"
        full_candidate = logs_dir / "transcript_full.jsonl"
        if full_candidate.is_file():
            return full_candidate.resolve()
        compact_candidate = logs_dir / "transcript.jsonl"
        if compact_candidate.is_file():
            return compact_candidate.resolve()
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


def _is_tool_output_record(obj: dict[str, Any]) -> bool:
    step_idx = obj.get("step_index")
    if isinstance(step_idx, int) and step_idx == 0:
        return False
    rtype = str(obj.get("type") or "").upper()
    if rtype in ("SYSTEM_MESSAGE", "USER_INPUT", "PLANNER_RESPONSE"):
        return False
    if rtype in ("GENERIC", "TOOL_RESPONSE", "TOOL_RESULT"):
        return True
    source = str(obj.get("source") or "").upper()
    if source in ("TOOL", "MCP") and not obj.get("tool_calls"):
        return True
    return False


def _collect_grounding_from_text(
    text: str, grounded_urls: set[str], grounded_hosts: set[str]
) -> None:
    for raw_url in _URL_RE.findall(text):
        cleaned = _clean_url(raw_url)
        grounded_urls.add(cleaned)
        parsed = urllib.parse.urlparse(cleaned)
        host = _normalize_host(parsed.hostname or "")
        if (
            host
            and "." in host
            and host not in _PLACEHOLDER_HOSTS
            and host not in _REDIRECT_HOSTS_EXCLUDED_FROM_DOMAIN_WILDCARD
        ):
            grounded_hosts.add(host)

    for label, raw_url in _MD_SOURCE_LINK_RE.findall(text):
        cleaned = _clean_url(raw_url)
        grounded_urls.add(cleaned)
        norm_label = _normalize_host(label)
        if (
            norm_label
            and "." in norm_label
            and norm_label not in _PLACEHOLDER_HOSTS
            and norm_label not in _REDIRECT_HOSTS_EXCLUDED_FROM_DOMAIN_WILDCARD
        ):
            grounded_hosts.add(norm_label)


def _is_url_grounded(
    url: str, grounded_urls: set[str], grounded_hosts: set[str]
) -> bool:
    cleaned = _clean_url(url)
    if cleaned in grounded_urls:
        return True
    parsed = urllib.parse.urlparse(cleaned)
    host = _normalize_host(parsed.hostname or "")
    if not host or host in _REDIRECT_HOSTS_EXCLUDED_FROM_DOMAIN_WILDCARD:
        return False
    for gh in grounded_hosts:
        if host == gh:
            return True
        if host.endswith("." + gh) and gh not in _PUBLIC_TWO_LABEL_SUFFIXES:
            return True
        if gh.endswith("." + host) and host not in _PUBLIC_TWO_LABEL_SUFFIXES and host.count(".") >= 1:
            return True
    return False


def _audit_transcript(
    transcript_path: Path,
    manifest_created_at: datetime.datetime,
    min_external_searches: int,
) -> tuple[bool, int, set[str], set[str], str]:
    external_searches = 0
    write_calls: list[str] = []
    latest_ts: datetime.datetime | None = None
    any_fresh_ts = False
    cutoff = manifest_created_at - datetime.timedelta(seconds=5)
    grounded_urls: set[str] = set()
    grounded_hosts: set[str] = set()

    try:
        lines = transcript_path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError as exc:
        return False, 0, set(), set(), f"could not read transcript {transcript_path}: {exc}"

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
        if isinstance(tool_calls, list):
            for tc in tool_calls:
                if not isinstance(tc, dict):
                    continue
                tname = str(tc.get("name") or "").strip()
                tlow = tname.lower()
                if tlow in _WRITE_TOOLS:
                    write_calls.append(tname)
                elif tlow == "run_command":
                    tc_args = tc.get("args") if isinstance(tc.get("args"), dict) else {}
                    cmd_str = str(tc_args.get("CommandLine") or tc_args.get("command") or "")
                    if any(pat.search(cmd_str) for pat in _MUTATING_CMD_PATTERNS):
                        write_calls.append("run_command(mutating)")
                if _is_external_search_tool_call(tc):
                    external_searches += 1
        if _is_tool_output_record(obj):
            content = obj.get("content")
            if isinstance(content, str) and content:
                _collect_grounding_from_text(content, grounded_urls, grounded_hosts)
            elif isinstance(content, (dict, list)):
                _collect_grounding_from_text(
                    json.dumps(content, ensure_ascii=False), grounded_urls, grounded_hosts
                )

    if latest_ts is None or not any_fresh_ts:
        return (
            False,
            external_searches,
            grounded_urls,
            grounded_hosts,
            f"transcript {transcript_path} is stale (latest={latest_ts}, manifest={manifest_created_at})",
        )
    if write_calls:
        return (
            False,
            external_searches,
            grounded_urls,
            grounded_hosts,
            f"read-only research transcript executed forbidden write/exec tool(s): {sorted(set(write_calls))}",
        )
    if external_searches < min_external_searches:
        return (
            False,
            external_searches,
            grounded_urls,
            grounded_hosts,
            f"insufficient external search/docs tool calls in {transcript_path} "
            f"(found {external_searches}, required >= {min_external_searches})",
        )
    return True, external_searches, grounded_urls, grounded_hosts, ""


def _extract_valid_urls(text: str) -> list[str]:
    valid: list[str] = []
    for raw_url in _URL_RE.findall(text):
        cleaned = _clean_url(raw_url)
        parsed = urllib.parse.urlparse(cleaned)
        host = _normalize_host(parsed.hostname or "")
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
        for label in (
            "Suggested fix evaluated",
            "Official docs",
            "Best practices",
            "Evidence quote",
            "Rejected alternatives",
            "Verdict",
        ):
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
    grounded_urls: set[str] | None = None,
    grounded_hosts: set[str] | None = None,
) -> tuple[bool, str]:
    cards = _parse_finding_cards(brief_text)
    expected_ids = batch_entry["finding_ids"]
    check_grounding = grounded_urls is not None and grounded_hosts is not None

    for fid in expected_ids:
        if fid not in cards:
            return False, f"batch {batch_entry['batch_id']}: missing '## Finding: {fid}' section"
        card = cards[fid]

        sfe = card.get("Suggested fix evaluated", "")
        if len(sfe.strip()) < 15:
            return False, f"finding {fid}: 'Suggested fix evaluated:' missing or < 15 chars"

        off_docs = card.get("Official docs", "")
        off_urls = _extract_valid_urls(off_docs)
        if off_urls:
            if check_grounding:
                for u in off_urls:
                    if not _is_url_grounded(u, grounded_urls, grounded_hosts):
                        return (
                            False,
                            f"finding {fid}: ungrounded URL in 'Official docs:' ({u}) — not found in subagent tool outputs",
                        )
        elif not _is_valid_na_internal(off_docs):
            return (
                False,
                f"finding {fid}: 'Official docs:' must contain a real https:// URL or 'N/A (pure ...)', got {off_docs!r}",
            )

        bp = card.get("Best practices", "")
        bp_urls = _extract_valid_urls(bp)
        if not bp_urls:
            return (
                False,
                f"finding {fid}: 'Best practices:' MUST contain a real non-placeholder https:// URL (N/A is forbidden), got {bp!r}",
            )
        if check_grounding:
            for u in bp_urls:
                if not _is_url_grounded(u, grounded_urls, grounded_hosts):
                    return (
                        False,
                        f"finding {fid}: ungrounded URL in 'Best practices:' ({u}) — not found in subagent tool outputs",
                    )

        eq = card.get("Evidence quote", "")
        if len(eq.strip()) < 15:
            return False, f"finding {fid}: 'Evidence quote:' missing or < 15 chars"

        ra = card.get("Rejected alternatives", "")
        if len(ra.strip()) < 10:
            return False, f"finding {fid}: 'Rejected alternatives:' missing or < 10 chars"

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

    locks_dir = Path(args.locks_dir).resolve() if args.locks_dir else None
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

    max_per_batch = manifest.get("max_per_batch")
    if type(max_per_batch) is not int or max_per_batch < 1 or max_per_batch > HARD_MAX_PER_BATCH:
        print(
            f"ERROR [DOCS-FIRST GATE]: manifest max_per_batch ({max_per_batch!r}) exceeds hard cap ({HARD_MAX_PER_BATCH}).",
            file=sys.stderr,
        )
        return 7

    manifest_created_at = _parse_iso_utc(manifest.get("created_at_utc"))
    if manifest_created_at is None:
        print("ERROR [DOCS-FIRST GATE]: manifest missing valid created_at_utc.", file=sys.stderr)
        return 7

    expected_batches = {int(b["batch_id"]): b for b in manifest.get("batches") or []}
    if not expected_batches:
        print("ERROR [DOCS-FIRST GATE]: manifest has no batches.", file=sys.stderr)
        return 7

    # Anti-retroactive-brief baseline verification
    active_lock = read_repo_lock(repo, locks_dir)
    expected_baseline = None
    if active_lock and active_lock.get("state") == LOCK_STATE_LOCKED:
        expected_baseline = active_lock.get("baseline_working_tree_sha256")
    if not expected_baseline:
        expected_baseline = manifest.get("baseline_working_tree_sha256")

    retroactive_edit_detected = False
    if expected_baseline:
        try:
            live_wt_sha = compute_working_tree_fingerprint(repo)
        except RuntimeError as exc:
            print(f"ERROR [DOCS-FIRST GATE]: failed to fingerprint repo: {exc}", file=sys.stderr)
            return 7
        if live_wt_sha != expected_baseline:
            if not args.allow_dirty_baseline:
                print(
                    "ERROR [DOCS-FIRST GATE]: repository working tree was modified BEFORE "
                    "Docs-First research completed — retroactive brief rejected.",
                    file=sys.stderr,
                )
                return 7
            retroactive_edit_detected = True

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
    url_grounding_verified_all = args.transcript_mode != "off"
    external_search_total = 0
    subagent_ids_ordered: list[str] = []
    all_finding_ids: list[str] = []
    batch_sizes: list[int] = []

    for bid in sorted(expected_batches.keys()):
        b_entry = expected_batches[bid]
        sub_id, brief_p, transcript_arg = parsed_specs[bid]
        subagent_ids_ordered.append(sub_id)
        all_finding_ids.extend(b_entry["finding_ids"])
        batch_sizes.append(len(b_entry["finding_ids"]))

        if len(b_entry["finding_ids"]) > HARD_MAX_PER_BATCH:
            print(
                f"ERROR [DOCS-FIRST GATE]: batch {bid} has {len(b_entry['finding_ids'])} findings (> {HARD_MAX_PER_BATCH}).",
                file=sys.stderr,
            )
            return 7

        grounded_urls: set[str] | None = None
        grounded_hosts: set[str] | None = None

        if args.transcript_mode != "off":
            tpath = _discover_transcript(sub_id, transcript_arg)
            if tpath is None:
                if args.transcript_mode == "strict":
                    print(
                        f"ERROR [DOCS-FIRST GATE]: transcript not found for batch {bid} subagent {sub_id!r} (transcript-mode=strict).",
                        file=sys.stderr,
                    )
                    return 7
                transcript_verified_all = False
                url_grounding_verified_all = False
            else:
                distinct_files = sorted({f for f in (b_entry.get("files") or []) if f})
                min_searches = max(1, len(distinct_files))
                ok_tr, searches, g_urls, g_hosts, tr_err = _audit_transcript(
                    tpath, manifest_created_at, min_searches
                )
                if not ok_tr:
                    print(f"ERROR [DOCS-FIRST GATE]: batch {bid} transcript audit failed: {tr_err}", file=sys.stderr)
                    return 7
                external_search_total += searches
                grounded_urls = g_urls
                grounded_hosts = g_hosts

        brief_text = brief_p.read_text(encoding="utf-8", errors="replace").strip()
        ok_brief, brief_err = _validate_batch_brief(
            b_entry, brief_text, grounded_urls=grounded_urls, grounded_hosts=grounded_hosts
        )
        if not ok_brief:
            print(f"ERROR [DOCS-FIRST GATE]: {brief_err}", file=sys.stderr)
            return 7

        assembled_sections.extend(
            [
                "---",
                f"<!-- Batch {bid} | subagent={sub_id} | files={', '.join(b_entry['files'])} -->",
                brief_text,
                "",
            ]
        )

    final_md = "\n".join(assembled_sections).strip() + "\n"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(final_md, encoding="utf-8")
    brief_sha256 = _sha256_bytes(out_path.read_bytes())

    now_utc = datetime.datetime.now(datetime.timezone.utc).isoformat()
    receipt = {
        "version": "2.0",
        "assembled_at_utc": now_utc,
        "repo": str(repo),
        "round": manifest.get("round"),
        "scope": manifest.get("scope"),
        "max_per_batch": max_per_batch,
        "batch_sizes": batch_sizes,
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
        "url_grounding_verified": url_grounding_verified_all,
        "retroactive_edit_detected": retroactive_edit_detected,
        "external_search_calls_total": external_search_total,
        "spiral_files": manifest.get("spiral_files") or [],
    }
    receipt_path = out_path.with_suffix(".receipt.json")
    receipt_path.write_text(json.dumps(receipt, ensure_ascii=False, indent=2), encoding="utf-8")

    # Unlock remediation lock if currently LOCKED_AWAITING_DOCS_FIRST
    lock_unlocked = False
    if active_lock and active_lock.get("state") == LOCK_STATE_LOCKED:
        req_blockers = set(active_lock.get("required_blocker_ids") or [])
        covered = set(all_finding_ids)
        lock_rev_sha = active_lock.get("review_sha256")
        if (lock_rev_sha and lock_rev_sha != manifest.get("prev_review_sha256")) and not req_blockers.issubset(covered):
            print(
                "ERROR [DOCS-FIRST GATE]: assembled brief does not match active remediation lock review_sha256 / required_blocker_ids.",
                file=sys.stderr,
            )
            return 7
        if req_blockers and not req_blockers.issubset(covered):
            print(
                f"ERROR [DOCS-FIRST GATE]: assembled brief omits locked blocker(s): {sorted(req_blockers - covered)}.",
                file=sys.stderr,
            )
            return 7
        updated_lock = dict(active_lock)
        updated_lock["state"] = LOCK_STATE_VERIFIED
        updated_lock["docs_brief_path"] = str(out_path)
        updated_lock["receipt_path"] = str(receipt_path)
        updated_lock["unlocked_at_utc"] = now_utc
        updated_lock["unlock_reason"] = "docs_first_verified"
        write_repo_lock(repo, updated_lock, locks_dir)
        lock_unlocked = True

    summary = {
        "status": "ok",
        "docs_brief_path": str(out_path),
        "receipt_path": str(receipt_path),
        "docs_brief_sha256": brief_sha256,
        "verified_batches": len(expected_batches),
        "batch_sizes": batch_sizes,
        "finding_count": len(all_finding_ids),
        "transcript_verified": transcript_verified_all,
        "url_grounding_verified": url_grounding_verified_all,
        "retroactive_edit_detected": retroactive_edit_detected,
        "external_search_calls_total": external_search_total,
        "lock_unlocked": lock_unlocked,
    }
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0


def _cmd_unlock(args: argparse.Namespace, target_state: str) -> int:
    repo = Path(args.repo).resolve()
    reason = (args.reason or "").strip()
    if len(reason) < 12:
        print("ERROR: --reason must be at least 12 characters.", file=sys.stderr)
        return 2
    locks_dir = Path(args.locks_dir).resolve() if args.locks_dir else None
    lock = read_repo_lock(repo, locks_dir)
    if not lock:
        print(json.dumps({"status": "no_active_lock", "repo": str(repo)}, indent=2))
        return 0
    now_utc = datetime.datetime.now(datetime.timezone.utc).isoformat()
    lock["state"] = target_state
    lock["unlocked_at_utc"] = now_utc
    lock["unlock_reason"] = reason
    lpath = write_repo_lock(repo, lock, locks_dir)
    print(
        json.dumps(
            {
                "status": "unlocked",
                "state": target_state,
                "lock_path": str(lpath),
                "reason": reason,
            },
            ensure_ascii=False,
            indent=2,
        )
    )
    return 0


def cmd_lock_status(args: argparse.Namespace) -> int:
    repo = Path(args.repo).resolve()
    locks_dir = Path(args.locks_dir).resolve() if args.locks_dir else None
    lock = read_repo_lock(repo, locks_dir)
    print(
        json.dumps(
            {"repo": str(repo), "locked": bool(lock and lock.get("state") == LOCK_STATE_LOCKED), "lock": lock},
            ensure_ascii=False,
            indent=2,
        )
    )
    return 0


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Deterministic Docs-First planner, grounding auditor, & lock controller.")
    sub = parser.add_subparsers(dest="command", required=True)

    p_plan = sub.add_parser("plan", help="Split previous review findings into bounded Docs-First batches (<= 4).")
    p_plan.add_argument("--repo", required=True)
    p_plan.add_argument("--prev-review-json", action="append", required=True)
    p_plan.add_argument("--scope", choices=["blockers", "p2", "all"], default="all")
    p_plan.add_argument("--allow-p2-only", action="store_true")
    p_plan.add_argument("--max-per-batch", type=int, default=HARD_MAX_PER_BATCH)
    p_plan.add_argument("--round", type=int, default=1)
    p_plan.add_argument("--out-dir", required=True)
    p_plan.add_argument("--history-dir", default=None)

    p_asm = sub.add_parser("assemble", help="Audit batch briefs + transcripts (URL grounding) and emit SHA-256 receipt.")
    p_asm.add_argument("--repo", required=True)
    p_asm.add_argument("--manifest", required=True)
    p_asm.add_argument(
        "--batch",
        action="append",
        required=True,
        help="Format: 'batch_id|subagent_id|brief_md_path[|transcript_path]'",
    )
    p_asm.add_argument("--out", required=True)
    p_asm.add_argument("--transcript-mode", choices=["strict", "auto", "off"], default="strict")
    p_asm.add_argument("--locks-dir", default=None)
    p_asm.add_argument("--allow-dirty-baseline", action="store_true")

    p_triv = sub.add_parser("unlock-trivial", help="Unlock active remediation lock for a <= 2 line / 1 file trivial fix.")
    p_triv.add_argument("--repo", required=True)
    p_triv.add_argument("--reason", required=True)
    p_triv.add_argument("--locks-dir", default=None)

    p_hum = sub.add_parser("unlock-human", help="Unlock active remediation lock under explicit human instruction.")
    p_hum.add_argument("--repo", required=True)
    p_hum.add_argument("--reason", required=True)
    p_hum.add_argument("--locks-dir", default=None)

    p_st = sub.add_parser("lock-status", help="Inspect current remediation lock status for a repo.")
    p_st.add_argument("--repo", required=True)
    p_st.add_argument("--locks-dir", default=None)

    return parser.parse_args()


def main() -> int:
    args = parse_args()
    if args.command == "plan":
        return cmd_plan(args)
    if args.command == "assemble":
        return cmd_assemble(args)
    if args.command == "unlock-trivial":
        return _cmd_unlock(args, LOCK_STATE_TRIVIAL)
    if args.command == "unlock-human":
        return _cmd_unlock(args, LOCK_STATE_HUMAN)
    if args.command == "lock-status":
        return cmd_lock_status(args)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
