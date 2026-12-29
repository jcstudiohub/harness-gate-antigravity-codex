#!/usr/bin/env python3
"""Antigravity native `run_workflow` orchestrator for harness-gate Docs-First v2.0.

Executes deterministic batching (<= 4 findings/batch), parallel read-only
research agents with JSON-schema-enforced `finish` outputs, local transcript
URL grounding checks (with max 1 targeted retry per failed batch), an optional
single-pass Tiered Skeptic Audit on high-risk findings (P0, [SPIRAL ALERT], or
weak KEEP_SUGGESTED), and final cryptographic receipt assembly + lock unlock.

Expected `args` dict passed via `run_workflow(ScriptPath=..., Args={...})`:
  - repo (str, required): Target repository path.
  - prev_review_jsons (list[str], required): Previous Codex review JSON path(s).
  - out_dir (str, required): Scratch directory for manifest & batch files (outside repo).
  - out_brief (str, required): Output path for assembled docs_brief_r<N>.md (outside repo).
  - round (int, optional, default 1): Remediation round number.
  - scope (str, optional, default "all"): "all" or "blockers".
  - max_per_batch (int, optional, default 4): Clamped to 1..4.
  - worker_type (str, optional, default "research"): Agent type_name.
  - worker_model (str, optional, default "pro"): "inherit", "pro", "flash", or "flash_lite".
  - skeptic_enabled (bool, optional, default True): Run 1 skeptic pass on high-risk items.
  - history_dir (str, optional): Override history dir.
  - locks_dir (str, optional): Override locks dir.
  - scripts_dir (str, optional): Override harness-gate/scripts dir.
"""

import json
import subprocess
import sys
from pathlib import Path

_SCRIPTS_DIR = Path(
    args.get("scripts_dir")
    or (
        Path(__file__).resolve().parent
        if "__file__" in globals()
        else (Path.home() / ".gemini" / "config" / "skills" / "harness-gate" / "scripts")
    )
).resolve()

if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

import docs_brief_gate as dbg  # noqa: E402

GATE_SCRIPT = _SCRIPTS_DIR / "docs_brief_gate.py"

BATCH_RESEARCH_SCHEMA = {
    "type": "object",
    "required": ["batch_id", "findings"],
    "properties": {
        "batch_id": {"type": "integer"},
        "findings": {
            "type": "array",
            "items": {
                "type": "object",
                "required": [
                    "id",
                    "file_path",
                    "line_range",
                    "suggested_fix_evaluated",
                    "official_docs",
                    "best_practices",
                    "evidence_quote",
                    "rejected_alternatives",
                    "verdict",
                    "verdict_justification",
                ],
                "properties": {
                    "id": {"type": "string"},
                    "file_path": {"type": "string"},
                    "line_range": {"type": "string"},
                    "suggested_fix_evaluated": {"type": "string"},
                    "official_docs": {"type": "string"},
                    "best_practices": {"type": "string"},
                    "evidence_quote": {"type": "string"},
                    "rejected_alternatives": {"type": "string"},
                    "verdict": {
                        "type": "string",
                        "enum": ["KEEP_SUGGESTED", "REPLACE_WITH_STRUCTURAL"],
                    },
                    "verdict_justification": {"type": "string"},
                },
            },
        },
    },
}

SKEPTIC_SCHEMA = {
    "type": "object",
    "required": ["reviews"],
    "properties": {
        "reviews": {
            "type": "array",
            "items": {
                "type": "object",
                "required": [
                    "id",
                    "approved",
                    "critique",
                    "requires_structural_redesign",
                ],
                "properties": {
                    "id": {"type": "string"},
                    "approved": {"type": "boolean"},
                    "critique": {"type": "string"},
                    "requires_structural_redesign": {"type": "boolean"},
                },
            },
        }
    },
}


def _render_brief_md(result_obj):
    lines = []
    for item in result_obj.get("findings") or []:
        fid = str(item.get("id", "")).strip()
        fp = str(item.get("file_path", "")).strip()
        lr = str(item.get("line_range", "")).strip()
        sfe = str(item.get("suggested_fix_evaluated", "")).strip().replace("\n", " ")
        od = str(item.get("official_docs", "")).strip().replace("\n", " ")
        bp = str(item.get("best_practices", "")).strip().replace("\n", " ")
        eq = str(item.get("evidence_quote", "")).strip().replace("\n", " ")
        ra = str(item.get("rejected_alternatives", "")).strip().replace("\n", " ")
        vd = str(item.get("verdict", "")).strip()
        vj = str(item.get("verdict_justification", "")).strip().replace("\n", " ")
        lines.extend(
            [
                f"## Finding: {fid}",
                f"- File: `{fp}` (`{lr}`)",
                f"- Suggested fix evaluated: {sfe}",
                f"- Official docs: {od}",
                f"- Best practices: {bp}",
                f"- Evidence quote: {eq}",
                f"- Rejected alternatives: {ra}",
                f"- Verdict: {vd} — {vj}",
                "",
            ]
        )
    return "\n".join(lines).strip() + "\n"


def _local_verify_batch(batch_entry, conv_id, brief_md, manifest_created_at):
    if not conv_id:
        return False, "agent conversation_id is missing"
    tpath = dbg._discover_transcript(conv_id, None)
    if tpath is None:
        return False, f"transcript not found for conversation_id={conv_id}"
    distinct_files = sorted({f for f in (batch_entry.get("files") or []) if f})
    min_searches = max(1, len(distinct_files))
    ok_tr, _, g_urls, g_hosts, tr_err = dbg._audit_transcript(
        tpath, manifest_created_at, min_searches
    )
    if not ok_tr:
        return False, tr_err
    ok_br, br_err = dbg._validate_batch_brief(
        batch_entry, brief_md, grounded_urls=g_urls, grounded_hosts=g_hosts
    )
    if not ok_br:
        return False, br_err
    return True, ""


repo = str(Path(args["repo"]).resolve())
prev_review_jsons = [str(Path(p).resolve()) for p in args["prev_review_jsons"]]
out_dir = Path(args["out_dir"]).resolve()
out_brief = Path(args["out_brief"]).resolve()
round_num = int(args.get("round", 1))
scope = str(args.get("scope", "all"))
max_per_batch = max(1, min(int(args.get("max_per_batch", 4)), 4))
worker_type = str(args.get("worker_type", "research"))
worker_model = str(args.get("worker_model", "pro"))
skeptic_enabled = bool(args.get("skeptic_enabled", True))
history_dir = args.get("history_dir")
locks_dir = args.get("locks_dir")

phase("Plan")
plan_cmd = [
    sys.executable,
    str(GATE_SCRIPT),
    "plan",
    "--repo",
    repo,
    "--scope",
    scope,
    "--max-per-batch",
    str(max_per_batch),
    "--round",
    str(round_num),
    "--out-dir",
    str(out_dir),
]
for rp in prev_review_jsons:
    plan_cmd.extend(["--prev-review-json", rp])
if history_dir:
    plan_cmd.extend(["--history-dir", str(Path(history_dir).resolve())])

plan_proc = subprocess.run(plan_cmd, capture_output=True, text=True, encoding="utf-8", errors="replace")
if plan_proc.returncode != 0:
    raise RuntimeError(f"docs_brief_gate.py plan failed (rc={plan_proc.returncode}): {plan_proc.stderr}")

manifest_path = out_dir / "manifest.json"
manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
manifest_created_at = dbg._parse_iso_utc(manifest["created_at_utc"])
batches = manifest["batches"]
spiral_set = set(manifest.get("spiral_files") or [])
log(f"Planned {len(batches)} batch(es) for {sum(len(b['finding_ids']) for b in batches)} finding(s).")

phase("Docs-First Research Fan-Out")
worker_standing = (
    "You are a Read-Only Critical Technical Solution Auditor. "
    "NEVER edit files or run mutating commands. "
    "ALWAYS execute real external searches (`search_web` or official docs MCP) — at least 1 per distinct file — "
    "and cite ONLY URLs or domains actually returned by your tool calls in this run. "
    "Return structured JSON matching the required finish schema."
)


async def run_batch(b):
    bid = int(b["batch_id"])
    prompt_text = Path(b["prompt_file"]).read_text(encoding="utf-8")
    prompt_with_json_hint = (
        prompt_text
        + "\n\nIMPORTANT: Return your final answer via the `finish` tool strictly matching the JSON schema "
        + f"(batch_id={bid}, and one entry in `findings` for EVERY ID: {b['finding_ids']}). "
        + "Every URL in `official_docs` and `best_practices` MUST come verbatim (or from a domain returned) "
        + "in your own `search_web` / docs MCP tool outputs in this run.\n"
    )
    worker = agent(
        prompt=worker_standing,
        schema=BATCH_RESEARCH_SCHEMA,
        role=f"Docs-First Batch {bid}",
        type_name=worker_type,
        workspace="inherit",
        model=worker_model,
    )
    result = await worker(prompt_with_json_hint, BATCH_RESEARCH_SCHEMA)
    conv_id = worker.conversation_id
    brief_path = out_dir / f"batch_{bid}_brief.md"
    brief_md = _render_brief_md(result)
    brief_path.write_text(brief_md, encoding="utf-8")

    ok_local, err_local = _local_verify_batch(b, conv_id, brief_md, manifest_created_at)
    if not ok_local:
        log(f"Batch {bid} failed local grounding/audit ({err_local}); issuing 1 targeted retry turn.")
        retry_prompt = (
            f"Your previous output failed mechanical Docs-First verification:\n{err_local}\n\n"
            "Fix this exact failure NOW:\n"
            "- Run real `search_web` / official docs MCP calls (at least 1 per distinct file in this batch).\n"
            "- Cite ONLY exact URLs or domains returned by your tool calls (NEVER invent URLs or use N/A in best_practices).\n"
            "- Include every required finding ID, evidence_quote (>= 15 chars), rejected_alternatives (>= 10 chars), and verdict_justification (>= 20 chars).\n"
            "Return the corrected JSON via `finish`."
        )
        result = await worker(retry_prompt, BATCH_RESEARCH_SCHEMA)
        brief_md = _render_brief_md(result)
        brief_path.write_text(brief_md, encoding="utf-8")
        ok_retry, err_retry = _local_verify_batch(b, conv_id, brief_md, manifest_created_at)
        if not ok_retry:
            raise RuntimeError(f"Batch {bid} still failed after retry: {err_retry}")

    return {
        "batch_id": bid,
        "conv_id": conv_id,
        "brief_path": str(brief_path),
        "result": result,
        "worker": worker,
        "batch_entry": b,
    }


async def _run_all_batches(scope_obj):
    res = await parallel(batches, run_batch)
    log("Research tokens_used:", tokens_used(scope_obj))
    return res


batch_runs = await with_budget(
    _run_all_batches,
    max_agents=len(batches) * 2 + 4,
    max_seconds=600,
)

if skeptic_enabled:
    high_risk = []
    for br in batch_runs:
        f_meta = {f["id"]: f for f in br["batch_entry"]["findings"]}
        for item in br["result"].get("findings") or []:
            fid = item.get("id")
            meta = f_meta.get(fid, {})
            is_spiral = item.get("file_path") in spiral_set
            is_p0 = meta.get("severity") == "P0"
            weak_keep = (
                item.get("verdict") == "KEEP_SUGGESTED"
                and len(str(item.get("rejected_alternatives") or "").strip()) < 25
            )
            if is_spiral or is_p0 or weak_keep:
                high_risk.append(
                    {
                        "batch_id": br["batch_id"],
                        "id": fid,
                        "severity": meta.get("severity"),
                        "spiral_alert": is_spiral,
                        "file_path": item.get("file_path"),
                        "verdict": item.get("verdict"),
                        "evidence_quote": item.get("evidence_quote"),
                        "rejected_alternatives": item.get("rejected_alternatives"),
                        "verdict_justification": item.get("verdict_justification"),
                    }
                )

    if high_risk:
        phase("Tiered Skeptic Audit")
        log(f"Running 1 read-only Skeptic pass over {len(high_risk)} high-risk finding(s).")
        skeptic_prompt = (
            "You are an independent Read-Only Skeptic Auditor (zero write tools). "
            "Review ONLY the high-risk Docs-First verdicts below.\n"
            "For each finding, check:\n"
            "1. Does the cited `evidence_quote` genuinely support the verdict?\n"
            "2. Is this fixing the root cause rather than rubber-stamping a local patch / stacking exceptions?\n"
            "Return JSON matching `reviews[]` with `approved: true/false`.\n\n"
            + json.dumps(high_risk, ensure_ascii=False, indent=2)
        )
        skeptic = agent(
            prompt="Read-only Skeptic Auditor. Never edit files.",
            schema=SKEPTIC_SCHEMA,
            role="Docs-First Skeptic Audit",
            type_name=worker_type,
            workspace="inherit",
            model=worker_model,
        )
        skeptic_res = await skeptic(skeptic_prompt, SKEPTIC_SCHEMA)
        rejected_by_batch = {}
        for rev in skeptic_res.get("reviews") or []:
            if not rev.get("approved", True):
                for hr in high_risk:
                    if hr["id"] == rev.get("id"):
                        rejected_by_batch.setdefault(hr["batch_id"], []).append(rev)
        for br in batch_runs:
            rejs = rejected_by_batch.get(br["batch_id"])
            if not rejs:
                continue
            log(f"Skeptic rejected {len(rejs)} finding(s) in batch {br['batch_id']}; running 1 corrective turn.")
            fix_prompt = (
                "An independent Skeptic Auditor flagged these finding(s) as weak or patch-stacking:\n"
                + json.dumps(rejs, ensure_ascii=False, indent=2)
                + "\nRe-check the docs/best practices via `search_web` if needed and return the revised full batch JSON via `finish`."
            )
            br["result"] = await br["worker"](fix_prompt, BATCH_RESEARCH_SCHEMA)
            brief_md = _render_brief_md(br["result"])
            Path(br["brief_path"]).write_text(brief_md, encoding="utf-8")

phase("Assemble & Unlock")
asm_cmd = [
    sys.executable,
    str(GATE_SCRIPT),
    "assemble",
    "--repo",
    repo,
    "--manifest",
    str(manifest_path),
    "--transcript-mode",
    "strict",
    "--out",
    str(out_brief),
]
if locks_dir:
    asm_cmd.extend(["--locks-dir", str(Path(locks_dir).resolve())])
for br in sorted(batch_runs, key=lambda x: x["batch_id"]):
    asm_cmd.extend(["--batch", f"{br['batch_id']}|{br['conv_id']}|{br['brief_path']}"])

asm_proc = subprocess.run(asm_cmd, capture_output=True, text=True, encoding="utf-8", errors="replace")
if asm_proc.returncode != 0:
    raise RuntimeError(f"docs_brief_gate.py assemble failed (rc={asm_proc.returncode}): {asm_proc.stderr}")

print(asm_proc.stdout.strip())
