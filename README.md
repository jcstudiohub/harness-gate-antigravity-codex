# Harness Gate (`Learn -> Guard -> Review -> Score`) — Antigravity + Codex CLI (v2.0)

Global, repository-agnostic quality gate combining **Google Antigravity** (Builder + deterministic Python `Guard`/`Score`/Docs-First engine + native `run_workflow` & `PreToolUse` lock) with **OpenAI Codex CLI** (isolated, read-only, ephemeral cross-vendor Critic using your existing ChatGPT Plus/Pro subscription).

Inspired by Google Cloud Tech's *Learn -> Guard -> Review -> Score* production agent loop and 2025–2026 harness engineering best practices (code-driven fan-out, Default-FAIL state locks, and Tool-Output URL Grounding).

---

## What's New in v2.0 (Deterministic Docs-First Enforcement)

1. **Code-Driven Fan-Out (`docs_first_workflow.py` via Antigravity `run_workflow`):**
   - Python — not the LLM orchestrator — splits findings into bounded domain batches (`HARD_MAX_PER_BATCH = 4`), injects `[SPIRAL ALERT]` for recurring blocker files, spawns 1 isolated read-only `research` agent per batch in `parallel()` with JSON-schema-enforced `finish` output, and runs a single-pass **Tiered Skeptic Audit** on high-risk findings (`P0`, `[SPIRAL ALERT]`, or weak `KEEP_SUGGESTED`).
2. **Default-FAIL Pre-Edit Lock (`remediation_lock_hook.py` + `hooks.example.json`):**
   - The moment `score_gate.py score` records `NO-GO` with blockers, it writes a lock outside the repo (`locks/<repo_slug>.lock.json`).
   - The thin global Antigravity `PreToolUse` hook (`~/.gemini/config/hooks.json`) physically denies repo edits and mutating shell commands until Docs-First completes and unlocks it (~5 ms allow fast-path when no lock is active; fail-closed wrapper against Antigravity's fail-open user-hook default).
   - Defense in depth: `docs_brief_gate.py assemble` also verifies `working_tree_sha256` against the `NO-GO` baseline, rejecting retroactive briefs (`exit 7`) even without the hook.
3. **Tool-Output URL Grounding (`docs_brief_gate.py`):**
   - Audits `transcript_full.jsonl` / `transcript.jsonl` to enforce `>= 1` external search (`search_web` or official docs MCP) **per distinct file**, mandatory real `Best practices` URLs (no `N/A`), `Evidence quote` + `Rejected alternatives` + `KEEP_SUGGESTED`/`REPLACE_WITH_STRUCTURAL`, and **100% URL/domain provenance** against actual tool outputs (excluding `vertexaisearch.cloud.google.com` as a wildcard host).
4. **Strict Round 2+ Gates (`gate_common.py`, `run_codex_review.py`, `score_gate.py`):**
   - `--prev-review-json`, 100% blocker coverage, `max_per_batch <= 4`, `transcript_verified=true`, and `url_grounding_verified=true` are mandatory on `--round >= 2` (`exit 7` on any gap; `--allow-unverified-transcript` available only as an explicit portability escape hatch outside Antigravity).

---

## Install in 3 Commands

```bash
# 1. Install & authenticate official OpenAI Codex CLI (uses your ChatGPT subscription)
npm install -g @openai/codex && codex login

# 2. Copy the global skill into Antigravity's global skills folder
# macOS / Linux:
cp -r harness-gate ~/.gemini/config/skills/harness-gate
# Windows (PowerShell):
Copy-Item -Recurse .\harness-gate "$env:USERPROFILE\.gemini\config\skills\harness-gate"

# 3. (Recommended) Enable the global PreToolUse remediation lock hook
# macOS / Linux:
cp hooks.example.json ~/.gemini/config/hooks.json
# Windows (PowerShell):
Copy-Item .\hooks.example.json "$env:USERPROFILE\.gemini\config\hooks.json"
```

*(Never commit `history/`, `locks/`, or `__pycache__/` — they stay local and outside your target repositories.)*

---

## Repository Layout

- `harness-gate/SKILL.md` — Global Antigravity skill runbook (`quick` and `deep` modes).
- `harness-gate/schemas/` — Strict JSON Schemas (`quick_review`, `slice_egdp`, `verdict_policy`).
- `harness-gate/scripts/gate_common.py` — Shared stdlib core (fingerprint, finding extractor, lock state machine, receipt & JSON Schema validators).
- `harness-gate/scripts/docs_brief_gate.py` — Deterministic Docs-First planner, `transcript_full.jsonl` URL-grounding auditor, receipt emitter, and lock unlock CLIs (`plan`, `assemble`, `unlock-trivial`, `unlock-human`, `lock-status`).
- `harness-gate/scripts/docs_first_workflow.py` — Thin Antigravity `run_workflow` adapter for code-driven parallel research + tiered skeptic audit.
- `harness-gate/scripts/remediation_lock_hook.py` — Thin `PreToolUse` lock enforcer (`hooks.example.json`).
- `harness-gate/scripts/run_codex_review.py` — Hardened non-interactive Codex CLI runner (`-s read-only`, `--ephemeral`, `--no-read-memories`).
- `harness-gate/scripts/score_gate.py` — Deterministic `guard`, `score` (binary `0/1` scorecard + `GO`/`NO-GO` + lock lifecycle + JSONL history), and `trend` engine.
- `AGENTS.example.md` — Sample project rules file pointing to `/harness-gate`.
- `docs/cartilha_harness_gate.md` — Accessible Portuguese guide to the 4-pillar architecture.

---

## License

MIT — see [LICENSE](./LICENSE).
