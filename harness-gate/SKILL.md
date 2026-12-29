---
name: harness-gate
description: >-
  Global quality gate implementing Learn -> Guard -> Review -> Score for
  pre-commit, PR, bugfix, and milestone verification. Combines deterministic
  local Guard/Score scripts with read-only cross-model Codex CLI review and a
  binary 0/1 scorecard across any repository.
---

# Harness Gate (`Learn -> Guard -> Review -> Score`)

Global 4-layer production quality gate across any repository. Set `<SKILL_DIR>` = `~/.gemini/config/skills/harness-gate` (on Windows: `%USERPROFILE%\.gemini\config\skills\harness-gate`).
**Strict division of labor:**
- **Antigravity (Host):** builds code, runs deterministic `Guard`/`Score` scripts, runs multimodal `browser` UI QA during Phase 2, verifies Codex-cited lines on disk, and writes `docs_brief_r<round>.md` before requesting user approval to edit — **unless** the user pre-authorized autonomous remediation within the 2-round cap (e.g., `/goal`).
- **Codex CLI (External Critic — 100% of LLM Review):** executes every semantic code review and consolidation judgment in a fresh, isolated, **read-only, ephemeral** context using OpenAI models (`gpt-6.2-sol` / `gpt-6.3-astra`, effort `high`). **Do not use Gemini models for code review in this skill.**

---

## 1. Mode Selection (`quick` vs `deep`)

| Mode | When to use | Guard (Zero LLM) | Review (Codex CLI + UI QA) | Score (Zero LLM) |
| :--- | :--- | :--- | :--- | :--- |
| **`quick`** | Every task, bugfix, PR, or pre-commit check | `score_gate.py guard` (diff hygiene, anti-tampering, hooks, targeted tests) | **1 call** via `run_codex_review.py` (`gpt-6.2-sol`, `high`, `quick_review.schema.json`) + `browser` QA if UI changed | `score_gate.py score --mode quick` -> binary `0/1` scorecard + `GO`/`NO-GO` + JSONL history |
| **`deep`** | Milestones, pre-paid-live cloud calls, multi-module changes | `score_gate.py guard` (full offline suite, `--require-tests`, module limits, anti-tampering, hooks) | **3–5 orthogonal slices** (`slice_egdp.schema.json`) + **1 Consolidator** (`gpt-6.3-astra`, `high`, `verdict_policy.schema.json`) + `browser` QA if UI changed | `score_gate.py score --mode deep` -> full binary `0/1` scorecard + `GO`/`NO-GO` + JSONL history & trend |

*Store prompts, `docs_brief_r<round>.md`, and intermediate JSONs in the conversation's `<SCRATCH>` directory — `--out`, `--history-dir` (`exit 2`), and `--docs-brief` (`exit 7`) MUST reside outside the target repo.*
*Quota hygiene (ChatGPT Plus 5h window): use `--effort medium` (or `gpt-6-luna`) on routine `quick` passes if tight; reserve `high` for critical/milestone `deep` reviews.*

---

## 2. Step-by-Step Procedure

### Phase 1 — `Guard` (Deterministic, Zero LLM, Zero Codex Quota)
Run [score_gate.py](./scripts/score_gate.py) `guard` first:
```powershell
python "<SKILL_DIR>\scripts\score_gate.py" guard `
  --repo "<REPO_PATH>" `
  --test-cmd "<REAL_REPO_TEST_CMD>" `
  --out "<SCRATCH>\guard.json"
```
- Enforces `git diff --check` + `git diff --cached --check`, `working_tree_sha256` fingerprinting, anti-tampering (weakened assertions, skips, literal `assert True`, untracked test files, protected edits, and deleted test files matching `+++ /dev/null`), active git hook inspection (optional `--hooks-baseline <json>`), `oversized_modules` (`--max-module-lines` / `--active-glob`), and `--require-tests` (mandatory in `deep` or whenever specified).
- `--out` MUST reside outside the target repo (`exit 2`, preventing overwriting/deleting repo files). Pass `--allow-protected-edits` **only** when the user explicitly authorized editing `AGENTS.md`, `GEMINI.md`, hooks, or test/gate configs.
- **Hard Guard rules:**
  - If `Guard` fails, **do NOT call Codex yet**. Fix the root cause and re-run `Guard`.
  - **Retry cap of 3 attempts:** if `Guard` still fails after 3 attempts, stop, attach the raw error log, and escalate to the user.
  - Never weaken test assertions, delete tests, add skips, or alter gate/hook configs to force green.

### Phase 2 — `Review` (Decoupled Semantic & Multimodal Critique)
Invoke [run_codex_review.py](./scripts/run_codex_review.py), which enforces `-s read-only`, `--ephemeral`, `--no-read-memories`, native `--effort`, `--output-schema` + local JSON Schema validation (**exit `5`** on mismatch/invalid JSON), `-o` outside repo (**exit `2`**), UTF-8 stdin with explicit EOF (preventing Windows PowerShell 5.1 hangs/mojibake), `codex login status` preflight, `HARD_MAX_ROUNDS = 2` (**exit `6`** if `round > 2` or `max_rounds > 2` without `--human-override`), and Round 2+ Docs-First (**exit `7`** without external `--docs-brief` + `--prev-review-json` backed by a SHA-256 `.receipt.json` with `transcript_verified=true` & `url_grounding_verified=true`, OR strict `--trivial-fix-reason >= 12` chars with `<= 2` added/deleted lines in 1 tracked file and 0 untracked). Pass `--allow-unverified-transcript` ONLY outside Antigravity when local `transcript.jsonl` logs do not exist.
- **UI/Web changes (Multimodal Critique):** exercise the live app with the `browser` subagent (desktop + narrow viewport, console/network errors, empty/invalid/saved states, reload persistence).

#### Mode `quick`:
1. Write a concise UTF-8 prompt to `<SCRATCH>\quick_prompt.txt` instructing Codex to inspect uncommitted `git diff` (and modified files in context), check `AGENTS.md` compliance, regressions, security, and test integrity, and return **only** JSON matching [quick_review.schema.json](./schemas/quick_review.schema.json) (`findings: []` is valid when no defect is proven).
2. Run:
```powershell
python "<SKILL_DIR>\scripts\run_codex_review.py" `
  --repo "<REPO_PATH>" `
  --model gpt-6.2-sol `
  --effort high `
  --schema "<SKILL_DIR>\schemas\quick_review.schema.json" `
  --prompt-file "<SCRATCH>\quick_prompt.txt" `
  --out "<SCRATCH>\review.json"
```

#### Mode `deep` (`full` baseline or `delta` post-fix):
1. **Orthogonal Slicing (3–5 slices, 2–5 files/slice):** Use lenses from the repo's `AGENTS.md` if present; else partition dynamically (State/Persistence/Costs, Core Logic/Math, Validation/Security/Resilience, Integration/CLI/Tests).
2. **Narrative Isolation (`Audit Scope Card <= 15 lines`):** Each slice prompt contains ONLY the target file list + a factual Scope Card (`<= 15 lines`: deployment profile + mandatory invariants). **Never** inject narrative roadmaps, rationalizations, or prior excuses. Explicitly state `"findings": []` is valid when no defect is proven.
3. **Run Slices (sequentially or max concurrency 2 to avoid `auth.json` OAuth refresh races):**
   - Run slice 1 with preflight enabled; pass `--skip-preflight` on subsequent slices in the batch.
   - Schema: [slice_egdp.schema.json](./schemas/slice_egdp.schema.json) (EGDP: `file_path`, `line_range`, `evidence` **before** `severity`). Default model: `gpt-6.2-sol` (or `gpt-6.3-astra`), `--effort high`.
4. **Consolidator (`2A: Verify -> 2B: Policy Gate`, `gpt-6.3-astra`, `--effort high`):**
   - Schema: [verdict_policy.schema.json](./schemas/verdict_policy.schema.json). Provide `guard.json`, all slice JSONs, human-approved `milestone_non_goals`, and `deferral_waiver_ledger` (if any).
   - **2A (`Verify`):** cross-check slice boundaries, deduplicate, reject unverified claims or `confidence < 0.70` into `rejected_false_positives`.
   - **2B (`Policy Gate`):** assign every verified defect to exactly 1 closed bucket (`blocker_in_scope`, `deferred_out_of_scope`, `waived_in_scope`, `advisory_p2`). **Hard rule:** never invent waivers or defer in-scope defects without an explicit human-approved non-goal/waiver.
5. **`deep delta` Scope (Round 2):** verify every Round 1 `blocker_in_scope` is closed with a permanent Guard ratchet test, and audit the fix diff plus direct callers for regressions. Always pass `--round 2 --docs-brief "<SCRATCH>\docs_brief_r1.md"` to both `run_codex_review.py` and `score_gate.py score`.

### Post-Review Remediation Protocol (`quick` and `deep`)
After any `NO-GO` with blockers, `score_gate.py score` automatically writes a Default-FAIL remediation lock (`<SKILL_DIR>/locks/<repo_slug>.lock.json`). The global Antigravity `PreToolUse` hook (`~/.gemini/config/hooks.json` -> [remediation_lock_hook.py](./scripts/remediation_lock_hook.py)) **physically denies repo edits** until Docs-First completes and unlocks it (and `assemble` independently rejects retroactive briefs if `working_tree_sha256` changed before research finished).

NEVER jump straight to edits, summarize findings from memory, or mix `P0/P1` and `P2` in one subagent:
1. **Docs-First Critical Audit (Code-Driven Fan-Out via `run_workflow` — Default in Antigravity):**
   - Call `run_workflow` with `ScriptPath="<SKILL_DIR>/scripts/docs_first_workflow.py"` and `Args={"repo": "<REPO_PATH>", "prev_review_jsons": ["<SCRATCH>/review.json"], "round": 1, "scope": "all", "max_per_batch": 4, "out_dir": "<SCRATCH>/brief_r1", "out_brief": "<SCRATCH>/docs_brief_r1.md"}`.
   - Python deterministically slices findings (`HARD_MAX_PER_BATCH = 4`, `--scope p2` rejected when blockers exist), injects `[SPIRAL ALERT]` for recurring files, spawns **1 isolated read-only `research` agent per batch** in `parallel()` with JSON-schema-enforced `finish` output, audits `transcript_full.jsonl` (**>= 1 external search per distinct file**, **100% Tool-Output URL Grounding**, mandatory `Best practices` URL + `Evidence quote` + `Rejected alternatives` + `KEEP_SUGGESTED`/`REPLACE_WITH_STRUCTURAL`), runs 1 read-only **Tiered Skeptic Audit** on `P0` / `[SPIRAL ALERT]` / weak `KEEP_SUGGESTED` items, emits SHA-256 `docs_brief_r1.receipt.json`, and unlocks the repo lock (`RESEARCH_VERIFIED`).
   - *Portable CLI fallback (outside Antigravity):* run `docs_brief_gate.py plan` -> 1 distinct research subagent per batch -> `docs_brief_gate.py assemble --transcript-mode strict` (or `--transcript-mode off` + `--allow-unverified-transcript` in headless CI).
   - *Trivial escape hatch (<= 2 lines in 1 tracked file, 0 untracked, no external API):* run `docs_brief_gate.py unlock-trivial --repo "<REPO_PATH>" --reason "<>=12 chars>"` and pass `--trivial-fix-reason` on Round 2 (still verified by `check_trivial_diff`).
2. **Approval Gate:** present verified findings and `docs_brief_r<round>.md` for explicit user approval **before** opening Wave A / Wave B editing subagents — **unless** the user pre-authorized autonomous remediation within the 2-round cap (e.g., `/goal`).
3. **Wave A (`P0`/`P1` only):** fix only Wave A blockers (`quick`: `findings` with `severity in ("P0", "P1")` and `confidence >= 0.70`, plus `weakened_tests_detected: true`; `deep`: `blocker_in_scope`, plus any failed `boundary_checks`) in a dedicated editing subagent (with `docs_brief_r<round>.md` attached) + permanent ratchet tests -> re-run `Guard` until `guard_passed: true`.
4. **Wave B (`P2` in a separate subagent):** surgical `P2` items (when approved/pre-authorized) run in a **separate** subagent with `docs_brief_r<round>.md` + `Guard`. Structural or multi-file `P2` refactors wait until **after** Wave A closes `GO`, avoiding `delta` contamination.
5. **Delta Review & Hard Cap (`HARD_MAX_ROUNDS = 2` -> Human Gate):** pass `--round 2 --docs-brief "<SCRATCH>\docs_brief_r1.md" --prev-review-json "<SCRATCH>\review.json"` to **both** `run_codex_review.py` and `score_gate.py score`. Both enforce `.receipt.json` SHA-256, mandatory `--prev-review-json`, 100% blocker coverage, `max_per_batch <= 4`, `transcript_verified=true`, and `url_grounding_verified=true` (**exit `7`** on any gap), and abort **`exit 6`** if `round > 2` OR `max_rounds > 2` lacks `--human-override`. If Round 2 remains `NO-GO`, `score_gate.py` re-locks the repo and sets `human_gate_required: true`: **stop immediately** and escalate to the user. On `GO`, `score_gate.py` deletes the lock (`IDLE`).

### Phase 3 — `Score` (Deterministic Python Scorecard & Persistent History)
Run [score_gate.py](./scripts/score_gate.py) `score`:
```powershell
python "<SKILL_DIR>\scripts\score_gate.py" score `
  --repo "<REPO_PATH>" `
  --mode quick `
  --guard-json "<SCRATCH>\guard.json" `
  --review-json "<SCRATCH>\review.json" `
  --model gpt-6.2-sol `
  --effort high `
  --out "<SCRATCH>\scorecard.json"
```
- Enforces `guard_fresh` (`repo` + `HEAD` + `working_tree_sha256` match), strict local JSON Schema validation of `review.json`, `weakened_tests_detected`, `boundary_checks`, `recommended_verdict == "GO"`, mandatory tests in `deep` (or `--require-tests`), `HARD_MAX_ROUNDS = 2` (**exit `6`** if `round > 2` or `max_rounds > 2` lacks `--human-override`), Round 2+ Docs-First (**exit `7`** without external `--docs-brief` + `--prev-review-json` backed by verified `.receipt.json` or strict `--trivial-fix-reason`), `--out`/`--history-dir` outside repo (**exit `2`**), and cited blocker `file_path` existence on disk.
- Appends 1 compact JSONL line to `<SKILL_DIR>\history\<repo_slug>.jsonl` (never dirtying the target Git repo).
- **AI-agent repos (4 Google Cloud Evaluation Patterns):** pass `--agent-eval-tool-use`, `--agent-eval-trajectory`, `--agent-eval-multi-turn`, `--agent-eval-handoff` with **`pass`/`fail`** values (recorded as binary `0/1` scorecard checks) and `--require-agent-eval` to make all 4 mandatory.

### Phase 4 — `Learn` (Ratchet & Harness Feedback)
1. **First (`Guard`):** Every `P0`/`P1` blocker fixed after `NO-GO` MUST become a permanent deterministic test or hook in `Guard`.
2. **Second (`Learn`):** Inspect `trend_last_10` (or `score_gate.py trend --repo "<REPO_PATH>"`). `recurring_categories` and `recurring_files` (`[SPIRAL ALERT]`) count items strictly across `>= 2` distinct runs; only then propose a concise update to `AGENTS.md` or a skill.

---

## 3. Honest Reporting Contract

Spot-check every Codex `P0`/`P1` finding against real file lines and report in 6 separated blocks:
1. **Passed:** exact `Guard` commands, counts, and binary `Scorecard` (`passed/total`, verdict `GO`/`NO-GO`).
2. **Failed / Blockers (`P0`/`P1`):** verified file/line, evidence, and proposed root-cause fix + ratchet test (awaiting user approval before editing unless pre-authorized, e.g., `/goal`).
3. **Not Tested / Skipped:** explicit reason (never describe an unrun check as passed).
4. **Docs-First Evidence (Post-Remediation):** clickable link to `<SCRATCH>\docs_brief_r<round>.md` (or the explicit `--trivial-fix-reason` used).
5. **Trend & Learn Proposals:** last-10-runs `GO` rate, recurring categories, and ordered `1_guard_gate -> 2_rule_or_skill` suggestions.
6. **Non-Blocking Backlog (`P2` / `deferred_out_of_scope`):** recorded without opening an infinite polish loop.

Never merge, push, publish, or trigger paid cloud/API calls without explicit user authorization.
