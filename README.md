# harness-gate (Google Antigravity + OpenAI Codex CLI)

> **Skill global de portão de qualidade (`Learn → Guard → Review → Score`)** que combina **Google Antigravity (Gemini)** como construtor, **scripts Python determinísticos locais (Zero IA)** como `Guard` e `Score`, e a **OpenAI Codex CLI oficial** (`-s read-only`, `--ephemeral`, `--no-read-memories`) como auditor *cross-model* independente usando sua assinatura do ChatGPT — sem chave de API avulsa.

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)

---

## Por que este projeto existe?

> *"Um prompt é só um conselho. Um modelo bom dentro de um ótimo sistema de controle (harness) vence um modelo excelente solto dentro de um sistema fraco."* — Guia de Engenharia de Loops de Agentes em Produção (Google Cloud Tech)

Em vez de deixar a mesma IA construir e "corrigir a própria lição de casa", o `harness-gate` organiza o ciclo em **4 camadas claras** com travas mecânicas reais em código:

```mermaid
flowchart LR
    L["1. LEARN<br/>Antigravity (Host)<br/>AGENTS.md + Skill sob demanda"]
    G["2. GUARD<br/>Python Local (Zero IA)<br/>Testes + Anti-tampering + Lacre SHA-256"]
    R["3. REVIEW<br/>Codex CLI (Somente Leitura)<br/>Contexto zerado + QA visual browser"]
    S["4. SCORE<br/>Python Local (Zero IA)<br/>Boletim 0/1 + GO/NO-GO + Histórico JSONL"]
    H["GATE HUMANO<br/>Teto absoluto de 2 rodadas (exit 6)<br/>Docs-First + Recibo SHA-256 na R2+ (exit 7)"]

    L --> G --> R --> S
    S -->|"Catraca: 1º teste no Guard • 2º recorrente (>=2 runs) melhora Learn"| L
    S -.->|"NO-GO após Rodada 2"| H
```

---

## Principais Recursos (`v1.1`)

* **100% Global e Portável:** instale uma única vez em `~/.gemini/config/skills/harness-gate/` e use em qualquer repositório (zero acoplamento).
* **Duas velocidades (`quick` e `deep`):**
  * `quick`: uso diário e pré-commit (`Guard` determinístico + 1 chamada Codex CLI + `Score` binário `0/1`).
  * `deep`: marcos, mudanças multi-módulo ou pré-deploy (`Guard` completo com `--require-tests` + fatias ortogonais isoladas + Juiz Consolidador em 4 baldes fechados + `Score` longitudinal).
* **Blindagem mecânica do `Docs-First` (`scripts/docs_brief_gate.py` — novo na `v1.1`):**
  * **`plan`:** divide automaticamente os achados do Codex por arquivo/pasta em lotes (`<= 4` achados), injeta o mandato de **Auditor Crítico de Soluções** (`KEEP_SUGGESTED` vs `REPLACE_WITH_STRUCTURAL`) em cada `batch_k_prompt.md` e acende `[SPIRAL ALERT]` automático para arquivos reincidentes (`recurring_files`).
  * **`assemble`:** audita cobertura 100% dos achados, URLs reais (rejeitando placeholders), vereditos estruturados e `tool_calls` reais no `transcript.jsonl` (`search_web` ou MCPs oficiais de docs, zero escrita, modo portátil `--transcript-mode auto|strict|off`), emitindo `<SCRATCH>/docs_brief_r<N>.receipt.json` com SHA-256.
* **Travas mecânicas compartilhadas (`scripts/gate_common.py`):**
  * `exit 0` — `GO` (aprovado);
  * `exit 1` — `NO-GO` (falha de `Guard` ou bloqueadores `P0`/`P1`);
  * `exit 2` — argumento/caminho inválido (ex.: `--out`, `--docs-brief` ou `--history-dir` dentro do repositório);
  * `exit 5` — resposta do Codex fora do JSON Schema local;
  * `exit 6` — **teto absoluto de 2 rodadas** atingido sem `--human-override` (força *Human Gate*);
  * `exit 7` — **trava `Docs-First`** na Rodada 2+ sem `.receipt.json` SHA-256 íntegro (bloqueia brief escrito na mão, adulterado em 1 byte ou incompatível com `--prev-review-json`) nem `--trivial-fix-reason` estrito (`>= 12` chars e diff real `<= 2` linhas em 1 arquivo).
* **Anti-*tampering* determinístico (`score_gate.py guard`):** detecta deleção de testes (`+++ /dev/null`), `skip`, `assert True`, arquivos de teste não rastreados com atalhos, alteração de arquivos protegidos, módulos acima do limite e gera lacre `working_tree_sha256` validado no `Score`.
* **Avaliação de agentes de IA (`--agent-eval-*` + `--require-agent-eval`):** pontuação binária `0/1` para os 4 padrões oficiais do Google (*tool use*, *trajectory*, *multi-turn*, *handoff*).

---

## Instalação em 2 Passos

### Pré-requisitos
* **Python 3.10+** no `PATH` (zero dependências externas — 100% biblioteca padrão)
* **Git** no `PATH`
* **Node.js / npm** (para instalar a Codex CLI oficial)
* **Google Antigravity** + assinatura **ChatGPT (Plus/Pro/Team)** para autenticar a Codex CLI

### Passo 1 — Instalar e autenticar a Codex CLI oficial
```bash
npm install -g @openai/codex
codex login
codex doctor --summary --ascii
```
*(Escolha **"Sign in with ChatGPT"** para usar a cota do seu plano sem chave de API avulsa.)*

### Passo 2 — Instalar a skill global no Antigravity

**Windows (PowerShell):**
```powershell
git clone https://github.com/jcstudiohub/harness-gate-antigravity-codex.git
Copy-Item -Recurse -Force ".\harness-gate-antigravity-codex\harness-gate" "$env:USERPROFILE\.gemini\config\skills\harness-gate"
```

**macOS / Linux:**
```bash
git clone https://github.com/jcstudiohub/harness-gate-antigravity-codex.git
mkdir -p ~/.gemini/config/skills
cp -R ./harness-gate-antigravity-codex/harness-gate ~/.gemini/config/skills/harness-gate
```

Opcionalmente, copie [`AGENTS.example.md`](./AGENTS.example.md) para a raiz do seu projeto como `AGENTS.md` e preencha o comando real de testes do seu repositório.

---

## Como Usar no Dia a Dia

No chat do Antigravity, dentro de qualquer projeto:
* **Fechamento rápido (dia a dia / pré-commit):** *"Rode `/harness-gate` no modo `quick` nas mudanças atuais."*
* **Auditoria profunda (marcos / multi-módulo / pré-deploy):** *"Rode `/harness-gate` no modo `deep`."*
* **Higiene de cota (ChatGPT Plus — janela de 5h):** em checks `quick` rotineiros, você pode pedir `--effort medium` (ou modelo leve como `gpt-6-luna`) e reservar `--effort high` (`gpt-6.2-sol` / `gpt-6.3-astra`) para revisões críticas e `deep`.

---

## Documentação e Estrutura do Repositório

* **[Cartilha Prática Completa (`docs/cartilha_harness_gate.md`)](./docs/cartilha_harness_gate.md)** — explicação em linguagem acessível + referência técnica fiel + caso prático completo passo a passo (ideal para não-técnicos e equipes).
* **[`AGENTS.example.md`](./AGENTS.example.md)** — modelo enxuto pronto para copiar para qualquer projeto.
* **[`harness-gate/SKILL.md`](./harness-gate/SKILL.md)** — especificação completa da skill global.
* **[`harness-gate/scripts/`](./harness-gate/scripts/)** — `docs_brief_gate.py`, `gate_common.py`, `run_codex_review.py` e `score_gate.py`.
* **[`harness-gate/schemas/`](./harness-gate/schemas/)** — `quick_review.schema.json`, `slice_egdp.schema.json` e `verdict_policy.schema.json`.

---

## Licença

Distribuído sob a licença **MIT**. Veja [`LICENSE`](./LICENSE) para detalhes.
