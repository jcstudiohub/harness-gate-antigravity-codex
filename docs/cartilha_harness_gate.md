# Cartilha Prática — `harness-gate` (`Learn → Guard → Review → Score`)

> **Guia em linguagem acessível + referência técnica fiel** de como construímos uma esteira global de qualidade para agentes de IA unindo **Google Antigravity (Gemini)** + **Scripts Determinísticos Locais (Zero IA)** + **OpenAI Codex CLI oficial** (via assinatura ChatGPT Plus, sem chave de API avulsa).

---

## 1. Visão Geral em 1 Minuto: O que construímos e por quê?

Criar uma demonstração rápida com um agente de Inteligência Artificial leva poucos minutos. O desafio real é fazer esse agente trabalhar com confiabilidade todos os dias — sem inventar soluções quebradas, sem apagar testes que falharam para "fingir que passou" e sem entrar em ciclos infinitos de correção.

> [!IMPORTANT]
> **A tese central (inspirada no guia prático do Google Cloud Tech):** *"Um prompt é só um conselho. Um modelo bom dentro de um ótimo sistema de controle (harness) vence um modelo excelente solto dentro de um sistema fraco."*
>
> **Em bom português:** não basta pedir com educação para a IA ter cuidado — é preciso cercar o trabalho dela com **travas mecânicas automáticas**, um **fiscal independente de outra família de modelos** e um **boletim objetivo de aprovação**.

**O pulo do gato da nossa arquitetura:**
- **Google Antigravity (Gemini)** atua como **construtor e orquestrador**;
- **Scripts Python locais (Zero IA, Zero Cota)** executam os portões mecânicos (`Guard`) e calculam o boletim binário `0/1` (`Score`);
- **OpenAI Codex CLI oficial (`0.180.0`)**, autenticada na assinatura do ChatGPT Plus, entra sob demanda como **auditor externo** em contexto 100% zerado e estritamente somente leitura (`-s read-only`, `--ephemeral`, `--no-read-memories`).

```mermaid
flowchart LR
    L["1. LEARN<br/>Antigravity (Host)<br/>AGENTS.md + Skill sob demanda"]
    G["2. GUARD<br/>Python Local (Zero IA)<br/>Testes + Anti-tampering + Lacre SHA-256"]
    R["3. REVIEW<br/>Codex CLI (Somente Leitura)<br/>Contexto zerado + QA visual browser"]
    S["4. SCORE<br/>Python Local (Zero IA)<br/>Boletim 0/1 + GO/NO-GO + Histórico JSONL"]
    H["GATE HUMANO<br/>Teto absoluto de 2 rodadas (exit 6)<br/>Docs-First obrigatório na R2+ (exit 7)"]

    L --> G --> R --> S
    S -->|"Catraca: 1º teste no Guard • 2º recorrente (>=2 runs) melhora Learn"| L
    S -.->|"NO-GO após Rodada 2"| H
```

---

## 2. Dicionário Traduzido: Do "Tecniquês" para o Português Claro

| Termo Técnico | Em Bom Português (Analogia) | Por que existe na nossa estrutura |
| :--- | :--- | :--- |
| **`Harness`** | A "oficina equipada" em volta do motor da IA (ferramentas, travas, regras e processos). | Transforma um modelo genérico em um processo previsível e auditável. |
| **`Skill` + *Progressive Disclosure*** | Um "manual de bolso" que só é aberto na página certa, na hora em que o serviço exige. | Evita entupir a memória da IA com textos longos que ela não precisa agora (zero inchaço de contexto). |
| **`AGENTS.md`** | O "cartão de visita" enxuto de cada projeto (regras da casa e comandos reais). | Lido automaticamente tanto pelo Antigravity quanto pela Codex CLI ao entrar na pasta. |
| **Sandbox `-s read-only`** | Modo "só olhar, proibido encostar" imposto pelo próprio programa da OpenAI. | Garante tecnicamente que o auditor Codex nunca altere nem apague arquivos do seu projeto. |
| **`--ephemeral` + `--no-read-memories`** | Sala de auditoria limpa: o fiscal entra sem memórias antigas e não deixa rastro. | Impede vazamento de conversas anteriores e evita poluir o histórico do Codex Desktop. |
| **`JSON Schema` + `EGDP`** | Formulário fechado onde o fiscal precisa provar o erro (arquivo + linha + trecho) **antes** de dizer se é grave. | Impede pareceres vagos, alucinações ou críticas de gosto pessoal disfarçadas de erro grave. |
| **`Anti-tampering`** | Detector de "cola" ou "atalho": flagra se a IA apagou um teste, pôs `skip` ou trocou uma checagem por `assert True`. | Impede o agente de burlar testes para entregar um falso sinal verde. |
| **Teste-Catraca (*Ratchet*)** | Trava mecânica que só gira para frente: todo bug sério corrigido vira um teste permanente. | Garante que o mesmo defeito nunca mais volte em atualizações futuras. |
| **`Scorecard` Binário `0/1`** | Boletim objetivo de "passou (`1`) ou falhou (`0`)" em vez de nota subjetiva de 0 a 10. | Elimina subjetividade e gera veredito claro: **`GO`** ou **`NO-GO`**. |
| **`Exit Codes` (`0/1/2/5/6/7`)** | Códigos numéricos de parada automática devolvidos pelos scripts Python. | Impõem travas reais: `0`=GO, `1`=NO-GO, `2`=caminho inválido, `5`=schema inválido, `6`=teto de 2 rodadas, `7`=faltou `Docs-First`. |
| **`Docs-First` (`docs_brief`)** | Obrigação de consultar a documentação oficial **antes** de corrigir um erro e registrar o resumo em arquivo. | Evita que a IA "chute de memória" ou empilhe remendos locais em vez de atacar a causa raiz. |
| **`Human Gate`** | O "freio de emergência" que devolve a decisão para você após no máximo 2 rodadas de revisão. | Impede loops infinitos de correção e protege a sua cota de 5 horas do ChatGPT Plus. |

---

## 3. Onde Mora Cada Peça: Mapa dos 8 Arquivos Construídos

Separamos tudo em **7 arquivos GLOBAIS** (funcionam automaticamente em qualquer projeto) e **1 arquivo DE PROJETO** (`AGENTS.md`):

| Arquivo / Local | Escopo | Papel Técnico + Explicação Simples |
| :--- | :---: | :--- |
| `~/.gemini/config/skills/harness-gate/SKILL.md` *(117 linhas)* | **Global** | Manual oficial da esteira. Orienta o Antigravity nos modos `quick` (dia a dia) e `deep` (marcos), no protocolo de remediação e no contrato de relatório honesto. |
| `.../scripts/gate_common.py` | **Global** | Cofre único de travas compartilhado em Python: teto absoluto de 2 rodadas (`exit 6`), `Docs-First` obrigatório na R2+ (`exit 7`), bloqueio de escrita dentro do repo (`exit 2`), fingerprint `working_tree_sha256` e validador local de JSON Schema. |
| `.../scripts/run_codex_review.py` | **Global** | Mensageiro blindado para a `codex-cli 0.180.0`: evita travamentos no Windows PowerShell, usa `--effort` nativo, `--no-read-memories`, `-s read-only`, `--ephemeral`, `--output-schema` e valida localmente a resposta (`exit 5`). |
| `.../scripts/score_gate.py` | **Global** | Fiscal mecânico (`guard`), boletim `0/1` + histórico fora do Git (`score`) e tendência (`trend`). Zero IA e zero cota Codex. |
| `.../schemas/quick_review.schema.json` | **Global** | Formulário fechado para revisões rápidas (`quick`) com evidência antes da severidade. |
| `.../schemas/slice_egdp.schema.json` | **Global** | Formulário das fatias ortogonais isoladas da auditoria profunda (`deep`). |
| `.../schemas/verdict_policy.schema.json` | **Global** | Formulário do Juiz Consolidador (`deep`), separando achados em 4 baldes fechados (`blocker_in_scope`, `deferred_out_of_scope`, `waived_in_scope`, `advisory_p2`). |
| `<projeto>/AGENTS.md` *(~40 linhas)* | **Projeto** | Mapa enxuto específico de cada repositório (comandos reais de teste, regras de negócio e lentes de auditoria). Lido tanto pelo Antigravity quanto pelo Codex CLI. |

> [!TIP]
> **Por que isso não incha o contexto da IA?** O `AGENTS.md` tem apenas ~40 linhas (~5 KB) e a `SKILL.md` tem **117 linhas (~11,6 KB)**, carregadas **somente sob demanda** quando você aciona `/harness-gate`. Os scripts Python e os 3 schemas **nunca** ocupam tokens da janela de conversa.

---

## 4. Os 4 Pilares por Dentro

### Pilar 1 — `LEARN` (Contexto Enxuto, Memória e Reutilização)
- **Problema resolvido:** amnésia entre sessões e *context rot* (entupir a memória da IA com manuais gigantes).
- **Como funciona:** `AGENTS.md` enxuto + skill global carregada sob demanda (*progressive disclosure*) + histórico de cada projeto salvo fora do Git em `~/.gemini/config/skills/harness-gate/history/<nome_hash>.jsonl` (com hash único do caminho para projetos com mesmo nome de pasta não colidirem).

### Pilar 2 — `GUARD` (Portões Determinísticos — Zero IA, Zero Cota)
- **Problema resolvido:** excesso de otimismo da IA e tentativas de "burlar" testes.
- **Como funciona:** antes de chamar o Codex, `score_gate.py guard` roda higiene do Git (`diff --check` + `--cached --check`), testes reais (`--require-tests`), detector anti-*tampering* (deleção de testes `+++ /dev/null`, `skip`, `assert True`, arquivos de teste novos com atalhos), inspeção de hooks (`--hooks-baseline` opcional), limite de linhas por módulo e gera um **lacre digital (`working_tree_sha256`)**. Falhou 3 vezes seguidas? Para e entrega o erro cru ao humano.

### Pilar 3 — `REVIEW` (Crítica Independente via Codex CLI + QA Visual)
- **Problema resolvido:** bugs sutis de lógica, segurança e interface que passam nos testes unitários.
- **Como funciona:** o Antigravity (Gemini) nunca revisa o próprio código — chama o **Codex CLI** (`gpt-6.2-sol` / `gpt-6.3-astra`) em contexto zerado (`--no-read-memories`, `--ephemeral`) e somente leitura (`-s read-only`). Quando há tela/UI, o Antigravity executa QA visual no navegador real (`browser`).
  - **Modo `quick`:** 1 revisão focada para o dia a dia (use `--effort medium` ou `gpt-6-luna` se a janela de 5h do ChatGPT Plus apertar).
  - **Modo `deep`:** fatias ortogonais isoladas + Juiz Consolidador no `gpt-6.3-astra` (`--effort high`) para marcos ou mudanças grandes.

### Pilar 4 — `SCORE` (Boletim Binário `0/1`, Histórico e 4 Padrões de Agentes)
- **Problema resolvido:** regressões silenciosas ao longo das semanas.
- **Como funciona:** `score_gate.py score` valida o lacre `guard_fresh` (`repo` + `HEAD` + `working_tree_sha256`), valida o JSON do Codex contra o schema local, verifica `weakened_tests_detected` / `boundary_checks`, emite veredito binário **`GO` / `NO-GO`** e persiste no JSONL. Para repositórios que desenvolvem agentes de IA (por exemplo, projetos baseados em Google ADK ou outros frameworks de agentes), suporta os **4 padrões oficiais do Google** via `--require-agent-eval` + `--agent-eval-tool-use`, `--agent-eval-trajectory`, `--agent-eval-multi-turn`, `--agent-eval-handoff` (`pass`/`fail`, registrados como `0/1`).

---

## 5. Caso Prático Completo: A Esteira Funcionando na Vida Real

> [!NOTE]
> **Cenário Hipotético:** *"Loja Online — Adicionar uma regra de cupom automático de 15% para clientes com mais de 3 compras."*

```mermaid
flowchart TD
    A["1. LEARN<br/>Antigravity lê AGENTS.md e cria regra do cupom de 15%"]
    B["2. GUARD R1 (Zero IA)<br/>Testes + Anti-tampering + Lacre SHA-256 → PASSOU"]
    C["3. REVIEW R1 (Codex CLI read-only)<br/>Acha 1 P1 (cupom aplicado 2x) + 1 P2 (nome confuso)"]
    D["4. SCORE R1 → NO-GO<br/>Grava histórico JSONL e bloqueia entrega"]
    E["5. DOCS-FIRST (Helium High)<br/>research consulta doc oficial → orquestrador grava docs_brief_r1.md<br/>(Sem ele: exit 7)"]
    F["6. WAVE A (Subagente P0/P1)<br/>Corrige cupom duplo + cria teste-catraca → Guard PASSA"]
    G["7. WAVE B (Subagente P2 separado)<br/>Ajusta P2 cirúrgico (estrutural só pós-GO) → Guard PASSA"]
    H["8. REVIEW R2 DELTA (Codex CLI)<br/>--round 2 --docs-brief docs_brief_r1.md"]
    I{"9. SCORE R2<br/>Veredito?"}
    GO["GO (100%)<br/>Liberado para commit/PR • Alimenta Learn"]
    HG["HUMAN GATE (NO-GO R2)<br/>human_gate_required: true<br/>Rodada 3 bloqueada com exit 6"]

    A --> B --> C --> D --> E --> F --> G --> H --> I
    I -->|"0 bloqueadores"| GO
    I -->|"Ainda há P0/P1"| HG
```

1. **Etapa 1 — `LEARN`:**
   - *Nos bastidores:* Antigravity lê o `AGENTS.md`, escreve a regra do cupom de 15% e cria os primeiros testes.
   - *Em bom português:* o carpinteiro lê a planta baixa antes de cortar a madeira, sem carregar 500 páginas inúteis.
2. **Etapa 2 — `GUARD` Rodada 1 (Zero IA):**
   - *Nos bastidores:* `score_gate.py guard` roda os testes reais, verifica higiene do Git, confirma que nenhum teste foi burlado e gera o lacre `working_tree_sha256` → **`guard_passed: true`**.
   - *Em bom português:* inspeção mecânica básica — luzes acendem, freios funcionam e ninguém desligou o alarme do painel. Custo de Codex até aqui: **zero**.
3. **Etapa 3 — `REVIEW` Rodada 1 (Fiscal Externo Codex CLI):**
   - *Nos bastidores:* `run_codex_review.py` envia o diff ao Codex (`gpt-6.2-sol`, `-s read-only`, `--ephemeral`, `--no-read-memories`). O Codex encontra **1 `P1`** (recarregar o carrinho aplica 15% duas vezes!) e **1 `P2`** (nome de variável confuso), provando arquivo e linha antes de dar severidade.
   - *Em bom português:* um auditor de outra empresa entra com prancheta na mão, sem apego ao código, e flagra na hora o erro que daria prejuízo.
4. **Etapa 4 — `SCORE` Rodada 1:**
   - *Nos bastidores:* `score_gate.py score` valida o lacre fresco e o schema JSON, registra 1 bloqueador `P1` → **`NO-GO`** no histórico JSONL fora do Git.
   - *Em bom português:* semáforo vermelho automático — sem "jeitinho" para passar com bug grave aberto.
5. **Etapa 5 — Remediação em Ondas (`Docs-First → Wave A → Guard → Wave B → Guard`):**
   - *Nos bastidores:* (a) `research` (`Helium High`, somente leitura) consulta a documentação oficial e retorna o parecer → **orquestrador grava** `<SCRATCH>/docs_brief_r1.md` fora do repo; (b) mediante aprovação, **Wave A** (subagente dedicado) corrige o `P1` + adiciona **teste-catraca permanente** → `Guard` passa; (c) **Wave B** (outro subagente separado) trata o `P2` cirúrgico (ou deixa `P2` estruturais para depois do `GO`) → `Guard` roda de novo garantindo zero quebra.
   - *Em bom português:* primeiro consulta o manual do fabricante; depois um especialista conserta o vazamento e cria uma trava permanente; só depois outro faz o acabamento sem quebrar o conserto.
6. **Etapa 6 — `REVIEW` Rodada 2 (`Delta`) + `SCORE` Final:**
   - *Nos bastidores:* `run_codex_review.py --round 2 --docs-brief <SCRATCH>/docs_brief_r1.md` + `score_gate.py score --round 2 ...` (sem o brief, ambos travam mecanicamente com **`exit 7`**!). O Codex confirma `P1` fechado sem regressão → **`GO (100%)`**.
   - *E se a Rodada 2 ainda desse `NO-GO`?* O `score_gate.py` marca `human_gate_required: true`, qualquer tentativa de Rodada 3 trava com **`exit 6`** (salvo `--human-override`) e o volante volta para você — **zero loop infinito**.
7. **Etapa 7 — Fechamento (`Score → Learn`):**
   - *Nos bastidores:* se a mesma categoria de defeito aparecer em `>= 2` execuções distintas (`recurring_categories`), entra na pauta: **1º** fortalecer o `Guard`, **2º** ajustar 1 linha no `AGENTS.md` / skill.

---

## 6. Guia Rápido de Uso & Checklist para Publicar no GitHub

### Uso no dia a dia
- **Dia a dia / pré-commit:** peça `/harness-gate quick` (use `--effort medium` ou `gpt-6-luna` se a janela de 5h do ChatGPT Plus estiver apertada).
- **Marcos / grandes mudanças / pré-live pago:** peça `/harness-gate deep` (`--effort high`, fatias ortogonais + Juiz Consolidador `gpt-6.3-astra`).
- **Qualquer projeto novo:** basta ter um `AGENTS.md` curto com os comandos reais do projeto e acionar `/harness-gate`.

### Instalação rápida em 2 passos
```bash
npm install -g @openai/codex && codex login
# Copie a pasta harness-gate/ para ~/.gemini/config/skills/harness-gate/
```
