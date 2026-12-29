# Regras Permanentes do Projeto — <NOME_DO_PROJETO>

> Modelo enxuto (~35 linhas) compatível tanto com **Google Antigravity** quanto com **OpenAI Codex CLI**. Copie para a raiz do seu repositório como `AGENTS.md` e substitua os placeholders `<...>`.

## 1. Pilha e Versões (Fonte da Verdade = Ambiente Real)
Nunca presuma versões de memória. Verifique sempre a versão realmente instalada no ambiente (`package.json`, `requirements.txt` / lockfile) e confronte com a documentação oficial primária antes de propor mudanças.
- **Pilha principal:** `<ex.: Python 3.12, FastAPI, Pydantic, pytest / TypeScript, Next.js, Vitest>`

## 2. Convenções e Disciplina de Edição
- **Modularidade:** mantenha módulos ativos enxutos (`<= 600` linhas) e com responsabilidade única.
- **Anti-hardcode:** proibido hardcode de casos pontuais ou cadeias `if/elif` em cascata para mascarar sintomas.
- **Protocolo Pós-Revisão / Pós-Falha de `Guard` (Antigravity):** seguir `/harness-gate` como fonte única do runbook (`Docs-First`, ondas separadas `Wave A/B`, travas mecânicas `exit 6`/`exit 7` e catraca `Learn`).
- **Orquestração (Antigravity) & Higiene de Contexto:** manter a thread principal limpa — delegar pesquisa oficial a subagentes somente leitura (`research`), edições multi-arquivo a subagentes focados por domínio e revisões ao `/harness-gate`.
- **Escopo:** preserve interfaces públicas e trabalho prévio não relacionado do usuário.

## 3. Loop de Verificação, Comandos Reais e Segurança
Nunca invente scripts ou flags; derive sempre dos comandos reais abaixo:
- **Suíte offline completa:** `<ex.: pytest tests/ -q --tb=short  ou  npm test>`
- **Teste direcionado:** `<ex.: pytest <caminho_do_teste> -q --tb=short>`
- **Lint / Type-check (se aplicável):** `<ex.: ruff check .  ou  npm run lint>`
- **Higiene Git:** `git status -sb`, `git diff --stat`, `git diff --check`
- **Portão unificado de qualidade (`/harness-gate` — `Learn -> Guard -> Review -> Score`):**
  - **Modo `quick` (tarefas, correções e pré-commit):** rodar `Guard` com a suíte offline acima antes de declarar entrega de código; `Review` (Codex CLI `read-only` + QA visual `browser` se houver UI) e `Score` seguem `/harness-gate`.
  - **Modo `deep` (pré-marco, pré-deploy ou mudanças multi-módulo):** usar fatiamento dinâmico ou as lentes abaixo:
    - **A (Estado, Persistência & Custos):** `<arquivos/pastas>`
    - **B (Lógica de Negócio & Transformações):** `<arquivos/pastas>`
    - **C (Segurança, Validação & Resiliência):** `<arquivos/pastas>`
    - **D (Integração, Entrypoints & Testes):** `<arquivos/pastas>`
- **Travas de `Guard` e Avaliação de Agentes (`Score`):**
  - **Anti-*tampering*:** proibido enfraquecer asserções, adicionar `skip`, usar `assert True` ou alterar arquivos de gate/hook/config sem autorização explícita.
  - **Se este projeto construir agentes de IA (opcional):** em mudanças de ferramentas, memória ou handoffs, exigir `--require-agent-eval` em `score_gate.py` com `--agent-eval-tool-use`, `--agent-eval-trajectory`, `--agent-eval-multi-turn` e `--agent-eval-handoff` (`pass`/`fail`, mocks offline).
- **Custos e segurança:** modo offline (`R$ 0,00` nuvem) por padrão — nunca dispare chamadas pagas sem autorização explícita. Mantenha segredos fora de código e logs.
