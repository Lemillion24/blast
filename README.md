# BLAST — Security Monitoring TUI + AI Agent

> **B**ehavior & **L**ive **A**udit **S**ecurity **T**ool

Monorepo de monitoring système orienté sécurité avec **agent IA multi-LLM**.

## Architecture 3 couches

```
┌──────────────────────────────────────────────────────────────────┐
│  🖥  RESTITUTION (BlastTui/)                                    │
│  Interface TUI Go (Bubbletea) — pure présentation               │
│  Envoie les événements à l'agent via agentapi.Client             │
├──────────────────────────────────────────────────────────────────┤
│  🧠  CERVEAU ANALYTIQUE (agent/)                                │
│  Orchestrateur + 5 sub-agents spécialisés                       │
│  LLM-agnostique : GPT-4o, Claude, Ollama, OpenRouter            │
│  Analyse différentielle de l'arbre des processus                │
├──────────────────────────────────────────────────────────────────┤
│  🔬  SONDEURS BAS NIVEAU (BlastTui/internal/ + probes/)         │
│  monitor, network, security (Go) — collecte brute               │
│  process_monitor, memory_scanner (C++) — bas niveau             │
└──────────────────────────────────────────────────────────────────┘
```

## Structure du monorepo

```
blast/
├── BlastTui/                    # 🖥  TUI Go (restitution)
│   ├── cmd/blast/               #   CLI cobra
│   ├── internal/tui/            #   Interface Bubbletea
│   ├── internal/monitor/        #   Sondes CPU/RAM/Disk
│   ├── internal/network/        #   Sondes connexions réseau
│   ├── internal/security/       #   Règles YARA + YAML
│   ├── internal/forensic/       #   Timeline + export
│   ├── internal/alerts/         #   Notifications multi-canaux
│   ├── internal/agentapi/       #   Client Go → agent IA
│   └── config/ rules/ logs/ exports/
│
├── agent/                        # 🧠 Agent IA (Python)
│   ├── api/                     #   FastAPI REST
│   ├── llm/                     #   OpenAI, Claude, Ollama, OpenRouter
│   ├── orchestrator/            #   Chef d'orchestre
│   ├── sub_agents/              #   5 agents spécialisés
│   └── shared/models/           #   Contrats Pydantic
│
├── probes/                       # 🔬 Sondes C++ (à venir)
│
├── Makefile                      # build, test, lint, dev
├── docker-compose.yml            # Redis + Ollama
├── .env.example                  # Configuration LLM
└── scripts/dev.sh                # Lancement tout-en-un
```

## Démarrage rapide

```bash
# 1. Cloner
git clone https://github.com/Lemillion24/blast.git
cd blast

# 2. Lancer l'agent IA
source agent/.venv/bin/activate
pip install -r agent/requirements.txt  # ou : uv sync
PYTHONPATH="$PWD" python3 -m uvicorn agent.api.server:app --host 0.0.0.0 --port 8080

# 3. Lancer la TUI (autre terminal)
cd BlastTui && go run ./cmd/blast/

# 4. Ou tout en un
./scripts/dev.sh
```

## Agents d'analyse

| Agent | Rôle | Règles |
|-------|------|--------|
| **surveillance** | Métriques CPU/RAM/Disk | Seuils > 90%, processus anormaux |
| **log_analyzer** | Logs structurés | Patterns d'intrusion, erreurs |
| **malware_detector** | Analyse différentielle arbre process | Relations parent-enfant suspectes, faux processus |
| **network_analyzer** | Connexions réseau | Reverse shells, ports backdoor |
| **forensic** | Corrélation multi-source | Timeline + corrélation croisée |

## LLM supportés

| Provider | Commande | Modèle par défaut |
|----------|----------|-------------------|
| OpenAI | `OPENAI_API_KEY=sk-...` | `gpt-4o` |
| Claude | `ANTHROPIC_API_KEY=sk-...` | `claude-sonnet-4-20250514` |
| Ollama | Service local sur `:11434` | `llama3.2:latest` |
| OpenRouter | `OPENROUTER_API_KEY=...` | `qwen/qwen-2.5-72b-instruct` |

## Phases de développement

- ✅ **Phase 1** — Fondations TUI Go
- ✅ **Phase 2** — Réseau sans capture
- ✅ **Phase 3** — Sécurité YARA + règles YAML
- ✅ **Phase 4** — Agent IA (API, LLM, orchestrateur, sub-agents)
- 🔄 **Phase 5** — Capture réseau + Daemon
- ⏳ **Phase 6** — Forensic, tests, Windows

## Licence

MIT
