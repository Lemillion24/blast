# BLAST — Security Monitoring TUI + AI Agent

> **B**ehavior & **L**ive **A**udit **S**ecurity **T**ool

Monorepo de monitoring système orienté sécurité avec TUI Go, stockage forensic
SQLite et agent analytique multi-LLM optionnel.

## Architecture 3 couches

```
┌──────────────────────────────────────────────────────────────────┐
│  🖥  RESTITUTION (BlastTui/)                                    │
│  Interface TUI Go (Bubbletea) — pure présentation               │
│  Envoie les événements à l'agent via agentapi.Client             │
├──────────────────────────────────────────────────────────────────┤
│  🧠  CERVEAU ANALYTIQUE (agent/)                                │
│  Orchestrateur + 5 analyseurs heuristiques spécialisés          │
│  LLM-agnostique : GPT-4o, Claude, Ollama, OpenRouter            │
│  Analyse différentielle de l'arbre des processus                │
├──────────────────────────────────────────────────────────────────┤
│  🔬  SONDEURS BAS NIVEAU (BlastTui/internal/ + probes/)         │
│  monitor, network, security (Go) — collecte brute               │
│  probes C++ réservées pour une phase ultérieure                 │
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
├── docs/api/agent-v1.md           # Contrat HTTP de l'agent
└── scripts/dev.sh                # Lancement tout-en-un
```

## Démarrage rapide

```bash
# 1. Cloner
git clone https://github.com/Lemillion24/blast.git
cd blast

# 2. Installer l'agent (Python 3.13+ et uv requis)
cp .env.example .env
# Renseigner au minimum BLAST_API_KEY et le fournisseur LLM dans .env
make agent

# 3. Lancer l'agent, lié uniquement à localhost
cd agent
.venv/bin/python -m uvicorn api.server:app --host 127.0.0.1 --port 8080

# 4. Lancer la TUI (autre terminal)
cd ../BlastTui && go run ./cmd/blast/

# Ou tout en un depuis la racine
make dev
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
- ✅ **Phase 5** — Daemon, santé HTTP et collecte persistante
- ✅ **Phase 6** — SQLite, exports JSON/CSV/STIX/HTML et tests de base
- ⏳ **Plus tard** — Capture paquet, probes C++ et support Windows

## Licence

MIT
