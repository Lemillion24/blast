# Plan d'implémentation — Agent IA BLAST

## Vision : Architecture à 3 couches strictement séparées

```
┌──────────────────────────────────────────────────────────────────┐
│                     RESTITUTION (frontend)                       │
│  Interface utilisateur : TUI (Go/Bubbletea existant),            │
│  Dashboard web (futur), notifications, exports                   │
│  ★ Ne contient AUCUNE logique métier                             │
├──────────────────────────────────────────────────────────────────┤
│                     CERVEAU ANALYTIQUE (AI)                      │
│  Orchestrateur + sub-agents spécialisés                          │
│  LLM-agnostic : GPT, Claude, Ollama, OpenRouter                  │
│  Analyse différentielle des arbres de processus                  │
│  ★ Décide, analyse, détecte → envoie des résultats structurés   │
├──────────────────────────────────────────────────────────────────┤
│                     SONDEURS BAS NIVEAU (probes)                 │
│  Code existant : monitor, network, security, forensic            │
│  + Nouveaux : sondes C++ pour bas niveau, hooks kernel           │
│  ★ Collecte, parse, remonte → n'analyse JAMAIS                  │
└──────────────────────────────────────────────────────────────────┘
```

**Règle d'or immuable :** Chaque couche est un projet indépendant, communique
uniquement par API/contrats typés. Pas d'appels directs, pas de couplage.

---

## 1. Structure du monorepo

```
blast/                                     # Racine du monorepo
├── BlastTui/                              # [EXISTANT] TUI Go (restitution)
│   ├── cmd/blast/                         #   Point d'entrée CLI
│   ├── internal/                          #   Packages internes
│   │   ├── tui/                           #     Interface Bubbletea
│   │   ├── monitor/                       #     Sondes CPU/RAM/Disk/processus
│   │   ├── network/                       #     Sondes connexions réseau
│   │   ├── security/                      #     Sondes YARA + règles YAML
│   │   ├── forensic/                      #     Timeline + export
│   │   ├── alerts/                        #     Alertes multi-canaux
│   │   └── agentapi/                      #   [NOUVEAU] Client API → cerveau
│   │                                       #     (appels REST/gRPC vers l'agent)
│   ├── config/blast.yaml                  #   [EXISTANT] Configuration
│   ├── rules/                             #   [EXISTANT] Règles YARA/YAML
│   ├── logs/                              #   [EXISTANT] Logs
│   └── exports/                           #   [EXISTANT] Exports forensic
│
├── agent/                                 # [NOUVEAU] Cerveau analytique
│   ├── orchestrator/                      # Chef d'orchestre (Python)
│   │   ├── main.py                        #   Point d'entrée
│   │   ├── agent_manager.py               #   Cycle de vie des sub-agents
│   │   ├── task_router.py                 #   Routage intelligent des tâches
│   │   ├── context_manager.py             #   Gestion du contexte LLM
│   │   └── config.py                      #   Configuration agent
│   │
│   ├── sub_agents/                        # Agents spécialisés
│   │   ├── surveillance_agent/            #   Analyse métriques système
│   │   │   └── agent.py
│   │   ├── log_analyzer_agent/            #   Analyse logs structurés
│   │   │   └── agent.py
│   │   ├── malware_detector_agent/        #   Détection malwares par analyse
│   │   │   ├── agent.py                   #    différentielle arbre processus
│   │   │   └── differential_analyzer/     #   [C++] Analyse bas niveau
│   │   │       ├── src/
│   │   │       │   ├── main.cpp
│   │   │       │   ├── process_tree.cpp
│   │   │       │   └── memory_scanner.cpp
│   │   │       ├── include/
│   │   │       ├── CMakeLists.txt
│   │   │       └── bindings/              #   Liaison Python (pybind11)
│   │   │           └── pybind_module.cpp
│   │   ├── network_analyzer_agent/         #   Analyse trafic réseau
│   │   │   └── agent.py
│   │   └── forensic_agent/                #   Corrélation timeline
│   │       └── agent.py
│   │
│   ├── llm/                               # Abstraction LLM agnostique
│   │   ├── base.py                        #   Interface commune
│   │   ├── openai_client.py               #   GPT-4 / GPT-4o
│   │   ├── claude_client.py               #   Claude 3.5 Sonnet / Opus
│   │   ├── ollama_client.py               #   Modèles locaux (Llama, Mistral…)
│   │   └── openrouter_client.py           #   Routeur open-source
│   │
│   ├── api/                               # API REST (FastAPI)
│   │   ├── server.py                      #   Serveur ASGI
│   │   ├── routes.py                      #   Routes
│   │   └── schemas.py                     #   Pydantic models (contrats)
│   │
│   └── shared/                            # Partagé entre agents
│       ├── models/                        #   Types de données communs
│       │   ├── events.py
│       │   ├── alerts.py
│       │   └── process_tree.py
│       └── messaging/                     #   Communication inter-agents
│           ├── broker.py                  #   Message broker (RabbitMQ / Redis)
│           └── commands.py                #   Types de commandes
│
├── probes/                                # [NOUVEAU] Sondes bas niveau (C++)
│   ├── process_monitor/                   #   Capture arbre processus détaillée
│   │   ├── src/
│   │   ├── include/
│   │   └── CMakeLists.txt
│   ├── memory_scanner/                    #   Scan mémoire processus
│   │   ├── src/
│   │   ├── include/
│   │   └── CMakeLists.txt
│   └── syscall_hook/                      #   Hooks appels système (eBPF)
│       ├── src/
│       └── CMakeLists.txt
│
├── docs/                                  # Documentation
│   ├── architecture.md
│   ├── agent-communication.md
│   └── differential-analysis.md
│
├── scripts/                               # Scripts utilitaires
│   ├── setup.sh
│   └── dev.sh
│
├── Makefile                               # Automation globale
├── docker-compose.yml                     # Orchestration services
├── pyproject.toml                         # Python project config
└── README.md
```

---

## 2. Flux de données

```
 ┌─────────────┐    ┌─────────────────────────────────────────────┐
 │   Sondeurs   │    │           Cerveau Analytique                │
 │  (Go/C++)    │    │                                             │
 │              │    │  ┌─────────────────────────────────────┐    │
 │  monitor ────┤───→│  │  Orchestrator                       │    │
 │  network ────┤───→│  │  - Reçoit les events des sondes     │    │
 │  security ───┤───→│  │  - Route vers le bon sub-agent      │    │
 │  forensic ───┤───→│  │  - Agriège les résultats            │    │
 │  probes C++ ─┤───→│  │  - Décide si alerte → restitution   │    │
 │              │    │  └──────────┬──────────────────────────┘    │
 │              │    │             │                               │
 │   BlastTui   │    │  ┌──────────▼──────────┐  ┌─────────────┐  │
 │   (restit.)  │    │  │  Sub-agents          │  │    LLM      │  │
 │              │    │  │  - surveillance      │──│  GPT/Claude │  │
 │  TUI ◄───────┤────│  │  - log_analyzer      │  │  Ollama     │  │
 │  Web (futur) │    │  │  - malware_detector  │  │  OpenRouter │  │
 │              │    │  │  - network_analyzer   │  └─────────────┘  │
 └─────────────┘    │  │  - forensic           │                   │
                    │  └───────────────────────┘                   │
                    └─────────────────────────────────────────────┘
```

### Canaux de communication

| De | Vers | Protocole | Données |
|----|------|-----------|---------|
| Sondeurs (Go) → Cerveau | REST/WebSocket | Events structurés (StatsMsg, ConnectionsMsg, Alert) |
| Cerveau → Restitution (TUI) | REST | Alertes enrichies, recommandations, rapports |
| Orchestrateur → Sub-agents | Message Queue (Redis) | Tâches typées (Task[T]) |
| Sub-agents → LLM | HTTP (API) | Prompts + contexte → Réponses structurées |
| Probes C++ → Cerveau | gRPC / Unix Socket | Arbre processus, snapshots mémoire |

---

## 3. Stratégie de détection malware : Analyse différentielle de l'arbre des processus

### Principe
Au lieu de chercher des signatures statiques (obsolètes face aux malwares adaptatifs IA),
on compare des snapshots de l'arbre des processus à intervalles réguliers.

```
t=0    ┌─ init(1)─── systemd─── ...         ← Snapshot référence
        │
t=1    ┌─ init(1)─── systemd─── bash(1234)   ← Nouveau processus
        │                 └─── curl(1235)─── 10.0.0.1:4444
        │
        │  Δ = bash + curl + connexion sortante vers port inconnu
        │  → L'agent malware_detector analyse Δ avec LLM
        │  → "Comportement suspect : reverse shell probable (bash + curl
        │     vers IP externe port 4444, parent systemd inattendu)"
```

### Métriques différentielles collectées
  - **Nouveaux processus** (PID inconnu au snapshot précédent)
  - **Processus modifiés** (changement de nom, parent, état)
  - **Relations parent-enfant anormales** (ex: chrome → bash → python)
  - **Connexions réseau nouvelles** (PID ↔ socket non vu avant)
  - **Consommation mémoire/cpu anormale** (écart-type > 3σ)
  - **Processus masqués** (ex: `[kworker]` avec un PID suspect)
  - **Injection mémoire** (régions RWX anormales — sondes C++)

### Pipeline LLM
```
1. Collecter Δ (différences entre snapshots)
2. Formater en contexte structuré (JSON)
3. Prompt LLM : "Analyse ces différences, détecte les anomalies"
4. LLM retourne : { threat_level, confidence, reasoning, suggested_action }
5. Orchestrator décide : alerte ? action ? quarantine ?
```

---

## 4. Étapes d'implémentation

### Phase A — Fondations du monorepo
1. [ ] Créer la structure de dossiers (`agent/`, `probes/`, `scripts/`, `docs/`)
2. [ ] Écrire le `Makefile` racine (build tout le projet)
3. [ ] Configurer `pyproject.toml` avec Poetry ou UV
4. [ ] Écrire `docker-compose.yml` (Redis, Ollama, agent API)
5. [ ] Mettre en place le linting (ruff pour Python, clang-tidy pour C++)

### Phase B — APIs et contrats
6. [ ] Définir les schémas de données communs (`agent/shared/models/`)
7. [ ] Créer le serveur FastAPI (`agent/api/`)
8. [ ] Créer le client API Go dans `BlastTui/internal/agentapi/`
9. [ ] Connecter la TUI à l'agent API (envoi events, réception alertes enrichies)
10. [ ] Mettre en place Redis pour la communication inter-agents

### Phase C — Orchestrateur
11. [ ] Implémenter `agent_manager.py` (cycle de vie agents)
12. [ ] Implémenter `task_router.py` (routage intelligent)
13. [ ] Implémenter `context_manager.py` (gestion historique LLM)
14. [ ] Tests unitaires orchestrateur

### Phase D — Sub-agents
15. [ ] Agent surveillance (analyse métriques système avec LLM)
16. [ ] Agent log analyzer (logs structurés → patterns anormaux)
17. [ ] Agent malware detector (analyse différentielle)
18. [ ] Agent network analyzer (connexions suspectes enrichies)
19. [ ] Agent forensic (corrélation multi-source)

### Phase E — LLM Abstraction
20. [ ] Implémenter `llm/base.py` (interface commune)
21. [ ] OpenAI client
22. [ ] Claude client
23. [ ] Ollama client
24. [ ] OpenRouter client
25. [ ] Tests de résilience (fallback, retry, timeout)

### Phase F — Sondes C++ bas niveau
26. [ ] `process_monitor` : snapshot arbre processus détaillé
27. [ ] `memory_scanner` : scan mémoire processus (régions RWX, hooks)
28. [ ] `syscall_hook` : eBPF pour détection appels système anormaux
29. [ ] Bindings Python (pybind11) pour intégration sub-agents

### Phase G — Intégration finale
30. [ ] Mode daemon BLAST complet (orchestrateur + TUI)
31. [ ] Rechargement config à chaud
32. [ ] Tests d'intégration bout en bout
33. [ ] Documentation complète

---

## 5. Questions / besoins avant de commencer

| Sujet | Question |
|-------|----------|
| **LLM** | Quels modèles veux-tu supportés en priorité ? (GPT-4, Claude, Ollama, OpenRouter) |
| **Langue** | Les agents doivent-ils analyser les logs/outputs en français ou anglais ? |
| **Hébergement** | Où tourneront les agents ? Même machine que BLAST, serveur dédié, cloud ? |
| **Base de données** | Faut-il une BDD pour stocker l'historique des analyses (PostgreSQL, SQLite) ? |
| **C++** | As-tu déjà CMake, pybind11, libpcap-dev, eBPF d'installés sur ta machine ? |
| **Priorité** | Par quelle phase commencer ? (A « Fondations » est le plus safe) |
| **Python** | Version de Python dispo sur ta machine ? (`python3 --version`) |
| **Docker** | Utilises-tu Docker / Podman pour les services (Redis, Ollama) ? |
