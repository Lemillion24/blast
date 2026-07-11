# Journal des modifications — Améliorations BLAST

## 1. Fuite mémoire : `lastAlertTime` jamais nettoyée

**Fichier :** `BlastTui/internal/tui/model.go`

**Problème :** La map `lastAlertTime` accumulait les clés d'alertes indéfiniment, consommant
de la mémoire pour chaque alerte unique rencontrée depuis le lancement.

**Solution :** Ajout de la méthode `cleanupAlertCooldown()` qui purge les entrées
expirées (plus vieilles que `alertCooldown = 30s`). Appelée à chaque `TickMsg`
(1 fois par seconde).

---

## 2. Erreurs muettes : `KillProcess` / `SuspendProcess`

**Fichier :** `BlastTui/internal/monitor/monitor.go`

**Problème :** Les erreurs retournées par `process.NewProcess` et `p.Kill()`/`p.Suspend()`
n'étaient pas wrapées avec contexte, rendant le diagnostic difficile en cas d'échec.

**Solution :** Ajout de `fmt.Errorf` avec wrapping (`%w`) et contexte (PID, étape).

---

## 3. DNS lookups sans timeout

**Fichier :** `BlastTui/internal/network/network.go`

**Problème :** `net.LookupAddr(host)` pouvait bloquer indéfiniment si le serveur DNS
ne répondait pas, gelant le TUI pendant la résolution.

**Solution :** Remplacement par `net.Resolver.LookupAddr(ctx, host)` avec un
`context.WithTimeout` de 3 secondes.

---

## 4. Drop silencieux : canal d'alertes TUI plein

**Fichier :** `BlastTui/internal/alerts/alerts.go`

**Problème :** Quand le canal TUI était plein, la notification était ignorée sans
aucune trace, rendant le diagnostic impossible.

**Solution :** Ajout d'un log `Warn` via zerolog quand le canal droppe un message.

---

## 5. Panic viewport : `GotoBottom` sur hauteur négative

**Fichier :** `BlastTui/internal/tui/components/logs.go`

**Problème :** Quand le terminal était trop petit ou que `WindowSizeMsg` arrivait tard,
la viewport était créée avec une hauteur négative (`msg.Height - 8`), et `GotoBottom()`
paniquait sur `visibleLines()` avec `slice bounds out of range`.

**Solution :** Utilisation de `max(1, msg.Width-4)` et `max(1, msg.Height-8)` pour
garantir des dimensions ≥ 1. Guarde supplémentaire `l.viewport.Height > 0` avant
`GotoBottom()`.

---

## 6. Agent IA — Phase A : Fondations du monorepo

**Objectif :** Créer l'infrastructure du monorepo pour accueillir l'agent IA.

**Fichiers créés :**
- `Makefile` — Automation complète (build, test, lint, dev, docker)
- `agent/pyproject.toml` — Dépendances Python (FastAPI, OpenAI, Anthropic, Ollama, Redis)
- `docker-compose.yml` — Services Redis 7 + Ollama (GPU Nvidia)
- `.gitignore` — Monorepo (Go, Python, C++, IDE, runtime)
- `plan-ia-agent.md` — Plan détaillé de l'implémentation

---

## 7. Agent IA — Phase B : APIs et contrats

**Objectif :** Définir les contrats de données et l'API REST entre les couches.

**Fichiers créés :**

`agent/shared/models/` — Schémas de données communs (Pydantic) :
- `events.py` — SystemEvent, NetworkEvent, SecurityAlert, ForensicEvent, EnrichedAlert
- `process_tree.py` — ProcessNode, ProcessSnapshot, ProcessDelta, DifferentialAnalysis
- `alerts.py` — AlertReport

`agent/shared/messaging/` :
- `commands.py` — CommandType, AgentMessage, AgentResult (inter-agents)

`agent/api/` — API REST FastAPI :
- `server.py` — Serveur ASGI avec CORS
- `routes.py` — Routes `/api/v1/*` : health, status, ingest events, analyze, alerts
- `schemas.py` — AnalysisRequest/Response, OrchestratorStatus

`BlastTui/internal/agentapi/` :
- `client.go` — Client Go type-safe (SendSystemEvent, SendNetworkEvent, SendSecurityEvent, Health)

---

## 8. Agent IA — Phase C : Orchestrateur

**Objectif :** Chef d'orchestre qui connecte l'API, les sub-agents et les LLM.

**Fichiers créés :**

`agent/orchestrator/` :
- `orchestrator.py` — Classe Orchestrator (point central, cycle de vie)
- `agent_manager.py` — Gestion des 5 sub-agents, buffer d'événements (FIFO 100), routage
- `task_router.py` — Sélection automatique du meilleur LLM disponible (fallback Ollama)
- `context_manager.py` — Buffer FIFO de contexte pour les appels LLM (50 events max)
- `config.py` — Configuration from env vars (API keys, modèles, ports)
- `main.py` — Point d'entrée uvicorn

---

## 9. Agent IA — Phase E : Abstraction LLM

**Objectif :** Interface LLM agnostique supportant 4 providers avec fallback automatique.

**Fichiers créés :**

`agent/llm/` :
- `base.py` — Interface `LLMClient` commune : chat(), analyze(), is_available
- `openai_client.py` — GPT-4o via openai SDK
- `claude_client.py` — Claude Sonnet via anthropic SDK
- `ollama_client.py` — Modèles locaux (Llama, Mistral) via ollama SDK
- `openrouter_client.py` — Routeur 200+ modèles open-source via httpx

---

## 10. Agent IA — Phase D : Sub-agents spécialisés

**Objectif :** Agents d'analyse spécialisés avec règles heuristiques locales + LLM.

**Fichiers créés :**

`agent/sub_agents/` :
- `base.py` — Interface `BaseSubAgent` : analyze(), build_llm_context(), extract_insights()
- `surveillance_agent/agent.py` — Métriques CPU/RAM/Disk, pics, processus anormaux
- `log_analyzer_agent/agent.py` — Patterns d'erreurs, intrusions, escalade privilèges
- `malware_detector_agent/agent.py` — Analyse différentielle arbre processus, relations parent-enfant suspectes, faux processes système
- `network_analyzer_agent/agent.py` — Reverse shells, ports suspects (4444, 31337), exfiltration
- `forensic_agent/agent.py` — Corrélation multi-source, timeline forensique

**Règles de détection intégrées :**
- Surveillance : seuils CPU > 90%, RAM > 90%, Disk > 95%
- Malware : chrome→bash = drive-by download, faux kworker (PID > 1000)
- Réseau : shell + connexion sortante = reverse shell, ports backdoor connus
- Logs : regex patterns (failed, unauthorized, segfault, OOM)
- Forensic : corrélation croisée réseau + sécurité

---

---

## 11. Wiring TUI → Agent IA + scripts de lancement

**Objectif :** Connecter la TUI Go à l'agent IA Python pour l'envoi temps réel
des métriques, connexions réseau et alertes de sécurité.

**Fichiers modifiés :**
- `BlastTui/internal/tui/model.go` — Ajout de `agentClient` dans `AppModel`,
  initialisé dans `New()`, et 3 méthodes command non-bloquantes :
  - `sendStatsToAgent()` — envoie CPU/RAM/Disk à chaque tick
  - `sendConnsToAgent()` — envoie les connexions réseau à chaque refresh
  - `sendAlertsToAgent()` — envoie les alertes scan à chaque résultat

**Fichiers créés :**
- `.env.example` — Template de configuration (API keys LLM, ports, Redis)
- `scripts/dev.sh` — Script de lancement tout-en-un (agent + TUI)

---

## 12. Agent Panel TUI — Split vertical redimensionnable

**Objectif :** Panneau agent IA accessible par `l`/`L`, qui splitte l'écran verticalement
pour montrer l'agent côte à côte avec le contenu TUI existant. Split redimensionnable.

**Fichiers créés :**
- `BlastTui/internal/tui/components/agent.go` — Composant `AgentPanel` :
  - Statut de connexion à l'agent (health check)
  - Historique des événements envoyés (stats, réseau, alertes)
  - Alertes enrichies récupérées via GET `/api/v1/alerts`
  - Saisie texte pour interroger le LLM (POST `/api/v1/analyze`)

**Fichiers modifiés :**
- `BlastTui/internal/tui/model.go` — Ajout de `agentPanel`, `agentSplit`, `splitRatio` ;
  touche `l`/`L` pour toggle, `H`/`L` (flèches) pour resize en split actif
- `BlastTui/internal/agentapi/client.go` — Ajout `GetAlerts()`, `Analyze()`
- `BlastTui/internal/tui/styles/styles.go` — Nouveaux styles pour le panneau agent

**Layout split :**
- Quand `agentSplit == true`, la zone de contenu est divisée verticalement
- Ratio par défaut 55/45 (TUI/Agent), ajustable avec `Ctrl+left`/`Ctrl+right`
- Séparateur visuel vertical (bordure lipgloss)
- Quand `agentSplit == false`, comportement inchangé

**Tests effectués :**

| Test | Statut |
|------|--------|
| `go build ./...` + `go vet ./...` (BlastTui) | ✅ |
| Toggle split `l` → panneau agent apparaît | ⏳ |
| Redimensionnement `Ctrl+left`/`Ctrl+right` | ⏳ |
| Health check → statut connecté/déconnecté | ⏳ |
| Saisie LLM + envoi → réponse affichée | ⏳ |

---

---

## 13. Agent Panel redesign — Interface chat

**Objectif :** Rendre le panneau agent plus intuitif avec une interface de chat.

**Fichier modifié :** `BlastTui/internal/tui/components/agent.go` — Réécriture complète :
- Suppression des sections séparées (status, events, alerts, query)
- Nouveau modèle conversationnel : messages `user`, `assistant`, `system`
- Barre de saisie toujours active en bas (Enter → envoi, Esc → efface)
- Messages utilisateur encadrés en vert, réponses agent en orange avec métadonnées
- Événements système (stats, réseau, alertes) affichés comme notifications dans le flux
- Wrap automatique du texte, troncature à 20 messages visibles

**Fichier modifié :** `.env.example` — Nettoyage :
- `BLAST_LLM_DEFAULT` repassé à `ollama`
- Clé API OpenRouter retirée du fichier d'exemple (sécurité)

| Test | Statut |
|------|--------|
| `go build ./...` + `go vet ./...` | ✅ |

---

## 14. Agent Panel v2 — Chatbot + 4 questions prédéfinies + fix split

**Objectif :** Simplifier le panneau agent en véritable chatbot avec 4 actions rapides,
et corriger le layout split qui rendait le reste de l'écran inaccessible.

**Fichier modifié :** `BlastTui/internal/tui/components/agent.go` — Réécriture complète :
- Suppression de l'affichage des événements/logs/alertes dans le panneau agent
- Interface purement conversationnelle (messages `user` / `assistant`)
- 4 questions prédéfinies accessibles par chiffre ou mot-clé :
  - `1` / `résumé` → Résumé de l'activité système
  - `2` / `rapport` → Rapport détaillé sur l'état du système
  - `3` / `critiques` → 10 derniers points critiques
  - `4` / `logs` → Analyse des logs récents
- Barre de saisie toujours active avec placeholder indicatif

**Fichier modifié :** `BlastTui/internal/tui/model.go` — Correction `renderSplitView()` :
- Remplacement du layout via `lipgloss.JoinHorizontal` + `Width()` par une
  jointure ligne par ligne avec troncature explicite à `leftWidth`/`rightWidth`
- Plus de débordement ni d'inaccessibilité : chaque côté est limité en largeur
- Troncature caractère par caractère (garantie de ne jamais dépasser `m.width`)

| Test | Statut |
|------|--------|
| `go build ./...` + `go vet ./...` | ✅ |

---

## Tests effectués

| Test | Statut |
|------|--------|
| `go build ./...` + `go vet ./...` (BlastTui) | ✅ |
| Imports Python (tous les modules agent/) | ✅ |
| Sub-agents (Surveillance, Malware, Network) | ✅ |
| FastAPI server (uvicorn avec PYTHONPATH) | ✅ |
| `GET /api/v1/health` | ✅ 200 OK |
| `GET /api/v1/status` | ✅ 200 OK |
| `POST /api/v1/events/system` | ✅ 200 — ingestion + buffer |
| `POST /api/v1/events/security` | ✅ 200 — ingestion + buffer |
| Analyse SurveillanceAgent (CPU 94%) | ✅ → 2 insights : cpu_spike, high_cpu_process |
| Analyse MalwareDetectorAgent (chrome→bash) | ✅ → 2 insights : new_process, browser_shell |
| Analyse NetworkAnalyzerAgent (bash→10.0.0.5:4444) | ✅ → 2 insights : reverse_shell, suspicious_port |
| Lancement `scripts/dev.sh` | ✅ |
