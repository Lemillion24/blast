# Plan P0 — Semaines 1-2 : Refactor TUI + Hot-Reload + Circuit Breaker

**Objectif** : Transformer `model.go` (803 lignes, God Object) en architecture modulaire validée par tests, avec config hot-reload et résilience agent.

**Critères Go/No-Go Semaine 2** (non-négociables) :
- `AppModel` < 150 lignes, 0 logique métier
- Hot-reload `blast.yaml` fonctionnel sans restart
- Circuit Breaker : agent down 10s → TUI stable, queue locale, auto-récupération
- Tests `go test -race ./internal/tui/panels/...` passent, coverage > 60%
- `golangci-lint run` + `go build -race ./cmd/blast/` = 0 erreur
- ADR-001, ADR-002 créés

---

## 📅 Semaine 1 — Jour 1 à 5 : Structure + Panels + Router

| Jour | ID | Tâche | Agent | Dépendances | Critères d'Acceptation | Est. |
|------|-----|--------|-------|-------------|------------------------|------|
| **1** | P0-01 | Créer structure dossiers + interfaces de base | **architect** | — | Dossiers `app/`, `panels/`, `router/`, `msg/`, `cmd/` créés ; `PanelModel` interface définie dans `panels/panel.go` ; `MessageRouter` interface dans `router/router.go` | 4h |
| **1** | P0-02 | Extraire types messages centraux (`msg/messages.go`) | **builder** | P0-01 | Tous les `tea.Msg` de `model.go` déplacés vers `msg/messages.go` ; imports mis à jour ; `go build` passe | 2h |
| **1** | P0-03 | Créer `AppModel` mince dans `app/app.go` | **builder** | P0-01, P0-02 | `AppModel` < 150 lignes ; champs : `activeTab`, `width`, `height`, `panels` (map), `router`, `alertManager`, `agentClient`, `config` ; **pas** de logique métier | 3h |
| **2** | P0-04 | Implémenter `MonitorPanel` dans `panels/monitor.go` | **builder** | P0-01, P0-02 | Implémente `PanelModel` ; `Init()`/`Update()`/`View()` extraits de `model.go` ; tests unitaires `monitor_test.go` (tea.NewTestModel) | 4h |
| **2** | P0-05 | Implémenter `NetworkPanel` dans `panels/network.go` | **builder** | P0-01, P0-02 | Même pattern ; tests unitaires | 4h |
| **3** | P0-06 | Implémenter `SecurityPanel` dans `panels/security.go` | **builder** | P0-01, P0-02 | Même pattern ; tests unitaires | 4h |
| **3** | P0-07 | Implémenter `ForensicPanel` dans `panels/forensic.go` | **builder** | P0-01, P0-02 | Même pattern ; tests unitaires | 3h |
| **3** | P0-08 | Implémenter `LogsPanel` + `AgentPanel` dans `panels/logs.go`, `panels/agent.go` | **builder** | P0-01, P0-02 | Même pattern ; tests unitaires | 4h |
| **4** | P0-09 | Implémenter `MessageRouter` dans `router/router.go` | **builder** | P0-01, P0-03, P0-04..08 | `Route(msg tea.Msg) (tea.Model, tea.Cmd)` ; dispatch typé vers panels via map[string]PanelModel ; gère `TickMsg`, `WindowSizeMsg`, `KeyMsg` navigation, messages domaines | 4h |
| **4** | P0-10 | Connecter `AppModel` → `MessageRouter` + `Update`/`View` delegué | **builder** | P0-03, P0-09 | `AppModel.Update()` = `router.Route(msg)` ; `AppModel.View()` = rendu tabs + panel actif + status bar ; `go build` passe ; TUI fonctionnelle équivalente à l'original | 3h |
| **4** | P0-11 | Extraire commandes réutilisables dans `cmd/commands.go` | **builder** | P0-02, P0-09 | `tickCmd`, `listenAlertCmd`, `agentHealthCheckCmd`, `feedLogCmd`, `raiseAlertCmd`, `sendToAgentCmds` factorisés ; tests unitaires | 2h |
| **5** | P0-12 | Tests d'intégration TUI + coverage | **tester** | P0-04..11 | `go test -race ./internal/tui/...` passe ; coverage panels > 60%, router > 80% ; tests chaos (resize, key spam, tick burst) | 4h |
| **5** | P0-13 | Revue architecture + ADR-001 | **reviewer** + **architect** | P0-01..12 | ADR-001 "Architecture TUI modulaire" créé dans `docs/adr/001-tui-architecture.md` ; revue code : 0 god object, coupling faible, interfaces respectées | 2h |

**Jalon Semaine 1 (Jour 5 soir)** : TUI refactorée, compilable, testée, documentée. Prête pour hot-reload + circuit breaker.

---

## 📅 Semaine 2 — Jour 6 à 10 : Hot-Reload + Circuit Breaker + Durcissement

| Jour | ID | Tâche | Agent | Dépendances | Critères d'Acceptation | Est. |
|------|-----|--------|-------|-------------|------------------------|------|
| **6** | P0-14 | Implémenter config hot-reload (`fsnotify`) | **builder** | P0-03, P0-10 | `config/watcher.go` : `WatchConfig(path, onChange)` ; broadcast `ConfigChangedMsg` via router ; panels réagissent (ex: `refresh_interval`) ; `sed` sur yaml → TUI réagit sans restart | 4h |
| **6** | P0-15 | Intégrer hot-reload dans `AppModel` + config struct | **builder** | P0-14 | `AppModel` charge config au start + lance watcher ; `Config` struct dans `msg/messages.go` ; panels accèdent via `ConfigChangedMsg` | 2h |
| **7** | P0-16 | Circuit Breaker Agent (`gobreaker`) | **builder** | P0-03, P0-11 | `agentapi/breaker.go` : wrapper `Client` avec `gobreaker.CircuitBreaker` (failureThreshold=5, successThreshold=2, timeout=30s) ; fallback : queue locale channel buffer 1000 ; métriques breaker exposées | 4h |
| **7** | P0-17 | Intégrer breaker dans commandes agent (`cmd/commands.go`) | **builder** | P0-11, P0-16 | `sendStatsToAgent`, `sendConnsToAgent`, `sendAlertsToAgent`, `agentHealthCheckCmd`, `agentQueryCmd` utilisent le wrapper ; queue flush auto quand breaker closed | 3h |
| **8** | P0-18 | Tests chaos Circuit Breaker | **tester** | P0-16, P0-17 | Test : agent down 15s → TUI ne freeze pas, alertes en queue, récupération auto au retour ; `go test -race -count=3` passe | 3h |
| **8** | P0-19 | Durcissement : panic recovery, timeouts, logging | **builder** | P0-10, P0-17 | `AppModel.Update()` : `defer recover()` par panel ; timeouts sur commandes agent (context.WithTimeout) ; zerolog structuré sur événements clés (config reload, breaker state change) | 3h |
| **9** | P0-20 | Tests complets + race detector + lint | **tester** | P0-12, P0-18, P0-19 | `go test -race ./internal/tui/... -count=3` = 0 flaky ; `golangci-lint run` = 0 erreur ; `go build -race ./cmd/blast/` = OK ; coverage global > 60% | 3h |
| **9** | P0-21 | ADR-002 Circuit Breaker + mise à jour AGENT.md | **reviewer** + **architect** | P0-16, P0-20 | ADR-002 "Circuit Breaker Agent" dans `docs/adr/002-circuit-breaker.md` ; AGENT.md mis à jour si décisions techniques | 1h |
| **10** | P0-22 | Revue finale + Go/No-Go Président | **reviewer** + **Exécutant** | P0-13, P0-21 | Checklist complète critères Go/No-Go ; démo hot-reload + breaker ; décision passage P1 | 2h |

**Jalon Semaine 2 (Jour 10 soir)** : **GO/NO-GO P1**. Tous critères validés → passage P1 (YARA Sidecar + Kill/Suspend).

---

## 🔄 Parallélisation Possible

| Groupe | Tâches | Peut s'exécuter en parallèle |
|--------|--------|------------------------------|
| **G1** | P0-04, P0-05, P0-06, P0-07, P0-08 | Oui (5 panels indépendants) |
| **G2** | P0-14, P0-16 | Oui (hot-reload et breaker indépendants) |
| **G3** | P0-12, P0-18, P0-20 | Tests séquentiels mais agents différents |

**Optimisation** : Assigner G1 à 2 builders en parallèle → gain ~2 jours.

---

## 📋 Checklist Exécutant (Quotidien)

| Heure | Action |
|-------|--------|
| **09:00** | Standup : blocage ? dépendances ? |
| **09:15** | Assigner tâches du jour aux agents |
| **12:00** | Sync mi-journée : build passe ? tests ? |
| **17:00** | Revue PRs mergées ; update plan si dérive |
| **17:30** | Commit plan mis à jour (coché/ajusté) |

---

## 🚨 Signaux d'Alerte (Stop immédiat + escalade Président)

| Signal | Action |
|--------|--------|
| `AppModel` > 200 lignes à J3 | Revoir découpage avec `architect` |
| Tests flaky > 2 | `tester` investigate root cause |
| `golangci-lint` nouvelles erreurs | `builder` fix avant merge |
| Hot-reload casse TUI (panic) | `reviewer` + `builder` pair debug |
| Breaker ne récupère pas auto | `tester` chaos test + `builder` fix |

---

*Plan généré le 2026-07-09 — Exécutant/Planner — Prêt pour exécution*