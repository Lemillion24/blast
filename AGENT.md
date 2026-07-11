# Règles du Projet BLAST

## 🎯 Directive Présidentielle (Décision du 2026-07-09)

**Stratégie : "Core Durci → Extensions Propres"**

| Priorité | Semaines | Objectif | Critère de Validation |
|----------|----------|----------|----------------------|
| **P0** | 1-2 | Refactor TUI Architecture + Config Hot-Reload + Circuit Breaker Agent | `AppModel` < 150 lignes, hot-reload config, breaker résilient, tests > 60% |
| **P1** | 3-4 | YARA Sidecar + Kill/Suspend TUI + Règles YARA de base | Scan YARA fonctionnel sans CGO, kill/suspend avec confirmation TUI |
| **P2** | 5-6 | Forensic SQLite + Export STIX/HTML + Daemon systemd | Binaire unique déployable, events persistants, exports exploitables |
| **P3** | 7-8 | Agent IA : Enrichissement async seulement (pas LLM temps-réel) | Events enrichis en arrière-plan, zéro latence TUI |
| **P4** | Plus tard | eBPF probes + WASM plugins + Multi-host | Sur base solide uniquement |

---

## 🏗️ Architecture Cible (Post-Refactor P0)

```
BlastTui/internal/tui/
├── app/
│   └── app.go              # AppModel MINCE : coordination seulement
├── panels/
│   ├── panel.go            # interface PanelModel { Init, Update, View }
│   ├── monitor.go
│   ├── network.go
│   ├── security.go
│   ├── forensic.go
│   ├── logs.go
│   └── agent.go
├── router/
│   └── router.go           # MessageRouter (dispatch typé)
├── msg/
│   └── messages.go         # Tous les tea.Msg centralisés
├── cmd/
│   └── commands.go         # Helpers tea.Cmd
└── styles/
    └── styles.go           # Existant (conserver)
```

**Règle d'or** : `AppModel` ne contient **aucune logique métier** — seulement état UI, router, et coordination.

---

## 👥 Équipe d'Exécution

L'Exécutant (Chef d'équipe) coordonne les agents spécialisés dans `.opencode/agents/` :

| Agent | Rôle | Fichier |
|-------|------|---------|
| `architect` | Valider architecture, interfaces, refactors majeurs | `.opencode/agents/architect.md` |
| `builder` | Implémenter fonctionnalités, modifier code prudemment | `.opencode/agents/builder.md` |
| `explore` | Recherche codebase, patterns, réponses techniques | `.opencode/agents/explore.md` |
| `planner` | Découper tâches, clarifier objectifs, plan d'exécution | `.opencode/agents/planner.md` |
| `reviewer` | Relire code, trouver bugs, régressions, faiblesses | `.opencode/agents/reviewer.md` |
| `tester` | Exécuter/diagnostiquer tests, guider corrections | `.opencode/agents/tester.md` |

**Workflow** : Exécutant → `planner` (découpage) → `architect` (validation interfaces) → `builder` (implémentation) → `reviewer` (relecture) → `tester` (validation) → Exécutant (intégration).

---

## 📝 Règles de Développement

### 1. Respecter l'Architecture Décidée
- **P0** : Refactor TUI en premier. Aucune feature P1-P4 avant validation P0.
- Panels = implémentations indépendantes de `PanelModel`.
- Router = point unique de dispatch des messages.
- Messages = types centraux dans `msg/messages.go`.

### 2. Petits Changements Ciblés
- Un PR = une préoccupation (refactor OU feature OU fix).
- Commits atomiques, messages conventionnels (`feat:`, `refactor:`, `fix:`, `test:`).
- Pas de "drive-by refactoring" dans une feature.

### 3. Tests Obligatoires
| Type | Quand | Outil |
|------|-------|-------|
| Unitaires panels | Tout nouveau panel / refactor | `tea.NewTestModel()` + assertions |
| Intégration TUI | Semaine 2 validation | `go test -race ./internal/tui/...` |
| Circuit Breaker | Implémentation | Tests chaos (agent down/up) |
| Regression | Toute modification | `go test -count=3 ./...` en CI |

**Couverture cible** : > 60% sur `internal/tui/panels/`, > 80% sur `router/`, `cmd/`.

### 4. Dépendances : Justifiées Uniquement
- **Autorisées P0** : `github.com/sony/gobreaker` (circuit breaker), `github.com/fsnotify/fsnotify` (hot-reload config).
- **Interdites** : Nouveau framework TUI, ORM, libs lourdes sans RFC.
- **CGO** : Zéro dans le binaire principal. YARA = sidecar process.

### 5. Documentation Technique
- Toute décision d'architecture → `docs/adr/XXX-decision.md` (ADR lightweight).
- Changement config → `config/blast.yaml` + commentaire.
- API Agent → `internal/agentapi/` + schéma JSON dans `docs/api/`.

---

## 🚫 Interdictions Explicites (Présidentielles)

| Interdiction | Raison |
|--------------|--------|
| Réécrire en Rust | Team Go, TUI fonctionnel, eBPF probes vides |
| LLM temps-réel dans TUI | Latence, coût, complexité, pas de valeur prouvée |
| YARA via CGO (`go-yara`) | Déploiement cassé, cross-compile impossible |
| Multi-host / K8s / eBPF maintenant | Dette technique exponentielle sur base fragile |
| Sub-agents IA complets | Gelés à "ingestion événements" seulement |
| `god object` `AppModel` > 150 lignes | Architecture actors/CQRS imposée |

---

## ✅ Definition of Done — Semaine 2 (Go/No-Go P1)

| Critère | Validation |
|---------|------------|
| **Architecture** | `AppModel` < 150 lignes, 0 logique métier, panels indépendants |
| **Hot-reload config** | `sed` sur `blast.yaml` → TUI réagit sans restart |
| **Circuit Breaker** | Agent down 10s → TUI ne freeze pas, queue locale, auto-récupération |
| **Tests** | `go test -race ./internal/tui/panels/...` passe, coverage > 60% |
| **Lint/Build** | `golangci-lint run` + `go build -race ./cmd/blast/` = 0 erreur |
| **Doc** | ADR-001 (Architecture TUI), ADR-002 (Circuit Breaker Agent) créés |

---

## 📌 Prochaine Action Immédiate

**Exécutant → `planner`** : Découper P0 en tâches quotidiennes (Semaine 1-2).
**Exécutant → `architect`** : Valider interfaces `PanelModel`, `MessageRouter`, types `msg/`.
**Exécutant → `builder`** : Commencer refactor `model.go` → structure `app/panels/router/msg/cmd/`.

---

*Dernière mise à jour : 2026-07-09 — Président / Exécutant*