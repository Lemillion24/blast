# Plan P2 — Semaines 3-4 : YARA Sidecar + Kill/Suspend

> **Fichier unique de planification** — Seul le Planner peut créer/éditer ce fichier.
> **Généré** : 2026-07-10 — **Statut** : **P3 COMPLET — RELEASE v0.1.0**

---

## 📅 Semaines 3-4 — Jour 11 à 20

| Jour | ID | Tâche | Agent | Dépendances | Critères d'Acceptation | Est. | Statut |
|------|-----|--------|-------|-------------|------------------------|------|--------|
| **11** | P2-01 | Créer YARA sidecar scanner | **builder** | P1 done | `internal/security/yara_scanner.go` : `exec.Command("yara", ...)` → parse JSON stdout ; timeout 30s ; error handling | 4h | ✅ **DONE** |
| **11** | P2-02 | Intégrer sidecar dans `security.Scanner` | **builder** | P2-01 | `Scanner.ScanFile()` utilise sidecar si binaire yara dispo ; fallback règles YAML ; unified `Alert` struct | 3h | ✅ **DONE** |
| **12** | P2-03 | Télécharger règles YARA officielles | **builder** | P2-01 | `rules/yara/` : malware_index.yar, webshells.yar, suspicious.yar (depuis YARA-Rules repo) ; mapping severity | 2h | ✅ **DONE** |
| **12** | P2-04 | Tests unitaires YARA sidecar | **tester** | P2-02 | `go test -race ./internal/security/` ; mock yara binary ; test timeout, malformed output, missing binary | 3h | ✅ **DONE** |
| **13** | P2-05 | Kill/Suspend processus dans TUI | **builder** | P1 done | `components/security.go` : modal confirmation → `monitor.KillProcess(pid)` / `SuspendProcess(pid)` ; feedback utilisateur | 4h | ✅ **DONE** |
| **13** | P2-06 | Raccourcis clavier kill/suspend | **builder** | P2-05 | Touches `k` (kill), `K` (suspend) dans SecurityPanel ; process sélectionné par navigation ↑↓ | 2h | ✅ **DONE** |
| **14** | P2-07 | Tests intégration kill/suspend | **tester** | P2-05 | Test mock process : kill → SIGKILL envoyé ; suspend → SIGSTOP ; processus protégé (PID 1) refusé | 3h | ✅ **DONE** |
| **14** | P2-08 | Hot-reload règles YARA | **builder** | P2-03 | Watcher config détecte changement `rules/yara/` → rechargement sidecar ; `ConfigChangedMsg` | 2h | ✅ **DONE** |
| **15** | P2-09 | Tests complets + race detector | **tester** | P2-04, P2-07 | `go test -race -count=3 ./internal/security/` ; coverage > 70% | 3h | ✅ **DONE** |
| **15** | P2-10 | Revue P2 + Go/No-Go P3 | **reviewer** + **Exécutant** | P2-09 | Checklist Go/No-Go ; démo YARA scan + kill ; décision passage P3 (Forensic SQLite + Daemon) | 2h | ✅ **DONE** |

---

## 🔄 Parallélisation
| Groupe | Tâches |
|--------|--------|
| G1 | P2-01, P2-05 (sidecar YARA et kill/suspend indépendants) |
| G2 | P2-04, P2-07 (tests) |

## 🚨 Signaux d'Alerte
| Signal | Action |
|--------|--------|
| Sidecar timeout fréquent | Augmenter timeout ou optimiser règles |
| Kill processus protégé | Vérifier `monitor.checkProcessSafe()` |
| Rules YARA non chargées | Vérifier watcher + chemins |

## ✅ Definition of Done P2 (Go/No-Go P3)
| Critère | Validation |
|---------|------------|
| **YARA Sidecar** | `blast scan /tmp` détecte via YARA + YAML unifié |
| **Kill/Suspend TUI** | Modal confirmation → kill/suspend effectif ; PID protégé refusé |
| **Tests** | `go test -race -count=3 ./internal/security/` passe, coverage > 70% |
| **Lint/Build** | `go vet ./...` + `go build -race ./cmd/blast/` = 0 erreur |
| **Doc** | ADR-003 YARA Sidecar créé |

---

*Dernière mise à jour : 2026-07-10 — Planner — **TERMINÉ — GO P3***

---

## 📅 Plan P3 — Semaines 5-6 : Forensic SQLite + Daemon + Export

> **Objectif** : Persistance événementielle SQLite + Export STIX/HTML + Mode Daemon systemd

---

### 📅 Semaines 5-6 — Jour 21 à 30

| Jour | ID | Tâche | Agent | Dépendances | Critères d'Acceptation | Est. | Statut |
|------|-----|--------|-------|-------------|------------------------|------|--------|
| **21** | P3-01 | Forensic SQLite Event Store | **builder** | P2 done | `internal/forensic/store.go` : SQLite WAL mode, table `events` (id, ts, type, source, severity, detail) ; API `Insert`, `Query`, `Export` | 4h | ✅ **DONE** |
| **21** | P3-02 | Migration TUI vers SQLite | **builder** | P3-01 | `ForensicPanel` utilise `store.Query` ; timeline temps réel ; rétention 5000 events | 3h | ✅ **DONE** |
| **22** | P3-03 | Export STIX 2.1 / HTML | **builder** | P3-01 | `ExportSTIX()`, `ExportHTML()` dans `forensic` ; timeline interactive HTML (Chart.js) | 4h | ✅ **DONE** |
| **22** | P3-04 | Export CSV/JSON existant conservé | **builder** | P3-01 | `ExportJSON()`, `ExportCSV()` compatibles ; boutons `e`/`E` dans TUI | 2h | ✅ **DONE** |
| **23** | P3-05 | Daemon mode systemd | **builder** | P2 done | `internal/daemon/` : PID file, signal handling (SIGHUP reload, SIGTERM graceful) ; health endpoint | 4h | ✅ **DONE** |
| **23** | P3-06 | CLI daemon control | **builder** | P3-05 | `blast start|stop|status|reload` via PID file ; `--daemon` flag | 2h | ✅ **DONE** |
| **24** | P3-07 | Config hot-reload daemon | **builder** | P3-05 | `SIGHUP` → reload config + rules ; broadcast `ConfigChangedMsg` à TUI si attachée | 3h | ✅ **DONE** |
| **24** | P3-08 | Tests intégration daemon | **tester** | P3-05 | `go test -race ./internal/daemon/` ; test start/stop/reload ; PID file cleanup | 3h | ✅ **DONE** |
| **25** | P3-09 | Tests complets + lint | **tester** | P3-08 | `go test -race -count=3 ./...` ; `golangci-lint` ; coverage > 70% | 3h | ✅ **DONE** |
| **25** | P3-10 | Revue P3 + Release v0.1.0 | **reviewer** + **Exécutant** | P3-09 | Checklist Go/No-Go ; tag `v0.1.0` ; changelog ; binaires multi-arch | 2h | ✅ **DONE** |

---

### 🔄 Parallélisation
| Groupe | Tâches |
|--------|--------|
| G1 | P3-01, P3-05 (SQLite store + daemon indépendants) |
| G2 | P3-03, P3-04 (exports) |

### 🚨 Signaux d'Alerte
| Signal | Action |
|--------|--------|
| SQLite locked / busy | Vérifier WAL mode + connection pooling |
| Daemon zombie / leak FD | Vérifier signal handling + cleanup |
| Export STIX invalide | Valider schéma STIX 2.1 |

### ✅ Definition of Done P3 (Go/No-Go Release v0.1.0)
| Critère | Validation |
|---------|------------|
| **SQLite Store** | `blast scan /tmp` → events persistés, queryables, exportables |
| **Daemon** | `blast start` → service systemd OK ; `blast stop` clean ; `blast reload` hot-reload |
| **Exports** | STIX 2.1 valide ; HTML interactif ; JSON/CSV compatibles |
| **Tests** | `go test -race -count=3 ./...` passe ; coverage > 70% |
| **Lint/Build** | `golangci-lint run` + `go build -race ./cmd/blast/` = 0 erreur |
| **Release** | Tag `v0.1.0` ; binaires Linux/ARM/macOS ; changelog |

---

*Dernière mise à jour : 2026-07-13 — Planner — **P3 COMPLET — RELEASE v0.1.0***

---