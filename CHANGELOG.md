# Changelog — BLAST v0.1.0

**Date de release :** 2026-07-13  
**Commit :** `v0.1.0`  
**Type :** Release initiale (alpha)

---

## 🎯 Vue d'ensemble

BLAST (Binary Logistics & Security Toolkit) est un outil de monitoring système orienté sécurité, combinant surveillance temps réel, analyse YARA, capture réseau et forensic dans une interface TUI (Terminal User Interface) construite avec Bubbletea.

Cette version `v0.1.0` marque la première release structurée après plusieurs phases de développement (P1 à P3) et inclut l'intégration complète d'un agent IA pour l'analyse automatisée des événements de sécurité.

---

## ✨ Nouvelles fonctionnalités majeures

### 🔍 Monitoring temps réel (P1)
- **Métriques système** : CPU, RAM, Disk avec graphiques temps réel
- **Top processus** : 15 processus les plus consommateurs en CPU
- **Rafraîchissement configurable** : intervalle par défaut 1s

### 🌐 Capture réseau (P1)
- **Connexions actives** : lecture `/proc/net/tcp` + résolution DNS asynchrone
- **Géolocalisation IP** : résolution hostname avec cache TTL
- **Filtrage par état** : ESTABLISHED, LISTEN, TIME_WAIT, etc.

### 🛡️ Sécurité & YARA (P2)
- **Scanner YARA sidecar** : exécution binaire `yara` via `exec.Command` avec timeout 30s
- **Règles officielles** : malware_index.yar, webshells.yar, suspicious.yar (YARA-Rules repo)
- **Règles comportementales YAML** : conditions sur extension, taille, chemin, processus, réseau
- **Protection processus système** : PID 1, kthreadd, systemd refusés pour kill/suspend
- **Raccourcis clavier** : `s` (scan rapide), `k` (kill), `K` (suspend), `r` (reload rules)

### 📁 Forensic & Timeline (P3-01/02)
- **Stockage SQLite WAL** : table `events` (id, ts, type, source, severity, detail)
- **Index optimisés** : ts, type, severity, source, ts+type, ts+severity
- **API complète** : Insert, Query (filtres temps/type/source/severity, pagination), Export
- **Rétention** : 5000 événements en mémoire TUI, illimité en DB

### 📤 Exports multi-formats (P3-03/04)
- **JSON** : événements structurés avec timestamps RFC3339
- **CSV** : colonnes id, timestamp, type, source, severity, detail, created_at
- **STIX 2.1** : bundle d'objets `observed-data` validé
- **HTML interactif** : template Chart.js avec timeline filtrable, graphique severity, filtres cliquables

### 🔄 Daemon mode systemd (P3-05/06)
- **PID file** : `/var/run/blast.pid` (root) ou `$XDG_RUNTIME_DIR/blast.pid`
- **Signaux** : SIGTERM/SIGINT (graceful shutdown), SIGHUP (reload config + rules)
- **Health endpoints** : `/health` (OK/Service Unavailable), `/healthz` (JSON détaillé), `/metrics` (Prometheus-like), `/config` (config courante)
- **CLI control** : `blast start|stop|status|reload [--json] [--pid-file]`

### ⚙️ Config hot-reload (P3-07)
- **Watcher fsnotify** : détection modification `config/blast.yaml` (debounce 200ms)
- **Auto-reload** : config + YARA rules sans redémarrage
- **SIGHUP manuel** : `blast reload` ou `kill -HUP <pid>`

### 🤖 Agent IA intégré (Phases A-E)
- **Architecture monorepo** : Go (TUI) + Python (FastAPI agent) + C++ (probes)
- **5 sub-agents spécialisés** :
  - SurveillanceAgent : métriques CPU/RAM/Disk, pics, processus anormaux
  - LogAnalyzerAgent : patterns erreurs, intrusions, escalade privilèges
  - MalwareDetectorAgent : arbre processus différentiel, relations parent-enfant suspectes
  - NetworkAnalyzerAgent : reverse shells, ports suspects, exfiltration
  - ForensicAgent : corrélation multi-source, timeline forensique
- **Abstraction LLM** : 4 providers (OpenAI GPT-4o, Anthropic Claude, Ollama local, OpenRouter) avec fallback automatique
- **API REST FastAPI** : `/api/v1/health`, `/status`, `/events/*`, `/analyze`, `/alerts`
- **TUI Panel Agent** : chat conversationnel (touche `l`), 4 actions rapides (1=résumé, 2=rapport, 3=critiques, 4=logs), split vertical redimensionnable (Ctrl+←/→)

---

## 🔧 Corrections techniques

| ID | Composant | Problème | Solution |
|----|-----------|----------|----------|
| 1 | `tui/model.go` | Fuite mémoire `lastAlertTime` | `cleanupAlertCooldown()` appelé chaque tick |
| 2 | `monitor/monitor.go` | Erreurs muettes kill/suspend | Wrapping erreurs avec contexte PID |
| 3 | `network/network.go` | DNS bloquant | `net.Resolver.LookupAddr` avec timeout 3s |
| 4 | `alerts/alerts.go` | Drop silencieux canal plein | Log `Warn` zerolog |
| 5 | `tui/components/logs.go` | Panic viewport hauteur négative | `max(1, height)` + garde `Height > 0` |
| 6 | `tui/panels/panel.go` | `SetSize` receiver value | Passage à pointer receiver |
| 7 | `security/yara_scanner.go` | Empty branch | Suppression branche vide `if cfg.RulesDir != ""` |

---

## 📦 Artefacts de release

### Binaires pré-compilés (GOOS/GOARCH)

| Plateforme | Architecture | Fichier |
|------------|--------------|---------|
| Linux | amd64 | `blast_linux_amd64` |
| Linux | arm64 | `blast_linux_arm64` |
| macOS | amd64 | `blast_darwin_amd64` |
| macOS | arm64 | `blast_darwin_arm64` |

### Checksums SHA256
```
# À générer via: sha256sum blast_* > SHA256SUMS
```

---

## 🚀 Installation

### Depuis les binaires
```bash
# Linux amd64
curl -L -o blast https://github.com/Lemillion24/blast/releases/download/v0.1.0/blast_linux_amd64
chmod +x blast
sudo mv blast /usr/local/bin/

# Ou via Go
go install github.com/Lemillion24/blast/cmd/blast@v0.1.0
```

### Configuration
```bash
# Copier config exemple
mkdir -p ~/.config/blast
cp config/blast.yaml ~/.config/blast/

# Lancer en mode TUI
blast

# Ou en daemon
blast start --pid-file /tmp/blast.pid
blast status --json
blast reload
blast stop
```

### Agent IA (optionnel)
```bash
# Prérequis : Python 3.11+, Redis, Ollama
cd agent
pip install -e .
uvicorn orchestrator.main:app --host 0.0.0.0 --port 8081

# Puis dans un autre terminal
blast  # Le panneau agent (touche 'l') se connectera automatiquement
```

---

## 📋 Dépendances

### Go (build)
- Go 1.22+
- `github.com/charmbracelet/bubbletea` v0.25+
- `github.com/charmbracelet/lipgloss` v0.9+
- `github.com/shirou/gopsutil/v4` v4.2+
- `github.com/fsnotify/fsnotify` v1.7+
- `modernc.org/sqlite` v1.2+
- `github.com/spf13/cobra` v1.8+

### Python (Agent IA)
- Python 3.11+
- FastAPI 0.110+, Uvicorn
- OpenAI, Anthropic, Ollama, OpenRouter SDKs
- Redis 5+, Pydantic 2+

---

## 🧪 Tests & Qualité

```bash
# Tests unitaires + race detector (3 passes)
go test -race -count=3 ./internal/...

# Coverage
go test -coverprofile=coverage.out ./internal/...
go tool cover -func=coverage.out

# Lint
golangci-lint run ./...

# Vet
go vet ./...

# Build race-safe
go build -race ./cmd/blast/
```

**Résultats v0.1.0 :**
- ✅ Tests : 7 packages, 0 échec, race detector clean
- ✅ Lint : 0 erreur golangci-lint
- ✅ Vet : 0 warning
- ✅ Build : race-safe, multi-arch

---

## 🔮 Prochaines étapes (v0.2.0)

- [ ] Tests d'intégration TUI (Tea testing)
- [ ] Probes C++ eBPF pour capture réseau kernel-level
- [ ] Dashboard web complémentaire (React + WebSocket)
- [ ] Règles YARA auto-update (cron quotidien)
- [ ] Alerting externe : Slack, Email, Webhook, Syslog
- [ ] Authentification TUI (PAM, SSH keys)
- [ ] Packaging : .deb, .rpm, Homebrew, AUR

---

## 📄 Licence

MIT License — voir `LICENSE`

## 🤝 Contribution

Voir `CONTRIBUTING.md` — Issues et PRs bienvenues !

---

**Merci d'utiliser BLAST !** 🔬