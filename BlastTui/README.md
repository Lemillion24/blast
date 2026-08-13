# BLAST — Security Monitoring TUI

> **B**ehavior & **L**ive **A**udit **S**ecurity **T**ool

Outil de monitoring système orienté sécurité, forensic et surveillance réseau.
Interface TUI (Terminal User Interface) construite avec [Bubbletea](https://github.com/charmbracelet/bubbletea).

```
┌─────────────────────────────────────────────────────────────┐
│  Monitoring    Réseau     Sécurité    Forensic    Logs      │
├─────────────────────────────────────────────────────────────┤
│                                                             │
│  CPU  [████████░░░░░░░░░░░░░░░░░░░░] 27.3/100 %             │
│  RAM  [████████████████░░░░░░░░░░░░] 8.2/16.0 Go            │
│  Disk [████████░░░░░░░░░░░░░░░░░░░░] 120.5/512.0 Go         │
│                                                             │
│  PID     NOM                  CPU%     MEM(Mo)              │
│  1234    firefox              12.4%    412.0                │
│  5678    code                  8.1%    280.3                │
│  ...                                                        │
│                                                             │
├─────────────────────────────────────────────────────────────┤
│  BLAST v0.1.0  ⚠ 2 alerte(s)    [Tab] Changer |[q] Quitter │
└─────────────────────────────────────────────────────────────┘
```

---

## Prérequis

```bash
# Go 1.25+ est requis. Le binaire `yara` est optionnel mais nécessaire
# pour activer les règles YARA sidecar (aucun CGO/libyara requis).
go version
yara --version  # optionnel
```

## Installation & lancement

```bash
git clone https://github.com/Lemillion24/blast.git
cd blast/BlastTui
go run ./cmd/blast/

# Avec privilèges réseau (lecture /proc complète)
sudo go run ./cmd/blast/

# Avec l'agent IA (dans un autre terminal)
cd blast
make agent
cd agent && .venv/bin/python -m uvicorn api.server:app --host 127.0.0.1 --port 8080

# Lancement tout-en-un
cd blast && ./scripts/dev.sh

# Mode daemon
go run ./cmd/blast/ --daemon

# Scan YARA d'un répertoire
go run ./cmd/blast/ scan /home/user/Downloads

# Voir la version
go run ./cmd/blast/ version

# Compiler un binaire
go build -o blast ./cmd/blast/
./blast
```

---

## Architecture complète

```
blast/ (monorepo)
├── BlastTui/                    # 🖥  Restitution (TUI Go)
│   ├── cmd/blast/               #   Point d'entrée + CLI cobra
│   ├── internal/
│   │   ├── tui/                 #   Interface Bubbletea (6 onglets)
│   │   ├── monitor/             #   Sondes CPU/RAM/Disk/processus
│   │   ├── network/             #   Sondes connexions réseau /proc
│   │   ├── security/            #   Sondes YARA + règles YAML
│   │   ├── forensic/            #   Timeline + export JSON/CSV
│   │   ├── alerts/              #   Alertes multi-canaux
│   │   └── agentapi/            #   Client Go → Agent IA
│   ├── config/blast.yaml
│   ├── rules/{yara,custom}/
│   ├── logs/ & exports/
│
├── agent/                        # 🧠 Cerveau analytique (Python)
│   ├── api/                     #   API REST FastAPI
│   ├── llm/                     #   Abstraction LLM (OpenAI/Claude/Ollama/OpenRouter)
│   ├── orchestrator/            #   Chef d'orchestre + routing
│   ├── sub_agents/              #   5 agents spécialisés
│   └── shared/models/           #   Contrats de données Pydantic
│
├── probes/                       # 🔬 Sondes bas niveau (C++)
│   ├── process_monitor/
│   ├── memory_scanner/
│   └── syscall_hook/
│
├── Makefile, docker-compose.yml, scripts/dev.sh
```

---

## Plan de développement par phases

### Phase 1 — Fondations (semaines 1-2)
- [x] Structure du projet et `go.mod`
- [x] CLI avec `cobra` (flags `--daemon`, `--config`, `scan`, `version`, `stop`)
- [x] Modèle TUI principal Bubbletea (`AppModel`, 5 onglets)
- [x] Styles Lipgloss (palette BLAST vert néon / rouge / orange)
- [x] Module `monitor` : CPU, RAM, Disk, top processus
- [x] Rafraîchissement périodique (`TickMsg` → `RefreshMsg`)
- [x] Tous les panneaux implémentent `tea.Model`
- [x] Messages typés : `StatsMsg`, `ConnectionsMsg`, `RulesLoadedMsg`, `ScanResultMsg`
- [x] Protection panic sur `p.Status()` (slice vide)
- [x] `go build ./...` + `go vet ./...` passent sans erreur

### Phase 2 — Réseau sans capture (semaines 3-4)
- [x] Parser `/proc/net/tcp` et `/proc/net/tcp6`
- [x] Mapper inode → PID via `/proc/[pid]/fd`
- [x] Résolution DNS inverse avec cache (TTL 5 min) et timeout 3s
- [x] Filtre texte libre dans le panneau réseau
- [x] Corrélation réseau + règles YAML

### Phase 3 — Sécurité YARA + règles YAML (semaines 5-7)
- [x] Panneau sécurité TUI avec affichage règles et alertes
- [x] Moteur de règles YAML comportementales
- [x] Scan rapide des zones à risque (`/tmp`, `/dev/shm`, `/var/tmp`)
- [x] CLI `blast scan <chemin>`
- [x] Intégration YARA via processus sidecar, sans CGO
- [ ] Kill/Suspend processus avec confirmation TUI

### Phase 4 — Agent IA (semaines 8-12)
- [x] Monorepo : Makefile, docker-compose, pyproject.toml
- [x] API REST FastAPI + schémas Pydantic (contrats)
- [x] Client Go `internal/agentapi/` (wiring TUI → agent)
- [x] LLM agnostique : OpenAI, Claude, Ollama, OpenRouter
- [x] Orchestrateur : routage, buffer événements, fallback
- [x] 5 sub-agents : surveillance, log, malware, network, forensic
- [ ] Analyse différentielle de l'arbre des processus
- [ ] Détection comportementale via LLM
- [ ] Alertes enrichies (raisonnement IA dans le TUI)

### Phase 5 — Daemon
- [ ] Intégrer `gopacket` + `libpcap`
- [x] Mode daemon avec PID file, santé HTTP et rechargement config
- [ ] DPI basique (HTTP, DNS, TLS)

### Phase 6 — Forensic & polish
- [x] Persistance SQLite et rapport HTML/STIX
- [ ] Support Windows
- [x] Tests unitaires Go/Python et CI
- [ ] Captures d'écran

---

## Raccourcis clavier

| Touche | Action |
|--------|--------|
| `Tab` / `Shift+Tab` | Changer d'onglet |
| `1` à `6` | Aller directement à l'onglet |
| `s` | Scan rapide zones à risque (onglet Sécurité) |
| `/` | Filtrer les connexions (onglet Réseau) |
| `c` | Effacer le filtre (onglet Réseau) |
| `e` | Export JSON (onglet Forensic) |
| `E` | Export CSV (onglet Forensic) |
| `h` / `x` | Export HTML / STIX (onglet Forensic) |
| `q` / `Ctrl+C` | Quitter |

---

## Dépendances clés

```
+---------------------------+----------------------------------+------------------+
|      Bibliothèque         |                 Usage            |        CGO ?     |
+---------------------------+----------------------------------+------------------+
| charmbracelet/bubbletea   | Framework TUI                    | Non              |
| charmbracelet/lipgloss    | Styles terminaux                 | Non              |
| charmbracelet/bubbles     | Composants (viewport)            | Non              |
| spf13/cobra               | CLI                              | Non              |
| shirou/gopsutil           | Métriques système                | Non              |
| gen2brain/beeep           | Notifications bureau             | Non              |
| rs/zerolog                | Logging structuré                | Non              |
| gocarina/gocsv            | Export CSV                       | Non              |
| fastapi / uvicorn         | API Agent IA                     | Non              |
| openai / anthropic / ollama| Clients LLM                     | Non              |
+---------------------------+----------------------------------+------------------+
```
