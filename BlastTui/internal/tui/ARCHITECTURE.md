# Architecture P0 — BLAST TUI (Post-Refactor)

> **Source** : Décision Président 2026-07-09 — "Core Durci → Extensions Propres"
> **Statut** : Validé par Architect — Prêt pour implémentation Builders

---

## 1. Interface `PanelModel` (`panels/panel.go`)

```go
package panels

import (
	"tea "github.com/charmbracelet/bubbletea"
)

// PanelModel est l'interface que TOUS les panneaux doivent implémenter.
// Aucun état partagé, aucune dépendance croisée.
type PanelModel interface {
	// Init initialise le panel (commandes de démarrage, abonnements)
	Init() tea.Cmd

	// Update traite un message et retourne le modèle mis à jour + commandes.
	// DOIT retourner le même type concret (pattern Bubbletea).
	Update(msg tea.Msg) (PanelModel, tea.Cmd)

	// View rend le panel dans l'espace alloué.
	View() string

	// SetSize notifie un changement de taille (WindowSizeMsg).
	// Optionnel : implémentation par défaut no-op fournie.
	SetSize(width, height int)
}

// PanelBase fournit les implémentations par défaut communes.
type PanelBase struct{}

func (PanelBase) SetSize(width, height int) {}
```

**Règle** : Chaque panel concret (MonitorPanel, NetworkPanel, etc.) embed `PanelBase` et implémente les 3 méthodes requises.

---

## 2. Types Messages Centraux (`msg/messages.go`)

```go
package msg

import (
	"time"
	"github.com/Lemillion24/blast/internal/monitor"
	"github.com/Lemillion24/blast/internal/network"
	"github.com/Lemillion24/blast/internal/security"
	"github.com/Lemillion24/blast/internal/forensic"
	"github.com/Lemillion24/blast/internal/alerts"
)

// ─── Messages Système (Tick, Config) ───

// TickMsg : pulsation 1s pour rafraîchissement périodique
type TickMsg time.Time

// ConfigChangedMsg : hot-reload config détecté
type ConfigChangedMsg struct {
	Config *Config // config blast.yaml parsée
}

// ─── Messages Métriques (un par domaine) ───

// StatsMsg : métriques système (CPU, RAM, Disk, TopProcesses)
type StatsMsg monitor.SystemStats

// ConnectionsMsg : connexions réseau actives
type ConnectionsMsg []network.Connection

// RulesLoadedMsg : règles YAML/YARA chargées
type RulesLoadedMsg []security.Rule

// ScanResultMsg : alertes d'un scan sécurité
type ScanResultMsg []security.Alert

// ─── Messages Forensic / Logs / Alerts ───

// EventMsg : événement forensic (timeline)
type EventMsg forensic.EventMsg

// ExportDoneMsg : export JSON/CSV terminé
type ExportDoneMsg string // chemin fichier

// LogLineMsg : ligne de log pour panneau Logs
type LogLineMsg string

// AlertNotifMsg : notification alerte (multi-canaux)
type AlertNotifMsg alerts.Notification

// ─── Messages Agent IA (asynchrones, non-bloquants) ───

// AgentEventMsg : événement générique agent
type AgentEventMsg struct {
	Type   string // "SYSTEM", "NETWORK", "SECURITY"
	Detail string
}

// AgentStatusMsg : santé connexion agent
type AgentStatusMsg struct {
	Connected bool
	Error     string
	Version   string
}

// AgentAlertsMsg : alertes enrichies depuis l'agent
type AgentAlertsMsg []AgentEnrichedAlert

// AgentAnalyzeResultMsg : réponse LLM à une requête
type AgentAnalyzeResultMsg struct {
	Query    string
	Response *AgentAnalysisResponse
}

// AgentQueryMsg : requête utilisateur vers LLM (depuis panel Agent)
type AgentQueryMsg struct {
	Instruction string
}

// ─── Messages UI Internes ───

// RefreshMsg : demande de rafraîchissement explicite (clavier, etc.)
type RefreshMsg struct{}

// PanelFocusMsg : changement d'onglet actif
type PanelFocusMsg int // Tab index
```

**Principe** : Un type = un domaine. Pas de `interface{}`. Pas de message "fourre-tout".

---

## 3. `MessageRouter` (`router/router.go`)

```go
package router

import (
	"tea "github.com/charmbracelet/bubbletea"
	"github.com/Lemillion24/blast/internal/tui/msg"
	"github.com/Lemillion24/blast/internal/tui/panels"
)

// MessageRouter est le SEUL point de couplage entre AppModel et les panels.
// Il connaît la mapping MessageType → Panel cible.
type MessageRouter struct {
	panels map[msg.MessageType]panels.PanelModel
}

// NewMessageRouter crée le router avec la registry des panels.
func NewMessageRouter(panels map[msg.MessageType]panels.PanelModel) *MessageRouter {
	return &MessageRouter{panels: panels}
}

// Route dispatch un message vers le bon panel.
// Retourne (modèle mis à jour, commande) ou (nil, nil) si message non routé.
func (r *MessageRouter) Route(m panels.PanelModel, msg tea.Msg) (panels.PanelModel, tea.Cmd) {
	// 1. Messages globaux (tous les panels)
	if r.isGlobal(msg) {
		return r.broadcastAll(m, msg)
	}

	// 2. Messages typés → panel spécifique
	if targetType := r.messageTarget(msg); targetType != nil {
		if panel, ok := r.panels[targetType]; ok {
			return panel.Update(msg)
		}
	}

	// 3. Par défaut : panel actif (clavier, etc.)
	return m.Update(msg)
}

// messageTarget mappe un message concret vers son type de panel cible.
func (r *MessageRouter) messageTarget(msg tea.Msg) msg.MessageType {
	switch msg.(type) {
	case msg.StatsMsg:
		return msg.MsgTypeMonitor
	case msg.ConnectionsMsg:
		return msg.MsgTypeNetwork
	case msg.RulesLoadedMsg, msg.ScanResultMsg:
		return msg.MsgTypeSecurity
	case msg.EventMsg, msg.ExportDoneMsg:
		return msg.MsgTypeForensic
	case msg.LogLineMsg:
		return msg.MsgTypeLogs
	case msg.AlertNotifMsg:
		return msg.MsgTypeLogs // alerts → logs panel aussi
	case msg.AgentEventMsg, msg.AgentStatusMsg, msg.AgentAlertsMsg, msg.AgentAnalyzeResultMsg:
		return msg.MsgTypeAgent
	default:
		return msg.MsgTypeUnknown
	}
}

func (r *MessageRouter) isGlobal(msg tea.Msg) bool {
	switch msg.(type) {
	case tea.WindowSizeMsg, msg.TickMsg, msg.ConfigChangedMsg, msg.RefreshMsg:
		return true
	default:
		return false
	}
}

func (r *MessageRouter) broadcastAll(m panels.PanelModel, msg tea.Msg) (panels.PanelModel, tea.Cmd) {
	var cmds []tea.Cmd
	for _, p := range r.panels {
		_, cmd := p.Update(msg)
		cmds = append(cmds, cmd)
	}
	return m, tea.Batch(cmds...)
}
```

**Types de panels** (dans `msg/types.go`) :
```go
type MessageType int
const (
	MsgTypeUnknown MessageType = iota
	MsgTypeMonitor
	MsgTypeNetwork
	MsgTypeSecurity
	MsgTypeForensic
	MsgTypeLogs
	MsgTypeAgent
)
```

---

## 4. `AppModel` Structure (`app/app.go`)

```go
package app

import (
	"tea "github.com/charmbracelet/bubbletea"
	"github.com/Lemillion24/blast/internal/tui/panels"
	"github.com/Lemillion24/blast/internal/tui/router"
	"github.com/Lemillion24/blast/internal/tui/msg"
	"github.com/Lemillion24/blast/internal/alerts"
	"github.com/Lemillion24/blast/internal/agentapi"
	"github.com/Lemillion24/blast/internal/security"
)

// AppModel est le modèle racine MINCE — coordination seulement.
// ZÉRO logique métier. < 150 lignes.
type AppModel struct {
	// État UI pur
	activeTab    msg.MessageType
	width, height int
	ready         bool

	// Panels (implémentent PanelModel)
	panels map[msg.MessageType]panels.PanelModel

	// Router (seul couplage)
	router *router.MessageRouter

	// État alertes (UI seulement)
	alertCount   int
	lastAlertTime map[string]time.Time

	// Dépendances techniques (injection)
	alertManager *alerts.Manager
	alertChan    chan alerts.Notification
	scanner      *security.Scanner
	agentClient  *agentapi.Client

	// Agent modal
	showAgentModal bool
	agentPanel     panels.PanelModel

	// Tickers
	agentTickCount int
}

// NewAppModel construit l'application avec injection de dépendances.
func NewAppModel(deps Dependencies) *AppModel { ... }

// Dependencies = configuration externe (testable, mockable).
type Dependencies struct {
	AlertManager *alerts.Manager
	AlertChan    chan alerts.Notification
	Scanner      *security.Scanner
	AgentClient  *agentapi.Client
	Config       *Config
}
```

**Champs INTERDITS dans AppModel** :
- ❌ Logique de seuils (CPU > 90%)
- ❌ Corrélation réseau
- ❌ Parsing règles YAML
- ❌ Formatage logs
- ❌ Gestion cache DNS/inode

**Tout ça vit dans les panels ou services injectés.**

---

## 5. Table de Routage Messages → Panels

| Message Type | Panel Cible | Notes |
|--------------|-------------|-------|
| `TickMsg` | **TOUS** (broadcast) | Rafraîchissement périodique |
| `ConfigChangedMsg` | **TOUS** | Hot-reload |
| `WindowSizeMsg` | **TOUS** | Resize |
| `RefreshMsg` | **TOUS** | Rafraîchissement manuel |
| `StatsMsg` | `MonitorPanel` | Métriques système |
| `ConnectionsMsg` | `NetworkPanel` | Connexions réseau |
| `RulesLoadedMsg` | `SecurityPanel` | Règles chargées |
| `ScanResultMsg` | `SecurityPanel` | Résultats scan |
| `EventMsg` | `ForensicPanel` | Timeline |
| `ExportDoneMsg` | `ForensicPanel` | Export terminé |
| `LogLineMsg` | `LogsPanel` | Ligne de log |
| `AlertNotifMsg` | `LogsPanel` + `ForensicPanel` | Alerte → log + timeline |
| `AgentEventMsg` | `AgentPanel` | Événement agent |
| `AgentStatusMsg` | `AgentPanel` | Santé agent |
| `AgentAlertsMsg` | `AgentPanel` | Alertes enrichies |
| `AgentAnalyzeResultMsg` | `AgentPanel` | Réponse LLM |
| `AgentQueryMsg` | `AgentPanel` | Requête utilisateur |
| `PanelFocusMsg` | `AppModel` (change `activeTab`) | Navigation clavier |

---

## 6. Commandes Réutilisables (`cmd/commands.go`)

```go
package cmd

import (
	"time"
	"tea "github.com/charmbracelet/bubbletea"
	"github.com/Lemillion24/blast/internal/tui/msg"
)

// TickCmd : pulsation 1s
func TickCmd() tea.Cmd {
	return tea.Tick(time.Second, func(t time.Time) tea.Msg {
		return msg.TickMsg(t)
	})
}

// ListenAlertCmd : écoute canal alertes
func ListenAlertCmd(ch <-chan alerts.Notification) tea.Cmd {
	return func() tea.Msg {
		return msg.AlertNotifMsg(<-ch)
	}
}

// AgentHealthCheckCmd : vérification santé agent (non-bloquant)
func AgentHealthCheckCmd(client *agentapi.Client) tea.Cmd {
	return func() tea.Msg {
		if client == nil {
			return msg.AgentStatusMsg{Connected: false, Error: "no client"}
		}
		if err := client.Health(); err != nil {
			return msg.AgentStatusMsg{Connected: false, Error: err.Error()}
		}
		return msg.AgentStatusMsg{Connected: true, Version: "0.1.0"}
	}
}

// SendStatsToAgentCmd, SendConnsToAgentCmd, SendAlertsToAgentCmd...
// (wrappers non-bloquants vers agentapi.Client)
```

---

## 7. Décisions Clés (ADR-lite)

| # | Décision | Justification |
|---|----------|---------------|
| **ADR-001** | `PanelModel` interface + `PanelBase` | Permet tests unitaires isolés (`tea.NewTestModel`), mock panels, swap implémentations |
| **ADR-002** | Messages = types concrets dans `msg/` | Évite `interface{}`, permet switch typé, documentation vivante, routing statique |
| **ADR-003** | `MessageRouter` unique point de couplage | Un seul endroit à modifier pour ajouter panel/message ; AppModel ignorant des détails |
| **ADR-004** | `AppModel` = état UI + coordination seulement | Testable, petit (<150 lignes), logique métier dans panels/services |
| **ADR-005** | Dépendances injectées via `Dependencies` struct | Mockable en tests, pas de singleton global, config externe |
| **ADR-006** | Broadcast global pour `TickMsg`, `ConfigChangedMsg`, `WindowSizeMsg` | Simplifie panels (pas de cas spécial), garantit cohérence |
| **ADR-007** | Panels indépendants (pas d'import croisé) | Build parallèle, tests isolés, déploiement modulaire futur |

---

## 8. Support Exigences P0

| Exigence | Support Architecture |
|----------|---------------------|
| **Hot-reload config** (P0-14) | `ConfigChangedMsg` broadcast → tous panels reçoivent → `SetSize` ou reload interne |
| **Circuit Breaker Agent** (P0-16) | `AgentClient` wrapper dans `Dependencies` ; `AgentHealthCheckCmd` périodique ; panel `AgentPanel` affiche état ; queue locale dans `AppModel` si breaker open |
| **Tests unitaires panels** (P0-11/12) | `PanelModel` interface → `tea.NewTestModel(panel)` → assertions sur `View()`, `Update()` ; pas de `AppModel` requis |

---

## 9. Plan Migration (Builder Checklist)

```
1. Créer dossiers + msg/messages.go + msg/types.go
2. Créer panels/panel.go (interface + base)
3. Extraire CHAQUE panel de model.go → panels/{monitor,network,security,forensic,logs,agent}.go
4. Créer router/router.go + registry map
5. Créer app/app.go (AppModel mince + NewAppModel)
6. Créer cmd/commands.go
7. Adapter main.go → NewAppModel(Dependencies{...})
8. Tests : tea.NewTestModel pour chaque panel
9. Supprimer model.go legacy
```

**Ordre impératif** : 1→2→3→4→5→6→7→8→9. Pas de saut.

---

*Validé par Architect — 2026-07-09*
*Prochaine étape : Builders sur tâches P0-01 à P0-13*