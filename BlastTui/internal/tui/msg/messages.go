package msg

import (
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/Lemillion24/blast/internal/agentapi"
	"github.com/Lemillion24/blast/internal/alerts"
	"github.com/Lemillion24/blast/internal/config"
	"github.com/Lemillion24/blast/internal/forensic"
	"github.com/Lemillion24/blast/internal/monitor"
	"github.com/Lemillion24/blast/internal/network"
	"github.com/Lemillion24/blast/internal/security"
)

// ─── Messages globaux (broadcast à tous les panels) ───

// TickMsg envoyé périodiquement pour rafraîchir les données.
type TickMsg time.Time

// WindowSizeMsg propagé à tous les panels (viewport, layout).
type WindowSizeMsg tea.WindowSizeMsg

// KeyMsg pour propager les événements clavier.
type KeyMsg = tea.KeyMsg

// RefreshMsg demande un rafraîchissement explicite (clavier, etc.).
type RefreshMsg struct{}

// ConfigChangedMsg notifie le rechargement de la configuration.
type ConfigChangedMsg struct {
	Config          *config.Config
	RefreshInterval time.Duration
	// Ajouter autres champs config au besoin
}

// ─── Messages domaine (routing typé) ───

// StatsMsg transporte les métriques système vers MonitorPanel.
type StatsMsg monitor.SystemStats

// ConnectionsMsg transporte les connexions réseau vers NetworkPanel.
type ConnectionsMsg []network.Connection

// RulesLoadedMsg transporte les règles chargées vers SecurityPanel.
type RulesLoadedMsg []security.Rule

// ScanResultMsg transporte les alertes de scan vers SecurityPanel.
type ScanResultMsg []security.Alert

// EventMsg transporte un événement forensic vers ForensicPanel.
type EventMsg forensic.EventMsg

// ExportDoneMsg notifie la fin d'export vers ForensicPanel.
type ExportDoneMsg string

// LogLineMsg transporte une ligne de log vers LogsPanel.
type LogLineMsg string

// AlertNotifMsg transporte une alerte du manager vers AppModel (routing interne).
type AlertNotifMsg alerts.Notification

// ─── Messages Agent IA ───

// AgentEventMsg événement générique agent.
type AgentEventMsg struct {
	Type   string
	Detail string
}

// AgentStatusMsg état de connexion agent.
type AgentStatusMsg struct {
	Connected bool
	Error     string
	Version   string
}

// AgentAlertsMsg alertes enrichies depuis l'agent.
type AgentAlertsMsg []agentapi.EnrichedAlert

// AgentAnalyzeResultMsg résultat d'analyse LLM.
type AgentAnalyzeResultMsg struct {
	Query    string
	Response *agentapi.AnalysisResponse
}

// AgentQueryMsg requête utilisateur vers l'agent.
type AgentQueryMsg struct {
	Instruction string
}