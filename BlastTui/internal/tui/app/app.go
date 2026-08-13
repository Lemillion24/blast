package app

import (
	"os"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/rs/zerolog"

	"github.com/Lemillion24/blast/internal/agentapi"
	"github.com/Lemillion24/blast/internal/alerts"
	"github.com/Lemillion24/blast/internal/config"
	"github.com/Lemillion24/blast/internal/forensic"
	"github.com/Lemillion24/blast/internal/security"
	"github.com/Lemillion24/blast/internal/tui/msg"
	"github.com/Lemillion24/blast/internal/tui/panels"
	"github.com/Lemillion24/blast/internal/tui/router"
)

// Dependencies = configuration externe (testable, mockable).
type Dependencies struct {
	AlertManager *alerts.Manager
	AlertChan    chan alerts.Notification
	Scanner      *security.Scanner
	AgentClient  *agentapi.BreakerClient
	EventStore   *forensic.EventStore
	Config       *config.Config
	ConfigPath   string
}

// AppModel est le modèle racine MINCE — coordination seulement.
// ZÉRO logique métier. < 150 lignes.
type AppModel struct {
	// État UI pur
	activeTab     msg.MessageType
	width, height int
	ready         bool

	// Panels (implémentent PanelModel)
	panels map[msg.MessageType]panels.PanelModel

	// Router (seul couplage)
	router *router.MessageRouter

	// État alertes (UI seulement)
	alertCount    int
	lastAlertTime map[string]time.Time

	// Dépendances techniques (injection)
	alertManager *alerts.Manager
	alertChan    chan alerts.Notification
	agentClient  *agentapi.BreakerClient

	// Config hot-reload
	config          *config.Config
	configPath      string
	configStop      func() error
	refreshInterval time.Duration

	// Consentement premier lancement (brique sécurité utilisateur)
	consentFile    string
	consentPending bool

	// Agent modal
	showAgentModal bool
	agentPanel     *panels.AgentPanel

	// Tickers
	agentTickCount int

	// Logger zerolog
	logger  zerolog.Logger
	logFile *os.File

	// Bubble Tea program reference for sending messages from background goroutines
	program *tea.Program
}
