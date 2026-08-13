package app

import (
	"os"
	"path/filepath"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/rs/zerolog"

	"github.com/Lemillion24/blast/internal/config"
	"github.com/Lemillion24/blast/internal/consent"
	"github.com/Lemillion24/blast/internal/tui/msg"
	"github.com/Lemillion24/blast/internal/tui/panels"
	"github.com/Lemillion24/blast/internal/tui/router"
)

// NewAppModel construit l'application avec injection de dépendances.
func NewAppModel(deps Dependencies) *AppModel {
	cfg := deps.Config
	if cfg == nil {
		cfg = config.DefaultConfig()
	}

	// Créer les panels
	monitorPanel := panels.NewMonitorPanel(cfg.Monitor.TopProcesses, cfg.Monitor.DiskPath)
	networkPanel := panels.NewNetworkPanel(cfg.Network.ResolveDNS, cfg.Network.DNSCacheTTL)
	securityPanel := panels.NewSecurityPanel(deps.Scanner, cfg.Security.QuickScanTargets)
	forensicPanel := panels.NewForensicPanel(
		cfg.Forensic.ExportDir,
		cfg.Forensic.MaxEvents,
		deps.EventStore,
	)
	logsPanel := panels.NewLogsPanel()
	agentPanel := panels.NewAgentPanel()

	// Registry des panels par type de message
	panelRegistry := map[msg.MessageType]panels.PanelModel{
		msg.MsgTypeMonitor:  &monitorPanel,
		msg.MsgTypeNetwork:  &networkPanel,
		msg.MsgTypeSecurity: &securityPanel,
		msg.MsgTypeForensic: &forensicPanel,
		msg.MsgTypeLogs:     &logsPanel,
		msg.MsgTypeAgent:    &agentPanel,
	}

	rtr := router.NewMessageRouter(&panelRegistry)

	// Intervalle de rafraîchissement par défaut (1s)
	refreshInterval := time.Second
	if cfg.App.RefreshInterval > 0 {
		refreshInterval = cfg.App.RefreshInterval
	}

	m := &AppModel{
		activeTab:       msg.MsgTypeMonitor,
		panels:          panelRegistry,
		router:          rtr,
		alertManager:    deps.AlertManager,
		alertChan:       deps.AlertChan,
		agentClient:     deps.AgentClient,
		lastAlertTime:   make(map[string]time.Time),
		agentPanel:      &agentPanel,
		config:          cfg,
		configPath:      deps.ConfigPath,
		refreshInterval: refreshInterval,
	}

	// Consentement premier lancement : demandé tant qu'aucun enregistrement
	// valide n'existe pour le fichier configuré.
	m.consentFile = cfg.App.ConsentFile
	if m.consentFile != "" {
		if accepted, err := consent.IsAccepted(m.consentFile); err != nil {
			m.logger.Warn().Err(err).Msg("consentement indécidable, traité comme refus")
			m.consentPending = true
		} else {
			m.consentPending = !accepted
		}
	}

	logLevel := zerolog.InfoLevel
	if cfg.App.LogLevel != "" {
		if l, err := zerolog.ParseLevel(cfg.App.LogLevel); err == nil {
			logLevel = l
		}
	}

	logFile := "logs/blast.log"
	if cfg.App.LogFile != "" {
		logFile = cfg.App.LogFile
	}
	if err := os.MkdirAll(filepath.Dir(logFile), 0o750); err == nil {
		f, err := os.OpenFile(logFile, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o640)
		if err == nil {
			m.logFile = f
			m.logger = zerolog.New(f).Level(logLevel).With().Timestamp().Logger()
		} else {
			m.logger = zerolog.New(os.Stderr).Level(logLevel).With().Timestamp().Logger()
		}
	} else {
		m.logger = zerolog.New(os.Stderr).Level(logLevel).With().Timestamp().Logger()
	}

	return m
}

// Init implémente tea.Model.Init
func (m *AppModel) Init() tea.Cmd {
	cmds := []tea.Cmd{
		m.tickCmd(),
		m.monitorPanel().Init(),
		m.networkPanel().Init(),
		m.securityPanel().Init(),
		m.forensicPanel().Init(),
		m.logsPanel().Init(),
		m.agentPanel.Init(),
	}
	if m.alertChan != nil {
		cmds = append(cmds, m.listenAlertCmd())
	}
	return tea.Batch(cmds...)
}
