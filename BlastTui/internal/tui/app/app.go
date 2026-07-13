package app

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/rs/zerolog"

	"github.com/Lemillion24/blast/internal/alerts"
	"github.com/Lemillion24/blast/internal/agentapi"
	"github.com/Lemillion24/blast/internal/config"
	"github.com/Lemillion24/blast/internal/security"
	"github.com/Lemillion24/blast/internal/tui/msg"
	"github.com/Lemillion24/blast/internal/tui/panels"
	"github.com/Lemillion24/blast/internal/tui/router"
	"github.com/Lemillion24/blast/internal/tui/styles"
)

// Dependencies = configuration externe (testable, mockable).
type Dependencies struct {
	AlertManager *alerts.Manager
	AlertChan    chan alerts.Notification
	Scanner      *security.Scanner
	AgentClient  *agentapi.BreakerClient  // Changé: BreakerClient au lieu de Client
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
	scanner      *security.Scanner
	agentClient  *agentapi.BreakerClient  // Changé: BreakerClient

	// Config hot-reload
	config       *config.Config
	configPath   string
	configStop   func() error
	refreshInterval time.Duration

	// Agent modal
	showAgentModal bool
	agentPanel     *panels.AgentPanel

	// Tickers
	agentTickCount int

	// Logger zerolog
	logger zerolog.Logger
}

// NewAppModel construit l'application avec injection de dépendances.
func NewAppModel(deps Dependencies) *AppModel {
	// Créer les panels
	monitorPanel := panels.NewMonitorPanel()
	networkPanel := panels.NewNetworkPanel()
	securityPanel := panels.NewSecurityPanel()
	forensicPanel := panels.NewForensicPanel()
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
	if deps.Config != nil && deps.Config.App.RefreshInterval > 0 {
		refreshInterval = deps.Config.App.RefreshInterval
	}

	m := &AppModel{
		activeTab:       msg.MsgTypeMonitor,
		panels:          panelRegistry,
		router:          rtr,
		alertManager:    deps.AlertManager,
		alertChan:       deps.AlertChan,
		scanner:         deps.Scanner,
		agentClient:     deps.AgentClient,
		lastAlertTime:   make(map[string]time.Time),
		agentPanel:      &agentPanel,
		config:          deps.Config,
		configPath:      deps.ConfigPath,
		refreshInterval: refreshInterval,
		logger:          zerolog.New(os.Stderr).With().Timestamp().Logger(),
	}

	// Démarrer le watcher de config si chemin fourni
	if m.configPath != "" {
		stop, err := config.WatchConfig(m.configPath, m.onConfigChange)
		if err != nil {
			m.logger.Error().Err(err).Str("path", m.configPath).Msg("config watcher error")
		} else {
			m.configStop = stop
			m.logger.Info().Str("path", m.configPath).Msg("config watcher started")
		}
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

// Update implémente tea.Model.Update
func (m *AppModel) Update(teaMsg tea.Msg) (tea.Model, tea.Cmd) {
	// Panic recovery - capture panics dans les panels
	defer func() {
		if r := recover(); r != nil {
			m.logger.Error().Interface("panic", r).Msg("Panic recovered in AppModel.Update")
		}
	}()

	var cmds []tea.Cmd

	switch teaMsg := teaMsg.(type) {
	case tea.KeyMsg:
		if m.showAgentModal {
			switch teaMsg.String() {
			case "q", "ctrl+c":
				if m.configStop != nil {
					_ = m.configStop()
				}
				return m, tea.Quit
			case "esc":
				if m.agentPanel.InputEmpty() {
					m.showAgentModal = false
				} else {
					cmds = append(cmds, m.updateAgentPanel(teaMsg)...)
				}
			case "tab", "shift+tab":
				// Ignorer le changement d'onglet quand la modale est ouverte
			default:
				// Mode modal : toutes les touches vont au panneau agent
				cmds = append(cmds, m.updateAgentPanel(teaMsg)...)
			}
			return m, tea.Batch(cmds...)
		}

		switch teaMsg.String() {
		case "q", "ctrl+c":
			if m.configStop != nil {
				_ = m.configStop()
			}
			return m, tea.Quit
		case "tab":
			m.nextTab()
		case "shift+tab":
			m.prevTab()
		case "1":
			m.activeTab = msg.MsgTypeMonitor
		case "2":
			m.activeTab = msg.MsgTypeNetwork
		case "3":
			m.activeTab = msg.MsgTypeSecurity
		case "4":
			m.activeTab = msg.MsgTypeForensic
		case "5":
			m.activeTab = msg.MsgTypeLogs
		case "6":
			m.activeTab = msg.MsgTypeAgent
		case "l", "L":
			m.showAgentModal = true
			u, _ := m.agentPanel.Update(tea.WindowSizeMsg{
				Width:  m.modalContentWidth(),
				Height: m.modalContentHeight(),
			})
			if ap, ok := u.(panels.AgentPanel); ok {
				m.agentPanel = &ap
				m.panels[msg.MsgTypeAgent] = m.agentPanel
			}
			cmds = append(cmds, m.agentHealthCheckCmd())
		default:
			// Touches non-navigation : propager au panneau actif
			cmds = append(cmds, m.updateActivePanel(teaMsg)...)
		}
		return m, tea.Batch(cmds...)

	case tea.WindowSizeMsg:
		m.width = teaMsg.Width
		m.height = teaMsg.Height
		m.ready = true
		// Propager à TOUS les panneaux
		cmds = append(cmds, m.updateAllPanels(teaMsg)...)
		return m, tea.Batch(cmds...)

	case msg.TickMsg:
		m.logger.Debug().Msg("tick")
		cmds = append(cmds, m.tickCmd())
		m.cleanupAlertCooldown()
		refresh := msg.RefreshMsg{}
		cmds = append(cmds, m.broadcastToAll(refresh)...)

		// Périodiquement : santé agent (toutes les 5s)
		m.agentTickCount++
		if m.agentTickCount%5 == 0 && m.agentClient != nil {
			cmds = append(cmds, m.agentHealthCheckCmd())
		}
		return m, tea.Batch(cmds...)

	case msg.ConfigChangedMsg:
		// Config hot-reload : déjà géré par onConfigChange, mais on broadcast
		// au cas où le message viendrait de l'extérieur
		m.refreshInterval = teaMsg.RefreshInterval
		if teaMsg.Config != nil {
			m.config = teaMsg.Config
		}
		cmds = append(cmds, m.broadcastToAll(teaMsg)...)
		m.logger.Debug().Msg("config changed msg received")
		return m, tea.Batch(cmds...)

	case msg.AlertNotifMsg:
		m.alertCount++
		m.logger.Warn().Str("level", teaMsg.Level.String()).Str("title", teaMsg.Title).Msg("alert received")
		if m.alertChan != nil {
			cmds = append(cmds, m.listenAlertCmd())
		}
		logLine := msg.LogLineMsg(fmt.Sprintf("[%s] [ALERT/%s] %s: %s",
			teaMsg.Timestamp.Format("15:04:05"), teaMsg.Level.String(), teaMsg.Title, teaMsg.Message))
		cmds = append(cmds, m.feedLog(logLine)...)

	// ─── Messages spécifiques routés via router ───
	default:
		// Déléguer au router
		activePanel := m.activePanel()
		updatedPanel, cmd := m.router.Route(activePanel, teaMsg)
		if updatedPanel != nil {
			m.setActivePanel(updatedPanel.(panels.PanelModel))
		}
		if cmd != nil {
			cmds = append(cmds, cmd)
		}
		return m, tea.Batch(cmds...)
	}

	return m, tea.Batch(cmds...)
}

// onConfigChange est appelé quand le fichier de config change (hot-reload).
func (m *AppModel) onConfigChange(cfg *config.Config) {
	m.config = cfg
	if cfg.App.RefreshInterval > 0 {
		m.refreshInterval = cfg.App.RefreshInterval
		m.logger.Info().Dur("interval", m.refreshInterval).Msg("config reload: refresh interval updated")
	}
	// Notifier tous les panels du changement de config
	msg := msg.ConfigChangedMsg{
		Config:          cfg,
		RefreshInterval: m.refreshInterval,
	}
	// Envoyer via le router (broadcast global)
	for _, p := range m.panels {
		p.Update(msg)
	}
	m.logger.Info().Msg("config reloaded and broadcast to panels")
}

// View implémente tea.Model.View
func (m *AppModel) View() string {
	if !m.ready {
		return "\n  Initialisation de BLAST..."
	}

	if m.showAgentModal {
		return m.renderAgentModal()
	}

	header := m.renderTabs()
	statusBar := m.renderStatusBar()

	contentHeight := m.height - lipgloss.Height(header) - lipgloss.Height(statusBar)
	if contentHeight < 1 {
		contentHeight = 1
	}

	content := lipgloss.Place(
		m.width, contentHeight,
		lipgloss.Left, lipgloss.Top,
		m.renderActivePanel(),
	)

	return lipgloss.JoinVertical(
		lipgloss.Left,
		header,
		content,
		statusBar,
	)
}

// ─── Helpers privés ───

func (m *AppModel) activePanel() panels.PanelModel {
	return m.panels[m.activeTab]
}

func (m *AppModel) setActivePanel(p panels.PanelModel) {
	m.panels[m.activeTab] = p
}

func (m *AppModel) monitorPanel() *panels.MonitorPanel {
	if p, ok := m.panels[msg.MsgTypeMonitor].(*panels.MonitorPanel); ok {
		return p
	}
	if p, ok := m.panels[msg.MsgTypeMonitor].(panels.MonitorPanel); ok {
		return &p
	}
	return nil
}

func (m *AppModel) networkPanel() *panels.NetworkPanel {
	if p, ok := m.panels[msg.MsgTypeNetwork].(*panels.NetworkPanel); ok {
		return p
	}
	if p, ok := m.panels[msg.MsgTypeNetwork].(panels.NetworkPanel); ok {
		return &p
	}
	return nil
}

func (m *AppModel) securityPanel() *panels.SecurityPanel {
	if p, ok := m.panels[msg.MsgTypeSecurity].(*panels.SecurityPanel); ok {
		return p
	}
	if p, ok := m.panels[msg.MsgTypeSecurity].(panels.SecurityPanel); ok {
		return &p
	}
	return nil
}

func (m *AppModel) forensicPanel() *panels.ForensicPanel {
	if p, ok := m.panels[msg.MsgTypeForensic].(*panels.ForensicPanel); ok {
		return p
	}
	if p, ok := m.panels[msg.MsgTypeForensic].(panels.ForensicPanel); ok {
		return &p
	}
	return nil
}

func (m *AppModel) logsPanel() *panels.LogsPanel {
	if p, ok := m.panels[msg.MsgTypeLogs].(*panels.LogsPanel); ok {
		return p
	}
	if p, ok := m.panels[msg.MsgTypeLogs].(panels.LogsPanel); ok {
		return &p
	}
	return nil
}

func (m *AppModel) updateActivePanel(teaMsg tea.Msg) []tea.Cmd {
	var cmds []tea.Cmd
	func() {
		defer func() {
			if r := recover(); r != nil {
				m.logger.Error().Interface("panic", r).Msg("Panic recovered in updateActivePanel")
			}
		}()
		updated, cmd := m.activePanel().Update(teaMsg)
		// Store as pointer to maintain consistency
		if pm, ok := updated.(panels.PanelModel); ok {
			m.setActivePanel(pm)
		}
		cmds = append(cmds, cmd)
	}()
	return cmds
}

func (m *AppModel) updateAllPanels(teaMsg tea.Msg) []tea.Cmd {
	var cmds []tea.Cmd
	for tab, p := range m.panels {
		func(tab msg.MessageType, p panels.PanelModel) {
			defer func() {
				if r := recover(); r != nil {
					m.logger.Error().Interface("panic", r).Msg("Panic recovered in panel update")
				}
			}()
			updated, cmd := p.Update(teaMsg)
			if pm, ok := updated.(panels.PanelModel); ok {
				m.panels[tab] = pm
				// Sync agentPanel field if this is the agent panel
				if tab == msg.MsgTypeAgent {
					if ap, ok := pm.(*panels.AgentPanel); ok {
						m.agentPanel = ap
					} else if ap, ok := pm.(panels.AgentPanel); ok {
						m.agentPanel = &ap
					}
				}
			}
			cmds = append(cmds, cmd)
		}(tab, p)
	}
	return cmds
}

func (m *AppModel) broadcastToAll(teaMsg tea.Msg) []tea.Cmd {
	var cmds []tea.Cmd
	for tab, p := range m.panels {
		func(tab msg.MessageType, p panels.PanelModel) {
			defer func() {
				if r := recover(); r != nil {
					m.logger.Error().Interface("panic", r).Msg("Panic recovered in broadcast")
				}
			}()
			updated, cmd := p.Update(teaMsg)
			if pm, ok := updated.(panels.PanelModel); ok {
				m.panels[tab] = pm
				// Sync agentPanel field if this is the agent panel
				if tab == msg.MsgTypeAgent {
					if ap, ok := pm.(*panels.AgentPanel); ok {
						m.agentPanel = ap
					} else if ap, ok := pm.(panels.AgentPanel); ok {
						m.agentPanel = &ap
					}
				}
			}
			cmds = append(cmds, cmd)
		}(tab, p)
	}
	return cmds
}

func (m *AppModel) updateAgentPanel(teaMsg tea.Msg) []tea.Cmd {
	u, c := m.agentPanel.Update(teaMsg)
	if ap, ok := u.(panels.AgentPanel); ok {
		m.agentPanel = &ap
		// Also update the map to keep it in sync
		m.panels[msg.MsgTypeAgent] = m.agentPanel
	}
	return []tea.Cmd{c}
}

func (m *AppModel) feedLog(line msg.LogLineMsg) []tea.Cmd {
	u, c := m.logsPanel().Update(line)
	m.panels[msg.MsgTypeLogs] = u.(panels.PanelModel)
	return []tea.Cmd{c}
}

// cleanupAlertCooldown purge les entrées expirées de lastAlertTime pour éviter la fuite mémoire.
func (m *AppModel) cleanupAlertCooldown() {
	now := time.Now()
	for key, last := range m.lastAlertTime {
		if now.Sub(last) >= 30*time.Second {
			delete(m.lastAlertTime, key)
		}
	}
}

func (m *AppModel) tickCmd() tea.Cmd {
	interval := m.refreshInterval
	if interval <= 0 {
		interval = time.Second
	}
	return tea.Tick(interval, func(t time.Time) tea.Msg {
		return msg.TickMsg(t)
	})
}

func (m *AppModel) listenAlertCmd() tea.Cmd {
	return func() tea.Msg {
		notif := <-m.alertChan
		return msg.AlertNotifMsg(notif)
	}
}

func (m *AppModel) agentHealthCheckCmd() tea.Cmd {
	return func() tea.Msg {
		if m.agentClient == nil {
			m.logger.Debug().Msg("agent health check: no client")
			return msg.AgentStatusMsg{Connected: false, Error: "no client"}
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		done := make(chan error, 1)
		go func() {
			done <- m.agentClient.Health()
		}()

		select {
		case err := <-done:
			if err != nil {
				m.logger.Warn().Err(err).Msg("agent health check failed")
				return msg.AgentStatusMsg{Connected: false, Error: err.Error()}
			}
			m.logger.Debug().Msg("agent health check: connected")
			return msg.AgentStatusMsg{Connected: true, Version: "0.1.0"}
		case <-ctx.Done():
			m.logger.Warn().Msg("agent health check timeout")
			return msg.AgentStatusMsg{Connected: false, Error: "health check timeout"}
		}
	}
}

func (m *AppModel) modalContentWidth() int {
	w := int(float64(m.width) * 0.75)
	if w < 60 {
		w = 60
	}
	return w - 4
}

func (m *AppModel) modalContentHeight() int {
	h := int(float64(m.height) * 0.75)
	if h < 20 {
		h = 20
	}
	return h - 4
}

func (m *AppModel) renderAgentModal() string {
	modalW := int(float64(m.width) * 0.75)
	modalH := int(float64(m.height) * 0.75)
	if modalW < 60 {
		modalW = 60
	}
	if modalH < 20 {
		modalH = 20
	}
	if modalW > m.width {
		modalW = m.width
	}
	if modalH > m.height {
		modalH = m.height
	}

	u, _ := m.agentPanel.Update(tea.WindowSizeMsg{
		Width:  m.modalContentWidth(),
		Height: m.modalContentHeight(),
	})
	if ap, ok := u.(panels.AgentPanel); ok {
		m.agentPanel = &ap
		m.panels[msg.MsgTypeAgent] = m.agentPanel
	}

	title := styles.PanelTitle.Render(" Agent IA ")
	body := m.agentPanel.View()
	footer := styles.TextMuted.Render(" [Esc] Fermer | [Enter] Envoyer | 1-4 Actions rapides ")

	inner := lipgloss.JoinVertical(lipgloss.Left,
		title,
		body,
		footer,
	)

	modal := lipgloss.NewStyle().
		Width(modalW).
		Height(modalH).
		Border(lipgloss.RoundedBorder()).
		BorderForeground(styles.ColorPrimary).
		Padding(0, 1).
		Render(inner)

	return lipgloss.Place(
		m.width, m.height,
		lipgloss.Center, lipgloss.Center,
		modal,
	)
}

func (m *AppModel) renderTabs() string {
	var tabs []string
	tabNames := map[msg.MessageType]string{
		msg.MsgTypeMonitor:  "  Monitoring ",
		msg.MsgTypeNetwork:  "  Réseau    ",
		msg.MsgTypeSecurity: "  Sécurité  ",
		msg.MsgTypeForensic: "  Forensic  ",
		msg.MsgTypeLogs:     "  Logs      ",
		msg.MsgTypeAgent:    "  Agent     ",
	}
	for _, tab := range tabOrder {
		name := tabNames[tab]
		if tab == m.activeTab {
			tabs = append(tabs, styles.PanelTitle.Render(name))
		} else {
			tabs = append(tabs, styles.TextMuted.Render(name))
		}
	}
	return lipgloss.JoinHorizontal(lipgloss.Top, tabs...)
}

func (m *AppModel) renderActivePanel() string {
	if p := m.activePanel(); p != nil {
		return p.View()
	}
	return "  Panel not initialized"
}

func (m *AppModel) renderStatusBar() string {
	left := " BLAST v0.1.0 "
	right := " [Tab] Changer | 1-6 Panneaux | [l] Agent | [q] Quitter "

	if m.alertCount > 0 {
		left += styles.BadgeDanger.Render(
			"  " + strconv.Itoa(m.alertCount) + " alerte(s)",
		)
	}

	gap := m.width - lipgloss.Width(left) - lipgloss.Width(right)
	if gap < 0 {
		gap = 0
	}

	return styles.StatusBar.Width(m.width).Render(
		left + lipgloss.NewStyle().Width(gap).Render("") + right,
	)
}

// Liste des onglets valides dans l'ordre
var tabOrder = []msg.MessageType{
	msg.MsgTypeMonitor,
	msg.MsgTypeNetwork,
	msg.MsgTypeSecurity,
	msg.MsgTypeForensic,
	msg.MsgTypeLogs,
	msg.MsgTypeAgent,
}

func (m *AppModel) nextTab() {
	for i, t := range tabOrder {
		if t == m.activeTab {
			m.activeTab = tabOrder[(i+1)%len(tabOrder)]
			return
		}
	}
	m.activeTab = tabOrder[0]
}

func (m *AppModel) prevTab() {
	for i, t := range tabOrder {
		if t == m.activeTab {
			m.activeTab = tabOrder[(i-1+len(tabOrder))%len(tabOrder)]
			return
		}
	}
	m.activeTab = tabOrder[0]
}