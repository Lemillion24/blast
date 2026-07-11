// Package tui gère l'interface utilisateur terminal de BLAST via Bubbletea.
// Architecture : un modèle racine (AppModel) qui contient N sous-modèles,
// un par panneau. Les messages (tea.Msg) circulent du root vers les panneaux.
package tui

import (
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"github.com/Lemillion24/blast/internal/agentapi"
	"github.com/Lemillion24/blast/internal/alerts"
	"github.com/Lemillion24/blast/internal/config"
	"github.com/Lemillion24/blast/internal/forensic"
	"github.com/Lemillion24/blast/internal/monitor"
	"github.com/Lemillion24/blast/internal/network"
	"github.com/Lemillion24/blast/internal/security"
	"github.com/Lemillion24/blast/internal/tui/components"
	"github.com/Lemillion24/blast/internal/tui/styles"
)

// Tab représente un onglet/panneau du TUI.
type Tab int

const (
	TabMonitor  Tab = iota
	TabNetwork
	TabSecurity
	TabForensic
	TabLogs
	tabCount
)

var tabNames = []string{
	"  Monitoring ",
	"  Réseau    ",
	" 󰒃 Sécurité  ",
	"  Forensic  ",
	"  Logs      ",
}

// TickMsg est envoyé périodiquement pour rafraîchir les données.
type TickMsg time.Time

// AlertNotifMsg transporte une notification d'alerte depuis le channel alerts.Manager.
type AlertNotifMsg alerts.Notification

// alertCooldown empêche le flood d'alertes identiques.
const alertCooldown = 30 * time.Second

// AppModel est le modèle racine de l'application Bubbletea.
type AppModel struct {
	activeTab Tab
	width     int
	height    int

	monitorPanel  components.MonitorPanel
	networkPanel  components.NetworkPanel
	securityPanel components.SecurityPanel
	forensicPanel components.ForensicPanel
	logsPanel     components.LogsPanel

	alertCount   int
	ready        bool
	alertManager *alerts.Manager
	alertChan    chan alerts.Notification
	scanner      *security.Scanner

	// Déduplication des alertes : clé → dernier timestamp
	lastAlertTime map[string]time.Time

	// Client IA Agent
	agentClient *agentapi.BreakerClient

	// Agent IA (popup modale)
	agentPanel     components.AgentPanel
	showAgentModal bool

	// Compteur de ticks pour actions périodiques agent
	agentTickCount int

	// Config
	config     *config.Config
	configPath string
}

// New crée et initialise le modèle principal.
func New(configPath string) AppModel {
	alertChan := make(chan alerts.Notification, 64)

	// Charger config pour YARA
	cfg, err := config.LoadConfig(configPath)
	if err != nil {
		fmt.Printf("[CONFIG] Erreur chargement: %v\n", err)
		cfg = &config.Config{}
	}

	// Initialiser le gestionnaire d'alertes
	mgr, _ := alerts.NewManager("logs/blast_alerts.log", alertChan)

	// Scanner pour la corrélation réseau
	sc := security.NewScanner("rules", &cfg.Yara)
	_ = sc.LoadRules()

	return AppModel{
		activeTab:     TabMonitor,
		monitorPanel:  components.NewMonitorPanel(),
		networkPanel:  components.NewNetworkPanel(),
		securityPanel: components.NewSecurityPanel(),
		forensicPanel: components.NewForensicPanel(),
		logsPanel:     components.NewLogsPanel(),
		agentPanel:    components.NewAgentPanel(),
		alertManager:  mgr,
		alertChan:     alertChan,
		scanner:       sc,
		lastAlertTime: make(map[string]time.Time),
		agentClient:   agentapi.NewBreakerClient("", agentapi.BreakerConfig{}),
		config:        cfg,
		configPath:    configPath,
	}
}

// Start lance la boucle TUI Bubbletea.
func Start(configPath string) error {
	model := New(configPath)
	p := tea.NewProgram(
		&model,
		tea.WithAltScreen(),
		tea.WithMouseCellMotion(),
	)
	_, err := p.Run()
	// Nettoyage sur le modèle réel (pointeur), pas une copie
	if model.alertManager != nil {
		model.alertManager.Close()
	}
	return err
}

func tickCmd() tea.Cmd {
	return tea.Tick(time.Second, func(t time.Time) tea.Msg {
		return TickMsg(t)
	})
}

// listenAlertCmd écoute le channel d'alertes et retourne le prochain message.
func listenAlertCmd(ch <-chan alerts.Notification) tea.Cmd {
	return func() tea.Msg {
		notif := <-ch
		return AlertNotifMsg(notif)
	}
}

func (m *AppModel) Init() tea.Cmd {
	cmds := []tea.Cmd{
		tickCmd(),
		m.monitorPanel.Init(),
		m.networkPanel.Init(),
		m.securityPanel.Init(),
	}
	if m.alertChan != nil {
		cmds = append(cmds, listenAlertCmd(m.alertChan))
	}
	return tea.Batch(cmds...)
}

func (m *AppModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	var cmds []tea.Cmd

	switch msg := msg.(type) {

	case tea.KeyMsg:
		if m.showAgentModal {
			switch msg.String() {
			case "q", "ctrl+c":
				return m, tea.Quit
			case "esc":
				if m.agentPanel.InputEmpty() {
					m.showAgentModal = false
				} else {
					cmds = append(cmds, m.updateAgentPanel(msg)...)
				}
			case "tab", "shift+tab":
				// Ignorer le changement d'onglet quand la modale est ouverte
			default:
				// Mode modal : toutes les touches vont au panneau agent
				cmds = append(cmds, m.updateAgentPanel(msg)...)
			}
			return m, tea.Batch(cmds...)
		}

		switch msg.String() {
		case "q", "ctrl+c":
			return m, tea.Quit
		case "tab":
			m.activeTab = (m.activeTab + 1) % tabCount
		case "shift+tab":
			m.activeTab = (m.activeTab - 1 + tabCount) % tabCount
		case "1":
			m.activeTab = TabMonitor
		case "2":
			m.activeTab = TabNetwork
		case "3":
			m.activeTab = TabSecurity
		case "4":
			m.activeTab = TabForensic
		case "5":
			m.activeTab = TabLogs
		case "l", "L":
			m.showAgentModal = true
			m.agentPanel.Update(tea.WindowSizeMsg{
				Width:  modalContentWidth(m.width),
				Height: modalContentHeight(m.height),
			})
			cmds = append(cmds, m.agentHealthCheckCmd())
		default:
			// Touches non-navigation : propager au panneau actif
			cmds = append(cmds, m.updateActivePanel(msg)...)
		}
		return m, tea.Batch(cmds...)

	case tea.WindowSizeMsg:
		m.width = msg.Width
		m.height = msg.Height
		m.ready = true
		// Propager à TOUS les panneaux (LogsPanel en a besoin pour son viewport)
		cmds = append(cmds, m.updateAllPanels(msg)...)
		return m, tea.Batch(cmds...)

	case TickMsg:
		cmds = append(cmds, tickCmd())
		m.cleanupAlertCooldown()
		refresh := components.RefreshMsg{}
		u1, c1 := m.monitorPanel.Update(refresh)
		m.monitorPanel = u1.(components.MonitorPanel)
		cmds = append(cmds, c1)
		u2, c2 := m.networkPanel.Update(refresh)
		m.networkPanel = u2.(components.NetworkPanel)
		cmds = append(cmds, c2)
		u3, c3 := m.securityPanel.Update(refresh)
		m.securityPanel = u3.(components.SecurityPanel)
		cmds = append(cmds, c3)

		// Périodiquement : santé agent (toutes les 5s)
		m.agentTickCount++
		if m.agentTickCount%5 == 0 && m.agentClient != nil {
			cmds = append(cmds, m.agentHealthCheckCmd())
		}
		return m, tea.Batch(cmds...)

	// --- Routage par type : chaque message va au bon panneau ---
	case components.StatsMsg:
		updated, cmd := m.monitorPanel.Update(msg)
		m.monitorPanel = updated.(components.MonitorPanel)
		cmds = append(cmds, cmd)

		// Alimenter les logs avec les métriques
		stats := monitor.SystemStats(msg)
		const toGo = 1024 * 1024 * 1024
		logLine := fmt.Sprintf("[%s] [MONITOR] CPU: %.1f%% | RAM: %.1f/%.1f Go | Disk: %.1f/%.1f Go",
			time.Now().Format("15:04:05"),
			stats.CPUPercent,
			float64(stats.MemUsed)/toGo, float64(stats.MemTotal)/toGo,
			float64(stats.DiskUsed)/toGo, float64(stats.DiskTotal)/toGo,
		)
		cmds = append(cmds, m.feedLog(logLine)...)

		// Envoyer les métriques à l'agent IA
		cmds = append(cmds, m.sendStatsToAgent(stats))

		// Alertes seuils système — avec cooldown pour éviter le flood
		if stats.CPUPercent > 90 {
			cmds = append(cmds, m.raiseAlertWithCooldown("cpu_high", alerts.LevelHigh, "CPU élevé",
				fmt.Sprintf("CPU à %.1f%%", stats.CPUPercent),
				"ALERT", "monitor")...)
		}
		memPct := float64(stats.MemUsed) / float64(stats.MemTotal) * 100
		if stats.MemTotal > 0 && memPct > 90 {
			cmds = append(cmds, m.raiseAlertWithCooldown("ram_high", alerts.LevelHigh, "RAM élevée",
				fmt.Sprintf("RAM à %.1f%%", memPct),
				"ALERT", "monitor")...)
		}

	case components.ConnectionsMsg:
		updated, cmd := m.networkPanel.Update(msg)
		m.networkPanel = updated.(components.NetworkPanel)
		cmds = append(cmds, cmd)

		conns := []network.Connection(msg)
		logLine := fmt.Sprintf("[%s] [NETWORK] %d connexion(s) active(s)",
			time.Now().Format("15:04:05"), len(conns))
		cmds = append(cmds, m.feedLog(logLine)...)

		// Envoyer les connexions à l'agent IA
		cmds = append(cmds, m.sendConnsToAgent(conns))

		// Corrélation réseau : détecter les comportements suspects
		cmds = append(cmds, m.checkNetworkBehavior(conns)...)

	case security.RulesLoadedMsg:
		updated, cmd := m.securityPanel.Update(msg)
		m.securityPanel = updated.(components.SecurityPanel)
		cmds = append(cmds, cmd)

		logLine := fmt.Sprintf("[%s] [SECURITY] %d règle(s) chargée(s)",
			time.Now().Format("15:04:05"), len(msg))
		cmds = append(cmds, m.feedLog(logLine)...)

	case security.ScanResultMsg:
		updated, cmd := m.securityPanel.Update(msg)
		m.securityPanel = updated.(components.SecurityPanel)
		cmds = append(cmds, cmd)

		logLine := fmt.Sprintf("[%s] [SECURITY] Scan terminé — %d alerte(s)",
			time.Now().Format("15:04:05"), len(msg))
		cmds = append(cmds, m.feedLog(logLine)...)

		// Envoyer les alertes à l'agent IA
		cmds = append(cmds, m.sendAlertsToAgent(msg))

		// Chaque alerte de scan → forensic + alertManager
		for _, a := range msg {
			cmds = append(cmds, m.raiseAlert(severityToLevel(a.Severity),
				a.RuleName, a.Detail, "SCAN", "security")...)
		}

	case forensic.EventMsg:
		updated, cmd := m.forensicPanel.Update(msg)
		m.forensicPanel = updated.(components.ForensicPanel)
		cmds = append(cmds, cmd)

	case forensic.ExportDoneMsg:
		updated, cmd := m.forensicPanel.Update(msg)
		m.forensicPanel = updated.(components.ForensicPanel)
		cmds = append(cmds, cmd)

		logLine := fmt.Sprintf("[%s] [FORENSIC] Export terminé : %s",
			time.Now().Format("15:04:05"), string(msg))
		cmds = append(cmds, m.feedLog(logLine)...)

	case components.LogLineMsg:
		updated, cmd := m.logsPanel.Update(msg)
		m.logsPanel = updated.(components.LogsPanel)
		cmds = append(cmds, cmd)

	case AlertNotifMsg:
		m.alertCount++
		if m.alertChan != nil {
			cmds = append(cmds, listenAlertCmd(m.alertChan))
		}
		logLine := fmt.Sprintf("[%s] [ALERT/%s] %s: %s",
			msg.Timestamp.Format("15:04:05"), msg.Level.String(), msg.Title, msg.Message)
		cmds = append(cmds, m.feedLog(logLine)...)

	// ─── Messages du panneau Agent IA ───

	case components.AgentEventMsg:
		u, c := m.agentPanel.Update(msg)
		m.agentPanel = u.(components.AgentPanel)
		cmds = append(cmds, c)

	case components.AgentStatusMsg:
		u, c := m.agentPanel.Update(msg)
		m.agentPanel = u.(components.AgentPanel)
		cmds = append(cmds, c)

	case components.AgentAlertsMsg:
		u, c := m.agentPanel.Update(msg)
		m.agentPanel = u.(components.AgentPanel)
		cmds = append(cmds, c)

	case components.AgentAnalyzeResultMsg:
		u, c := m.agentPanel.Update(msg)
		m.agentPanel = u.(components.AgentPanel)
		cmds = append(cmds, c)

	case components.AgentQueryMsg:
		// Requête LLM envoyée par le panneau agent
		cmds = append(cmds, m.agentQueryCmd(msg.Instruction))
	}

	return m, tea.Batch(cmds...)
}

// feedLog envoie un LogLineMsg au panneau logs.
func (m *AppModel) feedLog(line string) []tea.Cmd {
	u, c := m.logsPanel.Update(components.LogLineMsg(line))
	m.logsPanel = u.(components.LogsPanel)
	return []tea.Cmd{c}
}

// raiseAlert envoie une alerte sur tous les canaux : alertManager, forensic, log.
func (m *AppModel) raiseAlert(level alerts.Level, title, message, eventType, source string) []tea.Cmd {
	var cmds []tea.Cmd

	if m.alertManager != nil {
		m.alertManager.Send(level, title, message)
	}

	event := forensic.EventMsg{
		Timestamp: time.Now(),
		Type:      eventType,
		Source:    source,
		Detail:    fmt.Sprintf("[%s] %s", title, message),
		Severity:  level.String(),
	}
	u, c := m.forensicPanel.Update(event)
	m.forensicPanel = u.(components.ForensicPanel)
	cmds = append(cmds, c)

	return cmds
}

// raiseAlertWithCooldown est identique à raiseAlert mais ignore l'alerte
// si une alerte avec la même clé a été levée il y a moins de alertCooldown.
func (m *AppModel) raiseAlertWithCooldown(key string, level alerts.Level, title, message, eventType, source string) []tea.Cmd {
	now := time.Now()
	if last, ok := m.lastAlertTime[key]; ok && now.Sub(last) < alertCooldown {
		return nil // cooldown actif, on ignore
	}
	m.lastAlertTime[key] = now
	return m.raiseAlert(level, title, message, eventType, source)
}

// cleanupAlertCooldown purge les entrées expirées de lastAlertTime pour éviter la fuite mémoire.
func (m *AppModel) cleanupAlertCooldown() {
	now := time.Now()
	for key, last := range m.lastAlertTime {
		if now.Sub(last) >= alertCooldown {
			delete(m.lastAlertTime, key)
		}
	}
}

// checkNetworkBehavior évalue les règles comportementales YAML sur les connexions réseau.
func (m *AppModel) checkNetworkBehavior(conns []network.Connection) []tea.Cmd {
	if m.scanner == nil {
		return nil
	}
	var cmds []tea.Cmd
	for _, c := range conns {
		if c.State != "ESTABLISHED" || c.ProcessName == "" {
			continue
		}
		remoteHost, remotePortStr, err := net.SplitHostPort(c.RemoteAddr)
		if err != nil {
			continue
		}
		if remoteHost == "0.0.0.0" || remoteHost == "127.0.0.1" || remoteHost == "::" || remoteHost == "::1" {
			continue
		}
		remotePort, _ := strconv.Atoi(remotePortStr)
		netAlerts := m.scanner.ScanConnections(c.ProcessName, remoteHost, remotePort)
		for _, a := range netAlerts {
			alertKey := fmt.Sprintf("net_%s_%s_%d", a.RuleName, remoteHost, remotePort)
			cmds = append(cmds, m.raiseAlertWithCooldown(alertKey, severityToLevel(a.Severity),
				a.RuleName, a.Detail, "NET", "network")...)
		}
	}
	return cmds
}

// severityToLevel convertit une string severity en alerts.Level.
func severityToLevel(s string) alerts.Level {
	switch strings.ToLower(s) {
	case "critical":
		return alerts.LevelCritical
	case "high":
		return alerts.LevelHigh
	case "warning", "warn":
		return alerts.LevelWarning
	default:
		return alerts.LevelInfo
	}
}

// ─── Agent IA : envoi non-bloquant des données ───

func (m *AppModel) sendStatsToAgent(stats monitor.SystemStats) tea.Cmd {
	if m.agentClient == nil {
		return nil
	}
	return func() tea.Msg {
		m.agentClient.SendSystemEvent(agentapi.SystemEvent{
			CPUPercent:    stats.CPUPercent,
			MemUsedBytes:  int64(stats.MemUsed),
			MemTotalBytes: int64(stats.MemTotal),
			MemPercent:    float64(stats.MemUsed) / float64(stats.MemTotal) * 100,
			DiskUsedBytes: int64(stats.DiskUsed),
			DiskTotalBytes: int64(stats.DiskTotal),
			DiskPercent:   float64(stats.DiskUsed) / float64(stats.DiskTotal) * 100,
		})
		return components.AgentEventMsg{
			Type:   "SYSTEM",
			Detail: fmt.Sprintf("CPU: %.1f%% | RAM: %.1f/%.1f Go", stats.CPUPercent,
				float64(stats.MemUsed)/1024/1024/1024, float64(stats.MemTotal)/1024/1024/1024),
		}
	}
}

func (m *AppModel) sendConnsToAgent(conns []network.Connection) tea.Cmd {
	if m.agentClient == nil {
		return nil
	}
	return func() tea.Msg {
		apiConns := make([]agentapi.Connection, 0, len(conns))
		for _, c := range conns {
			apiConns = append(apiConns, agentapi.Connection{
				PID:         c.PID,
				ProcessName: c.ProcessName,
				LocalAddr:   c.LocalAddr,
				RemoteAddr:  c.RemoteAddr,
				State:       c.State,
				Hostname:    c.Hostname,
				Protocol:    c.Protocol,
			})
		}
		m.agentClient.SendNetworkEvent(agentapi.NetworkEvent{Connections: apiConns})
		return components.AgentEventMsg{
			Type:   "NETWORK",
			Detail: fmt.Sprintf("%d connexion(s)", len(conns)),
		}
	}
}

// agentHealthCheckCmd vérifie si l'agent est joignable.
func (m *AppModel) agentHealthCheckCmd() tea.Cmd {
	return func() tea.Msg {
		if m.agentClient == nil {
			return components.AgentStatusMsg{Connected: false, Error: "aucun client"}
		}
		err := m.agentClient.Health()
		if err != nil {
			return components.AgentStatusMsg{Connected: false, Error: err.Error()}
		}
		return components.AgentStatusMsg{Connected: true, Version: "0.1.0"}
	}
}

// agentFetchAlertsCmd récupère les alertes enrichies depuis l'agent.
func (m *AppModel) agentFetchAlertsCmd() tea.Cmd {
	return func() tea.Msg {
		if m.agentClient == nil {
			return components.AgentAlertsMsg{}
		}
		alerts, err := m.agentClient.GetAlerts(10)
		if err != nil {
			return components.AgentAlertsMsg{}
		}
		return components.AgentAlertsMsg(alerts)
	}
}

// agentQueryCmd envoie une question au LLM et retourne le résultat.
func (m *AppModel) agentQueryCmd(instruction string) tea.Cmd {
	if m.agentClient == nil {
		return nil
	}
	return func() tea.Msg {
		data := map[string]any{}
		resp, err := m.agentClient.Analyze(instruction, data)
		if err != nil {
			return components.AgentAnalyzeResultMsg{
				Query: instruction,
				Response: &agentapi.AnalysisResponse{
					ThreatLevel:  "error",
					Confidence:   0,
					Reasoning:    fmt.Sprintf("Erreur agent: %v", err),
					ModelUsed:    "",
				},
			}
		}
		return components.AgentAnalyzeResultMsg{
			Query:    instruction,
			Response: resp,
		}
	}
}

func (m *AppModel) sendAlertsToAgent(alerts []security.Alert) tea.Cmd {
	if m.agentClient == nil {
		return nil
	}
	return func() tea.Msg {
		apiAlerts := make([]agentapi.Alert, 0, len(alerts))
		for _, a := range alerts {
			apiAlerts = append(apiAlerts, agentapi.Alert{
				Severity: a.Severity,
				RuleName: a.RuleName,
				Target:   a.Target,
				Detail:   a.Detail,
				Source:   a.Source,
			})
		}
		m.agentClient.SendSecurityEvent(agentapi.SecurityEvent{Alerts: apiAlerts})
		return components.AgentEventMsg{
			Type:   "SECURITY",
			Detail: fmt.Sprintf("%d alerte(s)", len(alerts)),
		}
	}
}

// updateActivePanel envoie un message uniquement au panneau actif.
func (m *AppModel) updateActivePanel(msg tea.Msg) []tea.Cmd {
	var cmds []tea.Cmd
	switch m.activeTab {
	case TabMonitor:
		updated, cmd := m.monitorPanel.Update(msg)
		m.monitorPanel = updated.(components.MonitorPanel)
		cmds = append(cmds, cmd)
	case TabNetwork:
		updated, cmd := m.networkPanel.Update(msg)
		m.networkPanel = updated.(components.NetworkPanel)
		cmds = append(cmds, cmd)
	case TabSecurity:
		updated, cmd := m.securityPanel.Update(msg)
		m.securityPanel = updated.(components.SecurityPanel)
		cmds = append(cmds, cmd)
	case TabForensic:
		updated, cmd := m.forensicPanel.Update(msg)
		m.forensicPanel = updated.(components.ForensicPanel)
		cmds = append(cmds, cmd)
	case TabLogs:
		updated, cmd := m.logsPanel.Update(msg)
		m.logsPanel = updated.(components.LogsPanel)
		cmds = append(cmds, cmd)
	}
	return cmds
}

// updateAllPanels envoie un message à tous les panneaux.
func (m *AppModel) updateAllPanels(msg tea.Msg) []tea.Cmd {
	var cmds []tea.Cmd

	u1, c1 := m.monitorPanel.Update(msg)
	m.monitorPanel = u1.(components.MonitorPanel)
	cmds = append(cmds, c1)

	u2, c2 := m.networkPanel.Update(msg)
	m.networkPanel = u2.(components.NetworkPanel)
	cmds = append(cmds, c2)

	u3, c3 := m.securityPanel.Update(msg)
	m.securityPanel = u3.(components.SecurityPanel)
	cmds = append(cmds, c3)

	u4, c4 := m.forensicPanel.Update(msg)
	m.forensicPanel = u4.(components.ForensicPanel)
	cmds = append(cmds, c4)

	u5, c5 := m.logsPanel.Update(msg)
	m.logsPanel = u5.(components.LogsPanel)
	cmds = append(cmds, c5)

	u6, c6 := m.agentPanel.Update(msg)
	m.agentPanel = u6.(components.AgentPanel)
	cmds = append(cmds, c6)

	return cmds
}

// updateAgentPanel envoie un message au panneau agent.
func (m *AppModel) updateAgentPanel(msg tea.Msg) []tea.Cmd {
	u, c := m.agentPanel.Update(msg)
	m.agentPanel = u.(components.AgentPanel)
	return []tea.Cmd{c}
}

// modalContentWidth calcule la largeur du contenu de la popup agent.
func modalContentWidth(screenW int) int {
	w := int(float64(screenW) * 0.75)
	if w < 60 {
		w = 60
	}
	return w - 4 // padding intérieur
}

// modalContentHeight calcule la hauteur du contenu de la popup agent.
func modalContentHeight(screenH int) int {
	h := int(float64(screenH) * 0.75)
	if h < 20 {
		h = 20
	}
	return h - 4 // padding intérieur + border
}

// View construit le rendu complet de l'écran.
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

// renderAgentModal affiche le panneau agent dans une popup centrée.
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

	m.agentPanel.Update(tea.WindowSizeMsg{
		Width:  modalW - 4,
		Height: modalH - 4,
	})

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
	for i, name := range tabNames {
		tab := Tab(i)
		if tab == m.activeTab {
			tabs = append(tabs, styles.PanelTitle.Render(name))
		} else {
			tabs = append(tabs, styles.TextMuted.Render(name))
		}
	}
	return lipgloss.JoinHorizontal(lipgloss.Top, tabs...)
}

func (m *AppModel) renderActivePanel() string {
	switch m.activeTab {
	case TabMonitor:
		return m.monitorPanel.View()
	case TabNetwork:
		return m.networkPanel.View()
	case TabSecurity:
		return m.securityPanel.View()
	case TabForensic:
		return m.forensicPanel.View()
	case TabLogs:
		return m.logsPanel.View()
	}
	return ""
}

func (m *AppModel) renderStatusBar() string {
	left := " BLAST v0.1.0 "
	right := " [Tab] Changer | [l] Agent | [q] Quitter "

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
