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

	"github.com/Lemillion24/blast/internal/alerts"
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
}

// New crée et initialise le modèle principal.
func New() AppModel {
	alertChan := make(chan alerts.Notification, 64)

	// Initialiser le gestionnaire d'alertes
	mgr, _ := alerts.NewManager("logs/blast_alerts.log", alertChan)

	// Scanner pour la corrélation réseau
	sc := security.NewScanner("rules")
	_ = sc.LoadRules()

	return AppModel{
		activeTab:     TabMonitor,
		monitorPanel:  components.NewMonitorPanel(),
		networkPanel:  components.NewNetworkPanel(),
		securityPanel: components.NewSecurityPanel(),
		forensicPanel: components.NewForensicPanel(),
		logsPanel:     components.NewLogsPanel(),
		alertManager:  mgr,
		alertChan:     alertChan,
		scanner:       sc,
	}
}

// Start lance la boucle TUI Bubbletea.
func Start() error {
	model := New()
	p := tea.NewProgram(
		model,
		tea.WithAltScreen(),
		tea.WithMouseCellMotion(),
	)
	_, err := p.Run()
	// Nettoyage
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

func (m AppModel) Init() tea.Cmd {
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

func (m AppModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	var cmds []tea.Cmd

	switch msg := msg.(type) {

	case tea.KeyMsg:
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
		default:
			// Touches non-navigation : propager au panneau actif uniquement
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
		// Ne rafraîchir que les panneaux qui consomment des données externes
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

		// Alertes seuils système
		if stats.CPUPercent > 90 {
			cmds = append(cmds, m.raiseAlert(alerts.LevelHigh, "CPU élevé",
				fmt.Sprintf("CPU à %.1f%%", stats.CPUPercent),
				"ALERT", "monitor")...)
		}
		memPct := float64(stats.MemUsed) / float64(stats.MemTotal) * 100
		if stats.MemTotal > 0 && memPct > 90 {
			cmds = append(cmds, m.raiseAlert(alerts.LevelHigh, "RAM élevée",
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
		// Réabonner pour la prochaine notification
		if m.alertChan != nil {
			cmds = append(cmds, listenAlertCmd(m.alertChan))
		}
		logLine := fmt.Sprintf("[%s] [ALERT/%s] %s: %s",
			msg.Timestamp.Format("15:04:05"), msg.Level.String(), msg.Title, msg.Message)
		cmds = append(cmds, m.feedLog(logLine)...)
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

	// Envoyer via alerts.Manager (log fichier + notify-send + channel TUI)
	if m.alertManager != nil {
		m.alertManager.Send(level, title, message)
	}

	// Alimenter la timeline forensic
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
		// Extraire le port distant
		remoteHost, remotePortStr, err := net.SplitHostPort(c.RemoteAddr)
		if err != nil {
			continue
		}
		// Ignorer les connexions locales
		if remoteHost == "0.0.0.0" || remoteHost == "127.0.0.1" || remoteHost == "::" || remoteHost == "::1" {
			continue
		}
		remotePort, _ := strconv.Atoi(remotePortStr)
		netAlerts := m.scanner.ScanConnections(c.ProcessName, remoteHost, remotePort)
		for _, a := range netAlerts {
			cmds = append(cmds, m.raiseAlert(severityToLevel(a.Severity),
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

	return cmds
}

// View construit le rendu complet de l'écran.
func (m AppModel) View() string {
	if !m.ready {
		return "\n  Initialisation de BLAST..."
	}

	header := m.renderTabs()
	statusBar := m.renderStatusBar()
	content := m.renderActivePanel()

	// Contraindre le contenu à la hauteur disponible
	contentHeight := m.height - lipgloss.Height(header) - lipgloss.Height(statusBar)
	if contentHeight < 1 {
		contentHeight = 1
	}

	// Tronquer le contenu si trop long, ou le padder si trop court
	contentLines := strings.Split(content, "\n")
	if len(contentLines) > contentHeight {
		contentLines = contentLines[:contentHeight]
	}
	for len(contentLines) < contentHeight {
		contentLines = append(contentLines, "")
	}
	content = strings.Join(contentLines, "\n")

	return lipgloss.JoinVertical(
		lipgloss.Left,
		header,
		content,
		statusBar,
	)
}

func (m AppModel) renderTabs() string {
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

func (m AppModel) renderActivePanel() string {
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

func (m AppModel) renderStatusBar() string {
	left := " BLAST v0.1.0 "
	right := " [Tab] Changer | [q] Quitter "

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
