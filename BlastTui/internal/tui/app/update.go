package app

import (
	"fmt"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/Lemillion24/blast/internal/consent"
	"github.com/Lemillion24/blast/internal/correlation"
	"github.com/Lemillion24/blast/internal/forensic"
	"github.com/Lemillion24/blast/internal/monitor"
	"github.com/Lemillion24/blast/internal/security"
	"github.com/Lemillion24/blast/internal/tui/msg"
	"github.com/Lemillion24/blast/internal/tui/panels"
)

// Update implémente tea.Model.Update
func (m *AppModel) Update(teaMsg tea.Msg) (model tea.Model, cmd tea.Cmd) {
	model = m
	// Panic recovery - capture panics dans les panels
	defer func() {
		if r := recover(); r != nil {
			m.logger.Error().Interface("panic", r).Msg("Panic recovered in AppModel.Update")
			model = m
			cmd = nil
		}
	}()

	var cmds []tea.Cmd

	switch teaMsg := teaMsg.(type) {
	case tea.KeyMsg:
		if m.consentPending {
			switch teaMsg.String() {
			case "enter":
				if m.consentFile != "" {
					if err := consent.MarkAccepted(m.consentFile); err != nil {
						m.logger.Error().Err(err).Msg("consentement non persisté")
					}
				}
				m.consentPending = false
			case "q", "ctrl+c", "esc":
				return m, tea.Quit
			}
			return m, tea.Batch(cmds...)
		}

		if m.showAgentModal {
			switch teaMsg.String() {
			case "q", "ctrl+c":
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
			return m, tea.Quit
		case "tab":
			m.nextTab()
			cmds = append(cmds, m.refreshActivePanelCmd())
		case "shift+tab":
			m.prevTab()
			cmds = append(cmds, m.refreshActivePanelCmd())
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
			u, _ := m.agentPanel.Update(msg.WindowSizeMsg{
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
		// Propager à TOUS les panneaux via le type custom que les panels
		// écoutent réellement (msg.WindowSizeMsg, pas tea.WindowSizeMsg).
		cmds = append(cmds, m.updateAllPanels(msg.WindowSizeMsg(teaMsg))...)
		return m, tea.Batch(cmds...)

	case msg.TickMsg:
		cmds = append(cmds, m.tickCmd())
		m.cleanupAlertCooldown()
		refresh := msg.RefreshMsg{}
		cmds = append(cmds, m.broadcastToAll(refresh)...)

		// Périodiquement : santé agent (toutes les 5s) + alertes enrichies
		m.agentTickCount++
		if m.agentTickCount%5 == 0 && m.agentClient != nil {
			cmds = append(cmds, m.agentHealthCheckCmd())
			cmds = append(cmds, m.agentAlertsCmd())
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

	case msg.StatsMsg:
		// Router vers MonitorPanel
		_, _, cmd := m.router.Route(m.activePanel(), teaMsg)
		cmds = append(cmds, cmd)
		// Log dans LogsPanel
		logLine := msg.LogLineMsg(fmt.Sprintf("[MONITOR] CPU: %.1f%% RAM: %d/%d Mo",
			teaMsg.CPUPercent, teaMsg.MemUsed/1024/1024, teaMsg.MemTotal/1024/1024))
		cmds = append(cmds, m.feedLog(logLine)...)
		stats := monitor.SystemStats(teaMsg)
		for _, finding := range correlation.EvaluateSystem(stats) {
			cmds = append(cmds, m.raiseAlert(finding.Level, finding.Title, finding.Message)...)
		}
		if m.agentClient != nil {
			m.agentClient.SendSystemEvent(correlation.SystemEvent(stats))
		}
		return m, tea.Batch(cmds...)

	case msg.ConnectionsMsg:
		// Router vers NetworkPanel
		_, _, cmd := m.router.Route(m.activePanel(), teaMsg)
		cmds = append(cmds, cmd)
		// Log dans LogsPanel
		cmds = append(cmds, m.feedLog(msg.LogLineMsg(
			fmt.Sprintf("[NETWORK] %d connexions actives", len(teaMsg))))...)
		for _, finding := range correlation.EvaluateConnections(teaMsg) {
			cmds = append(cmds, m.raiseAlert(finding.Level, finding.Title, finding.Message)...)
		}
		if m.agentClient != nil && len(teaMsg) > 0 {
			m.agentClient.SendNetworkEvent(correlation.NetworkEvent(teaMsg))
		}
		return m, tea.Batch(cmds...)

	case msg.AgentQueryMsg:
		cmds = append(cmds, m.agentAnalyzeCmd(teaMsg.Instruction))
		return m, tea.Batch(cmds...)

	// ─── Messages spécifiques routés via router ───
	default:
		// Conversion des types domaine → msg pour le router
		switch v := teaMsg.(type) {
		case security.RulesLoadedMsg:
			teaMsg = msg.RulesLoadedMsg(v)
		case security.ScanResultMsg:
			teaMsg = msg.ScanResultMsg(v)
		case security.SecurityErrorMsg:
			teaMsg = msg.SecurityErrorMsg{Operation: v.Operation, Error: v.Err.Error()}
		case forensic.ExportDoneMsg:
			teaMsg = msg.ExportDoneMsg(v)
		}
		// Déléguer au router. Le router stocke lui-même le résultat des
		// messages typés/globaux dans la registry ; pour un message non typé
		// (clavier), il retourne le panel actif mis à jour.
		activePanel := m.activePanel()
		updatedPanel, targetType, cmd := m.router.Route(activePanel, teaMsg)
		if targetType == msg.MsgTypeUnknown && updatedPanel != nil {
			m.setActivePanel(updatedPanel)
		}
		// Resynchroniser le pointeur agentPanel si l'agent a été touché.
		if targetType == msg.MsgTypeAgent {
			m.syncAgentFromMap()
		}
		if cmd != nil {
			cmds = append(cmds, cmd)
		}
		// Effets transversaux selon le type de message
		switch targetType {
		case msg.MsgTypeSecurity:
			cmds = append(cmds, m.onSecurityMsg(teaMsg)...)
		case msg.MsgTypeForensic:
			cmds = append(cmds, m.onForensicMsg(teaMsg)...)
		}
		return m, tea.Batch(cmds...)
	}

	return m, tea.Batch(cmds...)
}
