package app

import (
	"strconv"
	"strings"

	"github.com/charmbracelet/lipgloss"

	"github.com/Lemillion24/blast/internal/consent"
	"github.com/Lemillion24/blast/internal/tui/msg"
	"github.com/Lemillion24/blast/internal/tui/styles"
)

// View implémente tea.Model.View
func (m *AppModel) View() string {
	if !m.ready {
		return "\n  Initialisation de BLAST..."
	}

	if m.consentPending {
		return m.renderConsentScreen()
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

func (m *AppModel) renderConsentScreen() string {
	box := lipgloss.NewStyle().
		Width(m.width).
		Height(m.height).
		Border(lipgloss.RoundedBorder()).
		Padding(1, 2)

	title := styles.PanelTitle.Render(" Consentement — collecte de télémétrie ")
	body := styles.TextMuted.Render(strings.TrimSpace(consent.Notice))
	footer := styles.TextMuted.Render(" [Entrée] Accepter | [q] Quitter sans accepter ")

	inner := lipgloss.JoinVertical(lipgloss.Left, title, "", body, "", footer)
	return box.Render(inner)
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
