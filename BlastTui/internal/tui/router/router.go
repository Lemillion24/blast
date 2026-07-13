package router

import (
	tea "github.com/charmbracelet/bubbletea"

	"github.com/Lemillion24/blast/internal/tui/msg"
	"github.com/Lemillion24/blast/internal/tui/panels"
)

// MessageRouter est le SEUL point de couplage entre AppModel et les panels.
// Il connaît la mapping MessageType → Panel cible.
type MessageRouter struct {
	panels *map[msg.MessageType]panels.PanelModel
}

// NewMessageRouter crée le router avec la registry des panels.
func NewMessageRouter(panels *map[msg.MessageType]panels.PanelModel) *MessageRouter {
	return &MessageRouter{panels: panels}
}

// Route dispatch un message vers le bon panel.
// Retourne (modèle mis à jour, commande) ou (nil, nil) si message non routé.
func (r *MessageRouter) Route(m panels.PanelModel, teaMsg tea.Msg) (tea.Model, tea.Cmd) {
	panels := *r.panels
	// 1. Messages globaux (tous les panels)
	if r.isGlobal(teaMsg) {
		return r.broadcastAll(m, teaMsg)
	}

	// 2. Messages typés → panel spécifique
	if targetType := r.messageTarget(teaMsg); targetType != msg.MsgTypeUnknown {
		if panel, ok := panels[targetType]; ok {
			return panel.Update(teaMsg)
		}
	}

	// 3. Par défaut : panel actif (clavier, etc.)
	return m.Update(teaMsg)
}

// messageTarget mappe un message concret vers son type de panel cible.
func (r *MessageRouter) messageTarget(teaMsg tea.Msg) msg.MessageType {
	switch teaMsg.(type) {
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
	case msg.AgentQueryMsg:
		return msg.MsgTypeAgent
	default:
		return msg.MsgTypeUnknown
	}
}

func (r *MessageRouter) isGlobal(teaMsg tea.Msg) bool {
	switch teaMsg.(type) {
	case tea.WindowSizeMsg, msg.TickMsg, msg.ConfigChangedMsg, msg.RefreshMsg:
		return true
	default:
		return false
	}
}

func (r *MessageRouter) broadcastAll(m panels.PanelModel, teaMsg tea.Msg) (tea.Model, tea.Cmd) {
	panels := *r.panels
	var cmds []tea.Cmd
	for _, p := range panels {
		_, cmd := p.Update(teaMsg)
		cmds = append(cmds, cmd)
	}
	return m, tea.Batch(cmds...)
}