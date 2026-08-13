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
// Retourne (panel mis à jour ou nil, type cible, commande).
//   - Pour un message global : broadcast à tous les panels (stockés en registry),
//     retourne le panel actif inchangé et targetType=MsgTypeUnknown.
//   - Pour un message typé : route vers le panel cible, stocke le résultat en
//     registry, retourne le panel actif inchangé et targetType défini.
//   - Pour un message inconnu (clavier, etc.) : route vers le panel actif,
//     retourne le panel mis à jour et targetType=MsgTypeUnknown.
func (r *MessageRouter) Route(activePanel panels.PanelModel, teaMsg tea.Msg) (panels.PanelModel, msg.MessageType, tea.Cmd) {
	panelsMap := *r.panels

	// 1. Messages globaux (tous les panels)
	if r.isGlobal(teaMsg) {
		cmd := r.broadcastAndStore(teaMsg)
		return activePanel, msg.MsgTypeUnknown, cmd
	}

	// 2. Messages typés → panel spécifique
	if targetType := r.messageTarget(teaMsg); targetType != msg.MsgTypeUnknown {
		if panel, ok := panelsMap[targetType]; ok {
			updated, cmd := panel.Update(teaMsg)
			if pm, ok := updated.(panels.PanelModel); ok {
				(*r.panels)[targetType] = pm
			}
			return activePanel, targetType, cmd
		}
	}

	// 3. Par défaut : panel actif (clavier, etc.)
	updated, cmd := activePanel.Update(teaMsg)
	if pm, ok := updated.(panels.PanelModel); ok {
		return pm, msg.MsgTypeUnknown, cmd
	}
	return activePanel, msg.MsgTypeUnknown, cmd
}

// messageTarget mappe un message concret vers son type de panel cible.
func (r *MessageRouter) messageTarget(teaMsg tea.Msg) msg.MessageType {
	switch teaMsg.(type) {
	case msg.StatsMsg:
		return msg.MsgTypeMonitor
	case msg.ConnectionsMsg:
		return msg.MsgTypeNetwork
	case msg.RulesLoadedMsg, msg.ScanResultMsg, msg.SecurityErrorMsg:
		return msg.MsgTypeSecurity
	case msg.EventMsg, msg.ExportDoneMsg, msg.ForensicEventsLoadedMsg, msg.ForensicPersistResultMsg:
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
	case tea.WindowSizeMsg, msg.TickMsg, msg.ConfigChangedMsg, msg.RefreshMsg, msg.WindowSizeMsg:
		return true
	default:
		return false
	}
}

// broadcastAndStore envoie le message à tous les panels et stocke les
// modèles mis à jour dans la registry.
func (r *MessageRouter) broadcastAndStore(teaMsg tea.Msg) tea.Cmd {
	panelsMap := *r.panels
	var cmds []tea.Cmd
	for tab, p := range panelsMap {
		updated, cmd := p.Update(teaMsg)
		if pm, ok := updated.(panels.PanelModel); ok {
			(*r.panels)[tab] = pm
		}
		cmds = append(cmds, cmd)
	}
	return tea.Batch(cmds...)
}
