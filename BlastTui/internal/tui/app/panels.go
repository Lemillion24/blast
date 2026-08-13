package app

import (
	tea "github.com/charmbracelet/bubbletea"

	"github.com/Lemillion24/blast/internal/tui/msg"
	"github.com/Lemillion24/blast/internal/tui/panels"
)

// ─── Helpers privés ───

func (m *AppModel) activePanel() panels.PanelModel {
	return m.panels[m.activeTab]
}

func (m *AppModel) setActivePanel(p panels.PanelModel) {
	m.panels[m.activeTab] = p
}

// syncAgentFromMap resynchronise le pointeur m.agentPanel avec l'entrée de
// la registry (qui peut avoir été remplacée par une copie value par le router).
func (m *AppModel) syncAgentFromMap() {
	if p, ok := m.panels[msg.MsgTypeAgent].(*panels.AgentPanel); ok {
		m.agentPanel = p
	} else if p, ok := m.panels[msg.MsgTypeAgent].(panels.AgentPanel); ok {
		m.agentPanel = &p
	}
}

// refreshActivePanelCmd demande un rafraîchissement du panneau actif.
func (m *AppModel) refreshActivePanelCmd() tea.Cmd {
	return func() tea.Msg {
		return msg.RefreshMsg{}
	}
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
