package app

import (
	"context"
	"fmt"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/Lemillion24/blast/internal/alerts"
	"github.com/Lemillion24/blast/internal/correlation"
	"github.com/Lemillion24/blast/internal/forensic"
	"github.com/Lemillion24/blast/internal/tui/msg"
	"github.com/Lemillion24/blast/internal/tui/panels"
)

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
		notif, ok := <-m.alertChan
		if !ok {
			// Channel closed, TUI shutting down
			return nil
		}
		return msg.AlertNotifMsg(notif)
	}
}

func (m *AppModel) agentHealthCheckCmd() tea.Cmd {
	client := m.agentClient // capture, don't close over m
	return func() tea.Msg {
		if client == nil {
			return msg.AgentStatusMsg{Connected: false, Error: "no client"}
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		if err := client.HealthContext(ctx); err != nil {
			return msg.AgentStatusMsg{Connected: false, Error: err.Error()}
		}
		return msg.AgentStatusMsg{Connected: true, Version: "0.1.0"}
	}
}

func (m *AppModel) feedForensicEvent(evt msg.EventMsg) []tea.Cmd {
	p := m.forensicPanel()
	if p == nil {
		return nil
	}
	u, c := p.Update(evt)
	m.panels[msg.MsgTypeForensic] = u.(panels.PanelModel)
	return []tea.Cmd{c}
}

func (m *AppModel) raiseAlert(level alerts.Level, title, message string) []tea.Cmd {
	var cmds []tea.Cmd
	if last, ok := m.lastAlertTime[title]; ok && time.Since(last) < 30*time.Second {
		return nil
	}
	m.lastAlertTime[title] = time.Now()
	if m.alertManager != nil {
		m.alertManager.Send(level, title, message)
	} else {
		m.alertCount++
		cmds = append(cmds, m.feedLog(msg.LogLineMsg(
			fmt.Sprintf("[ALERT/%s] %s: %s", level.String(), title, message)))...)
	}
	cmds = append(cmds, m.feedForensicEvent(msg.EventMsg(forensic.Event{
		Timestamp: time.Now(),
		Type:      "ALERT",
		Source:    "system",
		Severity:  correlation.ForensicSeverity(level),
		Detail:    fmt.Sprintf("[%s] %s", title, message),
	}))...)
	return cmds
}

func (m *AppModel) onSecurityMsg(teaMsg tea.Msg) []tea.Cmd {
	var cmds []tea.Cmd
	switch s := teaMsg.(type) {
	case msg.RulesLoadedMsg:
		cmds = append(cmds, m.feedLog(msg.LogLineMsg(
			fmt.Sprintf("[SECURITY] %d règle(s) chargée(s)", len(s))))...)
	case msg.ScanResultMsg:
		cmds = append(cmds, m.feedLog(msg.LogLineMsg(
			fmt.Sprintf("[SECURITY] Scan terminé: %d alerte(s)", len(s))))...)
		for _, a := range s {
			if m.alertManager != nil {
				m.alertManager.Send(
					correlation.AlertLevel(a.Severity),
					"SECURITY — "+a.RuleName,
					fmt.Sprintf("%s: %s", a.Target, a.Detail),
				)
			}
			cmds = append(cmds, m.feedForensicEvent(msg.EventMsg(correlation.ForensicScanEvent(a)))...)
		}
		if m.agentClient != nil && len(s) > 0 {
			m.agentClient.SendSecurityEvent(correlation.SecurityEvent(s))
		}
	case msg.SecurityErrorMsg:
		cmds = append(cmds, m.feedLog(msg.LogLineMsg(
			fmt.Sprintf("[SECURITY] %s: %s", s.Operation, s.Error)))...)
	}
	return cmds
}

func (m *AppModel) onForensicMsg(teaMsg tea.Msg) []tea.Cmd {
	var cmds []tea.Cmd
	switch f := teaMsg.(type) {
	case msg.ExportDoneMsg:
		path := string(f)
		if !strings.HasPrefix(path, "ERREUR") {
			cmds = append(cmds, m.feedLog(msg.LogLineMsg(
				fmt.Sprintf("[FORENSIC] Export terminé: %s", path)))...)
		}
	}
	return cmds
}

func (m *AppModel) agentAnalyzeCmd(instruction string) tea.Cmd {
	client := m.agentClient
	return func() tea.Msg {
		if client == nil {
			return msg.AgentAnalyzeResultMsg{Query: instruction, Error: "agent non configuré"}
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		resp, err := client.AnalyzeContext(ctx, instruction, nil)
		if err != nil {
			return msg.AgentAnalyzeResultMsg{Query: instruction, Error: err.Error()}
		}
		return msg.AgentAnalyzeResultMsg{Query: instruction, Response: resp}
	}
}

// agentAlertsCmd récupère périodiquement les alertes enrichies par l'agent.
func (m *AppModel) agentAlertsCmd() tea.Cmd {
	client := m.agentClient
	return func() tea.Msg {
		if client == nil {
			return nil
		}
		alerts, err := client.GetAlerts(20)
		if err != nil {
			return nil
		}
		return msg.AgentAlertsMsg(alerts)
	}
}
