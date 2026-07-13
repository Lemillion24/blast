package cmd

import (
	"fmt"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/Lemillion24/blast/internal/agentapi"
	"github.com/Lemillion24/blast/internal/alerts"
	"github.com/Lemillion24/blast/internal/tui/msg"
)

// TickCmd : pulsation 1s
func TickCmd() tea.Cmd {
	return tea.Tick(time.Second, func(t time.Time) tea.Msg {
		return msg.TickMsg(t)
	})
}

// ListenAlertCmd : écoute canal alertes
func ListenAlertCmd(ch <-chan alerts.Notification) tea.Cmd {
	return func() tea.Msg {
		return msg.AlertNotifMsg(<-ch)
	}
}

// AgentHealthCheckCmd : vérification santé agent (non-bloquant)
func AgentHealthCheckCmd(client *agentapi.Client) tea.Cmd {
	return func() tea.Msg {
		if client == nil {
			return msg.AgentStatusMsg{Connected: false, Error: "no client"}
		}
		if err := client.Health(); err != nil {
			return msg.AgentStatusMsg{Connected: false, Error: err.Error()}
		}
		return msg.AgentStatusMsg{Connected: true, Version: "0.1.0"}
	}
}

// SendStatsToAgentCmd : envoie métriques système à l'agent (non-bloquant)
func SendStatsToAgentCmd(client *agentapi.Client, stats msg.StatsMsg) tea.Cmd {
	return func() tea.Msg {
		if client == nil {
			return nil
		}
		s := msg.StatsMsg(stats)
		_ = client.SendSystemEvent(agentapi.SystemEvent{
			CPUPercent:    s.CPUPercent,
			MemUsedBytes:  int64(s.MemUsed),
			MemTotalBytes: int64(s.MemTotal),
			MemPercent:    float64(s.MemUsed) / float64(s.MemTotal) * 100,
			DiskUsedBytes: int64(s.DiskUsed),
			DiskTotalBytes: int64(s.DiskTotal),
			DiskPercent:   float64(s.DiskUsed) / float64(s.DiskTotal) * 100,
		})
		return msg.AgentEventMsg{
			Type:   "SYSTEM",
			Detail: fmt.Sprintf("CPU: %.1f%%", s.CPUPercent),
		}
	}
}

// SendConnsToAgentCmd : envoie connexions réseau à l'agent (non-bloquant)
func SendConnsToAgentCmd(client *agentapi.Client, conns msg.ConnectionsMsg) tea.Cmd {
	return func() tea.Msg {
		if client == nil {
			return nil
		}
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
		_ = client.SendNetworkEvent(agentapi.NetworkEvent{Connections: apiConns})
		return msg.AgentEventMsg{
			Type:   "NETWORK",
			Detail: fmt.Sprintf("%d connexion(s)", len(conns)),
		}
	}
}

// SendAlertsToAgentCmd : envoie alertes sécurité à l'agent (non-bloquant)
func SendAlertsToAgentCmd(client *agentapi.Client, alerts msg.ScanResultMsg) tea.Cmd {
	return func() tea.Msg {
		if client == nil {
			return nil
		}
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
		_ = client.SendSecurityEvent(agentapi.SecurityEvent{Alerts: apiAlerts})
		return msg.AgentEventMsg{
			Type:   "SECURITY",
			Detail: fmt.Sprintf("%d alerte(s)", len(alerts)),
		}
	}
}

// AgentFetchAlertsCmd : récupère alertes enrichies depuis l'agent
func AgentFetchAlertsCmd(client *agentapi.Client) tea.Cmd {
	return func() tea.Msg {
		if client == nil {
			return nil
		}
		alerts, err := client.GetAlerts(10)
		if err != nil {
			return nil
		}
		return msg.AgentAlertsMsg(alerts)
	}
}

// AgentAnalyzeCmd : envoie une question au LLM agent
func AgentAnalyzeCmd(client *agentapi.Client, instruction string) tea.Cmd {
	return func() tea.Msg {
		if client == nil {
			return msg.AgentAnalyzeResultMsg{
				Query: instruction,
				Response: &agentapi.AnalysisResponse{
					ThreatLevel: "error",
					Confidence:  0,
					Reasoning:   "Erreur: client agent non configuré",
				},
			}
		}
		data := map[string]any{}
		resp, err := client.Analyze(instruction, data)
		if err != nil {
			return msg.AgentAnalyzeResultMsg{
				Query: instruction,
				Response: &agentapi.AnalysisResponse{
					ThreatLevel:  "error",
					Confidence:   0,
					Reasoning:    "Erreur agent: " + err.Error(),
					ModelUsed:    "",
				},
			}
		}
		return msg.AgentAnalyzeResultMsg{
			Query:    instruction,
			Response: resp,
		}
	}
}