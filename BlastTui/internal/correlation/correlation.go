// Package correlation contient les règles métier qui transforment la
// télémétrie brute en constats, événements Agent et événements forensic.
package correlation

import (
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/Lemillion24/blast/internal/agentapi"
	"github.com/Lemillion24/blast/internal/alerts"
	"github.com/Lemillion24/blast/internal/forensic"
	"github.com/Lemillion24/blast/internal/monitor"
	"github.com/Lemillion24/blast/internal/network"
	"github.com/Lemillion24/blast/internal/security"
)

type Finding struct {
	Level   alerts.Level
	Title   string
	Message string
}

func EvaluateSystem(stats monitor.SystemStats) []Finding {
	var findings []Finding
	if stats.CPUPercent > 90 {
		findings = append(findings, Finding{
			Level: alerts.LevelCritical, Title: "CPU",
			Message: fmt.Sprintf("CPU à %.1f%%", stats.CPUPercent),
		})
	}
	memPercent := percent(stats.MemUsed, stats.MemTotal)
	if memPercent > 90 {
		findings = append(findings, Finding{
			Level: alerts.LevelHigh, Title: "RAM",
			Message: fmt.Sprintf("RAM > 90%% (%d/%d Mo)", stats.MemUsed/1024/1024, stats.MemTotal/1024/1024),
		})
	}
	return findings
}

func EvaluateConnections(connections []network.Connection) []Finding {
	riskyPorts := map[int]struct{}{22: {}, 23: {}, 3389: {}, 5900: {}}
	var findings []Finding
	for _, connection := range connections {
		_, portText, err := net.SplitHostPort(connection.RemoteAddr)
		if err != nil {
			continue
		}
		port, err := strconv.Atoi(portText)
		if err != nil {
			continue
		}
		if _, risky := riskyPorts[port]; risky {
			findings = append(findings, Finding{
				Level: alerts.LevelHigh, Title: "NETWORK",
				Message: fmt.Sprintf("Connexion suspecte: PID %d %s → %s",
					connection.PID, connection.ProcessName, connection.RemoteAddr),
			})
		}
	}
	return findings
}

func SystemEvent(stats monitor.SystemStats) agentapi.SystemEvent {
	topProcesses := make([]agentapi.ProcessBrief, 0, len(stats.TopProcesses))
	for _, process := range stats.TopProcesses {
		topProcesses = append(topProcesses, agentapi.ProcessBrief{
			PID: process.PID, Name: process.Name, CPUPercent: process.CPUPercent,
			MemRSSBytes: int64(process.MemRSS), Username: process.Username, Status: process.Status,
		})
	}
	return agentapi.SystemEvent{
		CPUPercent: stats.CPUPercent, MemUsedBytes: int64(stats.MemUsed),
		MemTotalBytes: int64(stats.MemTotal), MemPercent: percent(stats.MemUsed, stats.MemTotal),
		DiskUsedBytes: int64(stats.DiskUsed), DiskTotalBytes: int64(stats.DiskTotal),
		DiskPercent: percent(stats.DiskUsed, stats.DiskTotal), TopProcesses: topProcesses,
	}
}

func NetworkEvent(connections []network.Connection) agentapi.NetworkEvent {
	converted := make([]agentapi.Connection, 0, len(connections))
	for _, connection := range connections {
		converted = append(converted, agentapi.Connection{
			PID: connection.PID, ProcessName: connection.ProcessName,
			LocalAddr: connection.LocalAddr, RemoteAddr: connection.RemoteAddr,
			State: connection.State, Hostname: connection.Hostname, Protocol: connection.Protocol,
		})
	}
	return agentapi.NetworkEvent{Connections: converted}
}

func SecurityEvent(sourceAlerts []security.Alert) agentapi.SecurityEvent {
	converted := make([]agentapi.Alert, 0, len(sourceAlerts))
	for _, alert := range sourceAlerts {
		converted = append(converted, agentapi.Alert{
			Severity: alert.Severity, RuleName: alert.RuleName, Target: alert.Target,
			Detail: alert.Detail, Source: alert.Source,
		})
	}
	return agentapi.SecurityEvent{Alerts: converted}
}

func ForensicScanEvent(alert security.Alert) forensic.Event {
	return forensic.Event{
		Timestamp: alert.Timestamp, Type: "SCAN", Source: "security",
		Severity: strings.ToLower(alert.Severity),
		Detail:   fmt.Sprintf("[%s] %s → %s", alert.RuleName, alert.Target, alert.Detail),
	}
}

func AlertLevel(severity string) alerts.Level {
	switch strings.ToLower(severity) {
	case "critical":
		return alerts.LevelCritical
	case "high":
		return alerts.LevelHigh
	case "medium", "warning", "warn":
		return alerts.LevelWarning
	default:
		return alerts.LevelInfo
	}
}

func ForensicSeverity(level alerts.Level) string {
	switch level {
	case alerts.LevelCritical:
		return "critical"
	case alerts.LevelHigh:
		return "high"
	case alerts.LevelWarning:
		return "medium"
	default:
		return "info"
	}
}

func percent(used, total uint64) float64 {
	if total == 0 {
		return 0
	}
	return float64(used) / float64(total) * 100
}
