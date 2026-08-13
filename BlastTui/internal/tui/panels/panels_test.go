package panels

import (
	"context"
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/Lemillion24/blast/internal/agentapi"
	"github.com/Lemillion24/blast/internal/config"
	"github.com/Lemillion24/blast/internal/forensic"
	"github.com/Lemillion24/blast/internal/monitor"
	"github.com/Lemillion24/blast/internal/network"
	"github.com/Lemillion24/blast/internal/security"
	"github.com/Lemillion24/blast/internal/tui/msg"
)

func TestMonitorNetworkAndLogsPanels(t *testing.T) {
	monitorPanel := NewMonitorPanel(3, "/")
	updated, _ := monitorPanel.Update(msg.StatsMsg(monitor.SystemStats{
		CPUPercent: 25,
		MemUsed:    50,
		MemTotal:   100,
		DiskUsed:   20,
		DiskTotal:  100,
	}))
	monitorPanel = updated.(MonitorPanel)
	if view := monitorPanel.View(); !strings.Contains(view, "25.0") {
		t.Fatalf("monitor view does not contain CPU value: %s", view)
	}

	networkPanel := NewNetworkPanel(false, time.Minute)
	updated, _ = networkPanel.Update(msg.ConnectionsMsg([]network.Connection{{
		PID: 42, ProcessName: "bash", RemoteAddr: "10.0.0.1:22", State: "ESTABLISHED",
	}}))
	networkPanel = updated.(NetworkPanel)
	updated, _ = networkPanel.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'/'}})
	networkPanel = updated.(NetworkPanel)
	updated, _ = networkPanel.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'b'}})
	networkPanel = updated.(NetworkPanel)
	if view := networkPanel.View(); !strings.Contains(view, "bash") {
		t.Fatalf("network filter lost matching connection: %s", view)
	}

	logsPanel := NewLogsPanel()
	updated, _ = logsPanel.Update(msg.WindowSizeMsg{Width: 100, Height: 30})
	logsPanel = updated.(LogsPanel)
	updated, _ = logsPanel.Update(msg.LogLineMsg("[WARN] test"))
	logsPanel = updated.(LogsPanel)
	if view := logsPanel.View(); !strings.Contains(view, "test") {
		t.Fatalf("logs view does not contain line: %s", view)
	}
}

func TestSecurityAndAgentPanels(t *testing.T) {
	securityPanel := NewSecurityPanel(nil, []string{t.TempDir()})
	updated, _ := securityPanel.Update(msg.RulesLoadedMsg([]security.Rule{{Name: "rule", Source: "yaml"}}))
	securityPanel = updated.(SecurityPanel)
	updated, _ = securityPanel.Update(msg.ScanResultMsg([]security.Alert{{
		Severity: "critical", RuleName: "malware", Target: "/tmp/file",
	}}))
	securityPanel = updated.(SecurityPanel)
	if view := securityPanel.View(); !strings.Contains(view, "malware") {
		t.Fatalf("security view does not contain alert: %s", view)
	}

	agentPanel := NewAgentPanel()
	updated, _ = agentPanel.Update(msg.WindowSizeMsg{Width: 100, Height: 30})
	agentPanel = updated.(AgentPanel)
	updated, _ = agentPanel.Update(msg.AgentStatusMsg{Connected: true, Version: "test"})
	agentPanel = updated.(AgentPanel)
	updated, _ = agentPanel.Update(msg.AgentAnalyzeResultMsg{Error: "provider down"})
	agentPanel = updated.(AgentPanel)
	updated, _ = agentPanel.Update(msg.AgentAnalyzeResultMsg{Response: &agentapi.AnalysisResponse{
		ThreatLevel: "high", Confidence: 0.9, Reasoning: "reason", SuggestedAction: "act",
	}})
	agentPanel = updated.(AgentPanel)
	if view := agentPanel.View(); !strings.Contains(view, "provider down") || !strings.Contains(view, "reason") {
		t.Fatalf("agent view does not contain responses: %s", view)
	}
}

func TestAgentPanelShowsEnrichedAlertsOnce(t *testing.T) {
	agentPanel := NewAgentPanel()
	updated, _ := agentPanel.Update(msg.WindowSizeMsg{Width: 100, Height: 30})
	agentPanel = updated.(AgentPanel)

	alert := agentapi.EnrichedAlert{
		ID:              "alert-1",
		Severity:        "high",
		Title:           "security: test_rule",
		Detail:          "détection enrichie",
		Reasoning:       "raisonnement",
		SuggestedAction: "action",
		Confidence:      0.8,
	}

	updated, _ = agentPanel.Update(msg.AgentAlertsMsg{alert})
	agentPanel = updated.(AgentPanel)

	view := agentPanel.View()
	if !strings.Contains(view, "détection enrichie") || !strings.Contains(view, "raisonnement") {
		t.Fatalf("agent view does not contain enriched alert: %s", view)
	}

	// Re-polling avec les mêmes alertes : rien de nouveau à afficher.
	before := agentPanel.View()
	updated, _ = agentPanel.Update(msg.AgentAlertsMsg{alert})
	agentPanel = updated.(AgentPanel)
	if after := agentPanel.View(); after != before {
		t.Fatalf("duplicate alert was displayed again")
	}
}

func TestForensicPanelLoadsAndPersists(t *testing.T) {
	store, err := forensic.NewEventStore(t.TempDir() + "/events.db")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })

	panel := NewForensicPanel(t.TempDir(), 10, store)
	loadCmd := panel.Init()
	if loadCmd == nil {
		t.Fatal("expected SQLite load command")
	}
	updated, _ := panel.Update(loadCmd())
	panel = updated.(ForensicPanel)

	event := forensic.Event{
		Timestamp: time.Now().UTC(), Type: "ALERT", Source: "test",
		Severity: "high", Detail: "persisted event",
	}
	updated, persistCmd := panel.Update(msg.EventMsg(event))
	panel = updated.(ForensicPanel)
	if persistCmd == nil {
		t.Fatal("expected SQLite persist command")
	}
	updated, _ = panel.Update(persistCmd())
	panel = updated.(ForensicPanel)

	events, err := store.Query(context.Background(), forensic.QueryOptions{Limit: 10})
	if err != nil || len(events) != 1 {
		t.Fatalf("persisted events=%d err=%v", len(events), err)
	}
	if !strings.Contains(panel.View(), "persisted event") {
		t.Fatal("forensic view does not contain persisted event")
	}

	cfg := config.DefaultConfig()
	cfg.Forensic.MaxEvents = 1
	updated, _ = panel.Update(msg.ConfigChangedMsg{Config: cfg})
	_ = updated.(ForensicPanel)
}
