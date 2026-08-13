package router

import (
	"testing"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/Lemillion24/blast/internal/tui/msg"
	"github.com/Lemillion24/blast/internal/tui/panels"
)

type testPanel struct {
	messageType msg.MessageType
	updates     int
}

func (p *testPanel) Init() tea.Cmd { return nil }
func (p *testPanel) Update(tea.Msg) (tea.Model, tea.Cmd) {
	p.updates++
	return p, nil
}
func (p *testPanel) View() string                 { return "test" }
func (p *testPanel) SetSize(_, _ int)             {}
func (p *testPanel) MessageType() msg.MessageType { return p.messageType }

func TestRouteTypedGlobalAndUnknownMessages(t *testing.T) {
	monitor := &testPanel{messageType: msg.MsgTypeMonitor}
	network := &testPanel{messageType: msg.MsgTypeNetwork}
	registry := map[msg.MessageType]panels.PanelModel{
		msg.MsgTypeMonitor: monitor,
		msg.MsgTypeNetwork: network,
	}
	router := NewMessageRouter(&registry)

	_, target, _ := router.Route(network, msg.StatsMsg{})
	if target != msg.MsgTypeMonitor || monitor.updates != 1 || network.updates != 0 {
		t.Fatalf("typed route failed: target=%v monitor=%d network=%d", target, monitor.updates, network.updates)
	}

	_, target, _ = router.Route(network, msg.RefreshMsg{})
	if target != msg.MsgTypeUnknown || monitor.updates != 2 || network.updates != 1 {
		t.Fatalf("global route failed: target=%v monitor=%d network=%d", target, monitor.updates, network.updates)
	}

	updated, target, _ := router.Route(network, struct{}{})
	if target != msg.MsgTypeUnknown || updated != network || network.updates != 2 {
		t.Fatalf("unknown route failed: target=%v network=%d", target, network.updates)
	}
}

func TestMessageTargets(t *testing.T) {
	registry := map[msg.MessageType]panels.PanelModel{}
	router := NewMessageRouter(&registry)
	tests := []struct {
		message tea.Msg
		want    msg.MessageType
	}{
		{msg.ConnectionsMsg{}, msg.MsgTypeNetwork},
		{msg.RulesLoadedMsg{}, msg.MsgTypeSecurity},
		{msg.EventMsg{}, msg.MsgTypeForensic},
		{msg.LogLineMsg("line"), msg.MsgTypeLogs},
		{msg.AgentStatusMsg{}, msg.MsgTypeAgent},
	}
	for _, test := range tests {
		if got := router.messageTarget(test.message); got != test.want {
			t.Errorf("messageTarget(%T)=%v, want %v", test.message, got, test.want)
		}
	}
}
