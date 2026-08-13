package correlation

import (
	"testing"

	"github.com/Lemillion24/blast/internal/monitor"
	"github.com/Lemillion24/blast/internal/network"
)

func TestEvaluateSystemAndBuildEvent(t *testing.T) {
	stats := monitor.SystemStats{CPUPercent: 95, MemUsed: 95, MemTotal: 100, DiskUsed: 50, DiskTotal: 100}
	if findings := EvaluateSystem(stats); len(findings) != 2 {
		t.Fatalf("EvaluateSystem() findings=%d", len(findings))
	}
	event := SystemEvent(stats)
	if event.MemPercent != 95 || event.DiskPercent != 50 {
		t.Fatalf("unexpected percentages: %+v", event)
	}
}

func TestEvaluateConnectionsHandlesIPv6(t *testing.T) {
	connections := []network.Connection{{PID: 42, ProcessName: "ssh", RemoteAddr: "[::1]:22"}}
	if findings := EvaluateConnections(connections); len(findings) != 1 {
		t.Fatalf("EvaluateConnections() findings=%d", len(findings))
	}
	if event := NetworkEvent(connections); event.Connections[0].PID != 42 {
		t.Fatalf("unexpected network event: %+v", event)
	}
}
