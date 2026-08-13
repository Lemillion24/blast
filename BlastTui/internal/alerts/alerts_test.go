package alerts

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestManagerSendAndClose(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "alerts.log")
	notifications := make(chan Notification, 4)
	manager, err := NewManagerWithConfig(logPath, notifications, false, LevelHigh)
	if err != nil {
		t.Fatal(err)
	}

	manager.Send(LevelHigh, "test", "message")
	select {
	case notification := <-notifications:
		if notification.Title != "test" {
			t.Fatalf("notification title=%q", notification.Title)
		}
	default:
		t.Fatal("notification was not sent to the TUI channel")
	}
	if err := manager.Close(); err != nil {
		t.Fatal(err)
	}
	manager.Send(LevelCritical, "ignored", "after close")

	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "message") || strings.Contains(string(data), "after close") {
		t.Fatalf("unexpected alert log: %s", data)
	}
}

func TestManagerConcurrentSendAndClose(t *testing.T) {
	manager, err := NewManagerWithConfig(
		filepath.Join(t.TempDir(), "alerts.log"),
		nil,
		false,
		LevelHigh,
	)
	if err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	for range 10 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 100 {
				manager.Send(LevelInfo, "race", "test")
			}
		}()
	}
	if err := manager.Close(); err != nil {
		t.Fatal(err)
	}
	wg.Wait()
}
