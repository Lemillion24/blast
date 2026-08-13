package config

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func watcherConfig(refresh time.Duration) []byte {
	return []byte(fmt.Sprintf(`
app:
  refresh_interval: %s
monitor:
  top_processes: 15
forensic:
  max_events: 500
`, refresh))
}

func TestWatchConfigDeliversFinalDebouncedUpdate(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "blast.yaml")
	if err := os.WriteFile(configPath, watcherConfig(time.Second), 0o600); err != nil {
		t.Fatal(err)
	}

	updates := make(chan time.Duration, 10)
	stop, err := WatchConfig(configPath, func(cfg *Config) {
		updates <- cfg.App.RefreshInterval
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := stop(); err != nil {
			t.Errorf("stop watcher: %v", err)
		}
	}()

	select {
	case got := <-updates:
		if got != time.Second {
			t.Fatalf("initial refresh interval = %s", got)
		}
	case <-time.After(time.Second):
		t.Fatal("initial configuration was not delivered")
	}

	for _, refresh := range []time.Duration{2 * time.Second, 3 * time.Second, 4 * time.Second} {
		if err := os.WriteFile(configPath, watcherConfig(refresh), 0o600); err != nil {
			t.Fatal(err)
		}
		time.Sleep(25 * time.Millisecond)
	}

	deadline := time.After(3 * time.Second)
	for {
		select {
		case got := <-updates:
			if got == 4*time.Second {
				return
			}
		case <-deadline:
			t.Fatal("watcher did not deliver the final debounced configuration")
		}
	}
}

func TestWatchConfigRejectsNilCallback(t *testing.T) {
	if _, err := WatchConfig("unused.yaml", nil); err == nil {
		t.Fatal("WatchConfig accepted a nil callback")
	}
}
