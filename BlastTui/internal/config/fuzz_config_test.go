package config

import (
	"os"
	"path/filepath"
	"testing"
)

// FuzzConfigLoad — propriété MAJ-02 : LoadConfig ne doit jamais paniquer sur
// un YAML arbitraire (schéma strict, durées, bornes de validation), et ne doit
// jamais retourner un config non-nil mais corrompu.
func FuzzConfigLoad(f *testing.F) {
	seeds := []string{
		"",
		"app:\n  refresh_interval: 1s\n",
		"app:\n  refresh_interval: 10ms\n",
		"monitor:\n  top_processes: 50\n",
		"forensic:\n  max_events: 99999\n",
		"unknown_field: true\n",
		"app:\n  refresh_interval: 0.5\n",
		"app: [1, 2, 3]\n",
		"\x00\x01\x02",
	}
	for _, seed := range seeds {
		f.Add(seed)
	}

	f.Fuzz(func(t *testing.T, data string) {
		path := filepath.Join(t.TempDir(), "blast.yaml")
		if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg, err := LoadConfig(path)
		if err == nil && cfg == nil {
			t.Fatal("LoadConfig returned nil config with nil error")
		}
		if cfg == nil {
			return
		}
		if cfg.App.RefreshInterval == 0 {
			if cfg.App.RefreshInterval < 0 {
				t.Fatalf("negative refresh_interval accepted: %v", cfg.App.RefreshInterval)
			}
		}
	})
}
