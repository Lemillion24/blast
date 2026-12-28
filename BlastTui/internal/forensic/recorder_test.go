package forensic

import (
	"os"
	"strings"
	"testing"
	"time"
)

// Les exports passent par une base SQLite temporaire : ils doivent produire un
// fichier complet et ne laisser aucune donnée forensic dans le dossier temporaire.
func TestRecorderExportsWriteFileAndCleanTemp(t *testing.T) {
	events := []Event{{
		Timestamp: time.Now(),
		Type:      "ALERT",
		Source:    "security",
		Severity:  "high",
		Detail:    "evenement-de-test",
	}}
	exports := map[string]func(*Recorder, []Event) (string, error){
		"csv":  (*Recorder).ExportCSV,
		"stix": (*Recorder).ExportSTIX,
		"html": (*Recorder).ExportHTML,
	}
	for name, export := range exports {
		t.Run(name, func(t *testing.T) {
			tmpDir := t.TempDir()
			t.Setenv("TMPDIR", tmpDir)

			path, err := export(NewRecorder(t.TempDir()), events)
			if err != nil {
				t.Fatalf("export: %v", err)
			}
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("read export: %v", err)
			}
			if !strings.Contains(string(data), "evenement-de-test") {
				t.Errorf("export %s incomplet: événement absent", name)
			}
			leftovers, err := os.ReadDir(tmpDir)
			if err != nil {
				t.Fatalf("read temp dir: %v", err)
			}
			for _, entry := range leftovers {
				t.Errorf("fichier temporaire non supprimé: %s", entry.Name())
			}
		})
	}
}
