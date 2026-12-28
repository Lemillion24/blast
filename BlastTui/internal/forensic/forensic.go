// Package forensic enregistre les événements de sécurité dans une timeline
// et permet leur export en JSON, CSV ou STIX pour analyse externe.
package forensic

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/gocarina/gocsv"
)

// Event représente un événement enregistré dans la timeline forensic.
type Event struct {
	ID        int64     `json:"id" csv:"id"`                 // Identifiant unique (auto-incrémenté en DB)
	Timestamp time.Time `json:"timestamp" csv:"timestamp"`   // Timestamp de l'événement (Unix nano)
	Type      string    `json:"type"      csv:"type"`        // "ALERT" | "SCAN" | "NET" | "INFO"
	Source    string    `json:"source"    csv:"source"`      // Module émetteur: "monitor", "network", "security", "agent"
	Severity  string    `json:"severity"  csv:"severity"`    // "critical" | "high" | "medium" | "low" | "info"
	Detail    string    `json:"detail"    csv:"detail"`      // JSON ou texte
	PID       int       `json:"pid,omitempty" csv:"pid"`     // PID optionnel du processus source
	CreatedAt time.Time `json:"created_at" csv:"created_at"` // Timestamp d'insertion en DB (Unix nano)
}

// EventMsg est le message Bubbletea transportant un nouvel événement.
type EventMsg Event

// QueryOptions définit les options de filtrage pour les requêtes.
type QueryOptions struct {
	Since      *time.Time // ts >= Since
	Until      *time.Time // ts <= Until
	Types      []string   // filtre sur type
	Sources    []string   // filtre sur source
	Severities []string   // filtre sur severity
	Limit      int        // max résultats (défaut 1000)
	Offset     int        // pagination
}

// ExportDoneMsg notifie le TUI que l'export est terminé (contient le chemin du fichier).
type ExportDoneMsg string

// Recorder maintient la timeline en mémoire et gère les exports.
type Recorder struct {
	events []Event
	logDir string
}

// NewRecorder crée un Recorder avec le répertoire d'export donné.
func NewRecorder(logDir string) *Recorder {
	return &Recorder{logDir: logDir}
}

// Record ajoute un événement à la timeline. Les timestamps sont en UTC.
func (r *Recorder) Record(e Event) {
	if e.Timestamp.IsZero() {
		e.Timestamp = time.Now().UTC()
	}
	r.events = append(r.events, e)
}

// ExportJSON écrit la timeline complète en JSON dans exports/.
func (r *Recorder) ExportJSON(events []Event) (string, error) {
	if err := os.MkdirAll(r.logDir, 0o750); err != nil {
		return "", err
	}
	filename := fmt.Sprintf("%s/blast_timeline_%s.json",
		r.logDir, time.Now().Format("20060102_150405_000000000"))

	data, err := json.MarshalIndent(events, "", "  ")
	if err != nil {
		return "", err
	}
	return filename, os.WriteFile(filename, data, 0o640)
}

// ExportCSV écrit la timeline complète en CSV dans exports/.
func (r *Recorder) ExportCSV(events []Event) (string, error) {
	if err := os.MkdirAll(r.logDir, 0o750); err != nil {
		return "", err
	}
	filename := fmt.Sprintf("%s/blast_timeline_%s.csv",
		r.logDir, time.Now().Format("20060102_150405_000000000"))

	f, err := os.OpenFile(filename, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o640)
	if err != nil {
		return "", err
	}
	if err := gocsv.MarshalFile(&events, f); err != nil {
		_ = f.Close()
		return filename, err
	}
	// Une erreur de fermeture peut signaler un export incomplet.
	return filename, f.Close()
}

// ExportJSONCmd est la commande Bubbletea pour l'export JSON (non-bloquant).
func ExportJSONCmd(events []Event, exportDir string) tea.Cmd {
	return func() tea.Msg {
		r := NewRecorder(exportDir)
		path, err := r.ExportJSON(events)
		if err != nil {
			return ExportDoneMsg("ERREUR: " + err.Error())
		}
		return ExportDoneMsg(path)
	}
}

// ExportCSVCmd est la commande Bubbletea pour l'export CSV (non-bloquant).
func ExportCSVCmd(events []Event, exportDir string) tea.Cmd {
	return func() tea.Msg {
		r := NewRecorder(exportDir)
		path, err := r.ExportCSV(events)
		if err != nil {
			return ExportDoneMsg("ERREUR: " + err.Error())
		}
		return ExportDoneMsg(path)
	}
}

// ExportSTIXCmd est la commande Bubbletea pour l'export STIX 2.1 (non-bloquant).
func ExportSTIXCmd(events []Event, exportDir string) tea.Cmd {
	return func() tea.Msg {
		r := NewRecorder(exportDir)
		path, err := r.ExportSTIX(events)
		if err != nil {
			return ExportDoneMsg("ERREUR: " + err.Error())
		}
		return ExportDoneMsg(path)
	}
}

// ExportHTMLCmd est la commande Bubbletea pour l'export HTML interactif (non-bloquant).
func ExportHTMLCmd(events []Event, exportDir string) tea.Cmd {
	return func() tea.Msg {
		r := NewRecorder(exportDir)
		path, err := r.ExportHTML(events)
		if err != nil {
			return ExportDoneMsg("ERREUR: " + err.Error())
		}
		return ExportDoneMsg(path)
	}
}

// ExportSTIX écrit la timeline complète en STIX 2.1 bundle dans exports/.
func (r *Recorder) ExportSTIX(events []Event) (string, error) {
	if err := os.MkdirAll(r.logDir, 0o750); err != nil {
		return "", err
	}
	filename := fmt.Sprintf("%s/blast_timeline_%s.stix.json",
		r.logDir, time.Now().Format("20060102_150405_000000000"))

	ctx := context.Background()
	tmpDir := os.TempDir()
	tmpDB := fmt.Sprintf("%s/blast_export_%d.db", tmpDir, time.Now().UnixNano())
	store, err := NewEventStore(tmpDB)
	if err != nil {
		return "", fmt.Errorf("create temp store: %w", err)
	}
	// Fermer avant de supprimer : SQLite efface alors ses fichiers -wal et -shm.
	defer func() {
		_ = store.Close()
		_ = os.Remove(tmpDB)
	}()

	for _, e := range events {
		if err := store.Insert(ctx, e); err != nil {
			return "", fmt.Errorf("insert event: %w", err)
		}
	}

	f, err := os.Create(filename)
	if err != nil {
		return "", fmt.Errorf("create stix file: %w", err)
	}

	if err := store.Export(ctx, f, "stix", QueryOptions{Limit: len(events)}); err != nil {
		_ = f.Close()
		return "", fmt.Errorf("export stix: %w", err)
	}
	if err := f.Close(); err != nil {
		return "", fmt.Errorf("close stix file: %w", err)
	}

	return filename, nil
}

// ExportHTML écrit la timeline complète en HTML interactif dans exports/.
func (r *Recorder) ExportHTML(events []Event) (string, error) {
	if err := os.MkdirAll(r.logDir, 0o750); err != nil {
		return "", err
	}
	filename := fmt.Sprintf("%s/blast_timeline_%s.html",
		r.logDir, time.Now().Format("20060102_150405_000000000"))

	// Utiliser EventStore pour générer le HTML via son template
	// On crée un EventStore temporaire en mémoire pour utiliser ExportHTML
	ctx := context.Background()
	tmpDir := os.TempDir()
	tmpDB := fmt.Sprintf("%s/blast_export_%d.db", tmpDir, time.Now().UnixNano())
	store, err := NewEventStore(tmpDB)
	if err != nil {
		return "", fmt.Errorf("create temp store: %w", err)
	}
	// Fermer avant de supprimer : SQLite efface alors ses fichiers -wal et -shm.
	defer func() {
		_ = store.Close()
		_ = os.Remove(tmpDB)
	}()

	// Insérer les événements dans le store temporaire
	for _, e := range events {
		if err := store.Insert(ctx, e); err != nil {
			return "", fmt.Errorf("insert event: %w", err)
		}
	}

	// Exporter en HTML
	f, err := os.Create(filename)
	if err != nil {
		return "", fmt.Errorf("create html file: %w", err)
	}

	if err := store.ExportHTML(ctx, f, QueryOptions{Limit: len(events)}); err != nil {
		_ = f.Close()
		return "", fmt.Errorf("export html: %w", err)
	}
	if err := f.Close(); err != nil {
		return "", fmt.Errorf("close html file: %w", err)
	}

	return filename, nil
}
