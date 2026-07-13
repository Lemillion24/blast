// Package forensic enregistre les événements de sécurité dans une timeline
// et permet leur export en JSON, CSV, STIX ou HTML pour analyse externe.
package forensic

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strconv"
	"strings"
	"html/template"
	"time"

	_ "modernc.org/sqlite" // pure Go SQLite driver
)

type EventStore struct {
	db *sql.DB
}

// ErrNoRulesDir is returned when rules directory is not set.
var ErrNoRulesDir = errors.New("no rules directory configured")

// ErrNoRules is returned when no YARA rules found in rules directory.
var ErrNoRules = errors.New("no yara rules found in rules directory")

// ErrTimeout is returned when yara scan times out.
var ErrTimeout = errors.New("yara scan timeout")

// ErrPathNotAllowed is returned when target path is not in allowed scan roots.
var ErrPathNotAllowed = errors.New("target path not in allowed scan roots")

// ErrInvalidRuleName is returned when rule filename contains invalid characters.
var ErrInvalidRuleName = errors.New("rule filename contains invalid characters")

// ErrYaraNotAvailable is returned when yara binary is not found.
var ErrYaraNotAvailable = errors.New("yara binary not available in PATH")

// NewEventStore crée et initialise la base SQLite avec WAL mode.
func NewEventStore(path string) (*EventStore, error) {
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}

	// Activer le mode WAL explicitement
	if _, err := db.Exec("PRAGMA journal_mode=WAL"); err != nil {
		db.Close()
		return nil, fmt.Errorf("enable WAL mode: %w", err)
	}

	// Configurer le pool de connexions
	db.SetMaxOpenConns(1) // SQLite WAL mode works best with single writer
	db.SetMaxIdleConns(1)
	db.SetConnMaxLifetime(time.Hour)

	store := &EventStore{db: db}
	if err := store.initSchema(); err != nil {
		db.Close()
		return nil, fmt.Errorf("init schema: %w", err)
	}
	return store, nil
}

// initSchema crée la table events et les index si absents.
func (s *EventStore) initSchema() error {
	const schema = `
	CREATE TABLE IF NOT EXISTS events (
		id        INTEGER PRIMARY KEY AUTOINCREMENT,
		ts        INTEGER NOT NULL,        -- Unix nanoseconds
		type      TEXT NOT NULL,           -- "ALERT", "SCAN", "NET", "INFO"
		source    TEXT NOT NULL,           -- "monitor", "network", "security", "agent"
		severity  TEXT NOT NULL,           -- "critical", "high", "medium", "low", "info"
		detail    TEXT NOT NULL,           -- JSON ou texte
		created   INTEGER NOT NULL         -- Unix nanoseconds (insertion)
	);

	CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts);
	CREATE INDEX IF NOT EXISTS idx_events_type ON events(type);
	CREATE INDEX IF NOT EXISTS idx_events_severity ON events(severity);
	CREATE INDEX IF NOT EXISTS idx_events_source ON events(source);
	CREATE INDEX IF NOT EXISTS idx_events_ts_type ON events(ts, type);
	CREATE INDEX IF NOT EXISTS idx_events_ts_severity ON events(ts, severity);
	`
	_, err := s.db.Exec(schema)
	return err
}

// Insert insère un événement (thread-safe via sql.DB).
func (s *EventStore) Insert(ctx context.Context, e Event) error {
	if e.Timestamp.IsZero() {
		e.Timestamp = time.Now().UTC()
	}
	if e.CreatedAt.IsZero() {
		e.CreatedAt = time.Now().UTC()
	}

	ts := e.Timestamp.UnixNano()
	created := e.CreatedAt.UnixNano()

	const query = `
		INSERT INTO events (ts, type, source, severity, detail, created)
		VALUES (?, ?, ?, ?, ?, ?)
	`
	_, err := s.db.ExecContext(ctx, query, ts, e.Type, e.Source, e.Severity, e.Detail, created)
	if err != nil {
		return fmt.Errorf("insert event: %w", err)
	}
	return nil
}

// Query récupère des événements avec filtres optionnels.
func (s *EventStore) Query(ctx context.Context, opts QueryOptions) ([]Event, error) {
	if opts.Limit <= 0 {
		opts.Limit = 1000
	}
	if opts.Limit > 10000 {
		opts.Limit = 10000
	}

	var args []any
	query := `SELECT id, ts, type, source, severity, detail, created FROM events WHERE 1=1`

	if opts.Since != nil {
		query += ` AND ts >= ?`
		args = append(args, opts.Since.UnixNano())
	}
	if opts.Until != nil {
		query += ` AND ts <= ?`
		args = append(args, opts.Until.UnixNano())
	}
	if len(opts.Types) > 0 {
		query += ` AND type IN (` + placeholders(len(opts.Types)) + `)`
		for _, t := range opts.Types {
			args = append(args, t)
		}
	}
	if len(opts.Sources) > 0 {
		query += ` AND source IN (` + placeholders(len(opts.Sources)) + `)`
		for _, src := range opts.Sources {
			args = append(args, src)
		}
	}
	if len(opts.Severities) > 0 {
		query += ` AND severity IN (` + placeholders(len(opts.Severities)) + `)`
		for _, sev := range opts.Severities {
			args = append(args, sev)
		}
	}

	query += ` ORDER BY ts DESC LIMIT ? OFFSET ?`
	args = append(args, opts.Limit, opts.Offset)

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("query events: %w", err)
	}
	defer rows.Close()

	var events []Event
	for rows.Next() {
		var e Event
		var ts, created int64
		if err := rows.Scan(&e.ID, &ts, &e.Type, &e.Source, &e.Severity, &e.Detail, &created); err != nil {
			return nil, fmt.Errorf("scan event: %w", err)
		}
		e.Timestamp = time.Unix(0, ts).UTC()
		e.CreatedAt = time.Unix(0, created).UTC()
		events = append(events, e)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("rows error: %w", err)
	}
	return events, nil
}

// placeholders génère une liste de placeholders SQL (?, ?, ...)
func placeholders(n int) string {
	if n <= 0 {
		return ""
	}
	result := "?"
	for i := 1; i < n; i++ {
		result += ",?"
	}
	return result
}

// Export exporte les événements vers un writer dans le format demandé.
func (s *EventStore) Export(ctx context.Context, w io.Writer, format string, opts QueryOptions) error {
	events, err := s.Query(ctx, opts)
	if err != nil {
		return fmt.Errorf("query for export: %w", err)
	}

	switch format {
	case "json":
		return s.exportJSON(w, events)
	case "csv":
		return s.exportCSV(w, events)
	case "stix":
		return s.exportSTIX(w, events)
	case "html":
		return s.ExportHTML(ctx, w, opts)
	default:
		return fmt.Errorf("unsupported export format: %s (supported: json, csv, stix, html)", format)
	}
}

// exportJSON exporte en JSON.
func (s *EventStore) exportJSON(w io.Writer, events []Event) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(events)
}

// exportCSV exporte en CSV.
func (s *EventStore) exportCSV(w io.Writer, events []Event) error {
	cw := csv.NewWriter(w)
	defer cw.Flush()

	// Header
	header := []string{"id", "timestamp", "type", "source", "severity", "detail", "created_at"}
	if err := cw.Write(header); err != nil {
		return err
	}

	for _, e := range events {
		record := []string{
			strconv.FormatInt(e.ID, 10),
			e.Timestamp.UTC().Format(time.RFC3339Nano),
			e.Type,
			e.Source,
			e.Severity,
			e.Detail,
			e.CreatedAt.UTC().Format(time.RFC3339Nano),
		}
		if err := cw.Write(record); err != nil {
			return err
		}
	}
	return nil
}

// exportSTIX exporte au format STIX 2.1 (bundle d'objets observed-data).
func (s *EventStore) exportSTIX(w io.Writer, events []Event) error {
	objects := make([]map[string]any, 0, len(events))
	for _, e := range events {
		obj := map[string]any{
			"type":            "observed-data",
			"spec_version":    "2.1",
			"id":              "observed-data--" + generateUUID(),
			"created":         e.Timestamp.UTC().Format(time.RFC3339),
			"modified":        e.CreatedAt.UTC().Format(time.RFC3339),
			"first_observed":  e.Timestamp.UTC().Format(time.RFC3339),
			"last_observed":   e.Timestamp.UTC().Format(time.RFC3339),
			"number_observed": 1,
			"event_type":      e.Type,
			"source":          e.Source,
			"severity":        e.Severity,
			"detail":          e.Detail,
			"event_timestamp": e.Timestamp.UTC().Format(time.RFC3339),
		}
		objects = append(objects, obj)
	}

	bundle := map[string]any{
		"type":         "bundle",
		"id":           "bundle--" + generateUUID(),
		"spec_version": "2.1",
		"objects":      objects,
	}

	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(bundle)
}

// generateUUID génère un UUID v4 conforme RFC 4122 en utilisant crypto/rand.
func generateUUID() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		// Fallback pseudo-UUID si crypto/rand échoue
		for i := range b {
			b[i] = byte(i*13 + 7)
		}
	}
	b[6] = (b[6] & 0x0f) | 0x40 // version 4
	b[8] = (b[8] & 0x3f) | 0x80 // variant 10
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// ExportHTML exporte les événements au format HTML interactif (single file).
func (s *EventStore) ExportHTML(ctx context.Context, w io.Writer, opts QueryOptions) error {
	events, err := s.Query(ctx, opts)
	if err != nil {
		return fmt.Errorf("query for HTML export: %w", err)
	}

	// Convertir les événements en format JSON pour le template
	type exportEvent struct {
		ID        int64   `json:"id"`
		Timestamp string  `json:"timestamp"`
		Type      string  `json:"type"`
		Source    string  `json:"source"`
		Severity  string  `json:"severity"`
		Detail    string  `json:"detail"`
		PID       int     `json:"pid,omitempty"`
		CreatedAt string  `json:"created_at"`
	}

	exportEvents := make([]exportEvent, len(events))
	for i, e := range events {
		exportEvents[i] = exportEvent{
			ID:        e.ID,
			Timestamp: e.Timestamp.UTC().Format(time.RFC3339Nano),
			Type:      e.Type,
			Source:    e.Source,
			Severity:  e.Severity,
			Detail:    e.Detail,
			PID:       e.PID,
			CreatedAt: e.CreatedAt.UTC().Format(time.RFC3339Nano),
		}
	}

	eventsJSON, err := json.Marshal(exportEvents)
	if err != nil {
		return fmt.Errorf("marshal events JSON: %w", err)
	}

	// Résumé des filtres appliqués
	filterParts := []string{}
	if opts.Since != nil {
		filterParts = append(filterParts, fmt.Sprintf("since:%s", opts.Since.Format(time.RFC3339)))
	}
	if opts.Until != nil {
		filterParts = append(filterParts, fmt.Sprintf("until:%s", opts.Until.Format(time.RFC3339)))
	}
	if len(opts.Types) > 0 {
		filterParts = append(filterParts, "types:"+strings.Join(opts.Types, ","))
	}
	if len(opts.Sources) > 0 {
		filterParts = append(filterParts, "sources:"+strings.Join(opts.Sources, ","))
	}
	if len(opts.Severities) > 0 {
		filterParts = append(filterParts, "severities:"+strings.Join(opts.Severities, ","))
	}
	filterSummary := strings.Join(filterParts, " | ")
	if filterSummary == "" {
		filterSummary = "aucun"
	}

	data := struct {
		EventsJSON   template.JS
		ExportTime   string
		EventCount   int
		FilterSummary string
	}{
		EventsJSON:    template.JS(eventsJSON),
		ExportTime:    time.Now().Format("2006-01-02 15:04:05"),
		EventCount:    len(events),
		FilterSummary: filterSummary,
	}

	tmplPath := filepath.Join("templates", "export.html")
	tmpl, err := template.ParseFiles(tmplPath)
	if err != nil {
		return fmt.Errorf("parse HTML template: %w", err)
	}

	return tmpl.Execute(w, data)
}

// Close ferme la connexion à la base de données.
func (s *EventStore) Close() error {
	if s.db != nil {
		return s.db.Close()
	}
	return nil
}
