// Package forensic enregistre les événements de sécurité dans une timeline
// et permet leur export en JSON, CSV, STIX ou HTML pour analyse externe.
package forensic

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	_ "modernc.org/sqlite" // pure Go SQLite driver

	_ "embed"
)

//go:embed templates/export.html
var exportHTMLTemplate string

// scriptBreakoutRegexp cible les séquences capables de fermer un bloc <script>
// quelle que soit la casse.
var scriptBreakoutRegexp = regexp.MustCompile(`(?i)</script`)

type EventStore struct {
	db *sql.DB
}

// NewEventStore crée et initialise la base SQLite avec WAL mode.
func NewEventStore(path string) (*EventStore, error) {
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}

	// Activer le mode WAL explicitement
	if _, err := db.Exec("PRAGMA journal_mode=WAL"); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("enable WAL mode: %w", err)
	}
	if _, err := db.Exec("PRAGMA busy_timeout=5000"); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("configure sqlite busy timeout: %w", err)
	}

	// Configurer le pool de connexions
	db.SetMaxOpenConns(1) // SQLite WAL mode works best with single writer
	db.SetMaxIdleConns(1)

	store := &EventStore{db: db}
	if err := store.initSchema(); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("init schema: %w", err)
	}
	if path != ":memory:" && !strings.HasPrefix(path, "file:") {
		if err := os.Chmod(path, 0o600); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("secure sqlite permissions: %w", err)
		}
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
		pid       INTEGER NOT NULL DEFAULT 0,
		created   INTEGER NOT NULL         -- Unix nanoseconds (insertion)
	);

	CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts);
	CREATE INDEX IF NOT EXISTS idx_events_type ON events(type);
	CREATE INDEX IF NOT EXISTS idx_events_severity ON events(severity);
	CREATE INDEX IF NOT EXISTS idx_events_source ON events(source);
	CREATE INDEX IF NOT EXISTS idx_events_ts_type ON events(ts, type);
	CREATE INDEX IF NOT EXISTS idx_events_ts_severity ON events(ts, severity);
	`
	if _, err := s.db.Exec(schema); err != nil {
		return err
	}
	return s.ensurePIDColumn()
}

func (s *EventStore) ensurePIDColumn() error {
	hasPID, err := s.hasPIDColumn()
	if err != nil || hasPID {
		return err
	}
	if _, err := s.db.Exec(`ALTER TABLE events ADD COLUMN pid INTEGER NOT NULL DEFAULT 0`); err != nil {
		// Another BLAST process may have completed the same migration after our
		// initial inspection. Re-read the schema before treating it as fatal.
		hasPID, inspectErr := s.hasPIDColumn()
		if inspectErr == nil && hasPID {
			return nil
		}
		return fmt.Errorf("migrate events pid column: %w", err)
	}
	return nil
}

func (s *EventStore) hasPIDColumn() (bool, error) {
	rows, err := s.db.Query(`PRAGMA table_info(events)`)
	if err != nil {
		return false, fmt.Errorf("inspect events schema: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var cid, notNull, primaryKey int
		var name, columnType string
		var defaultValue any
		if err := rows.Scan(&cid, &name, &columnType, &notNull, &defaultValue, &primaryKey); err != nil {
			return false, fmt.Errorf("scan events schema: %w", err)
		}
		if name == "pid" {
			return true, nil
		}
	}
	if err := rows.Err(); err != nil {
		return false, fmt.Errorf("read events schema: %w", err)
	}
	return false, nil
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
		INSERT INTO events (ts, type, source, severity, detail, pid, created)
		VALUES (?, ?, ?, ?, ?, ?, ?)
	`
	_, err := s.db.ExecContext(
		ctx, query, ts, e.Type, e.Source, e.Severity, e.Detail, e.PID, created,
	)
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
	query := `SELECT id, ts, type, source, severity, detail, pid, created FROM events WHERE 1=1`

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
	defer func() { _ = rows.Close() }()

	var events []Event
	for rows.Next() {
		var e Event
		var ts, created int64
		if err := rows.Scan(
			&e.ID, &ts, &e.Type, &e.Source, &e.Severity, &e.Detail, &e.PID, &created,
		); err != nil {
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

	// Header
	header := []string{"id", "timestamp", "type", "source", "severity", "detail", "pid", "created_at"}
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
			strconv.Itoa(e.PID),
			e.CreatedAt.UTC().Format(time.RFC3339Nano),
		}
		if err := cw.Write(record); err != nil {
			return err
		}
	}
	cw.Flush()
	return cw.Error()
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
		ID        int64  `json:"id"`
		Timestamp string `json:"timestamp"`
		Type      string `json:"type"`
		Source    string `json:"source"`
		Severity  string `json:"severity"`
		Detail    string `json:"detail"`
		PID       int    `json:"pid,omitempty"`
		CreatedAt string `json:"created_at"`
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

	eventsJSON, err := marshalEventsJSON(exportEvents)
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
		EventsJSON    template.JS
		ExportTime    string
		EventCount    int
		FilterSummary string
	}{
		EventsJSON:    eventsJSON,
		ExportTime:    time.Now().Format("2006-01-02 15:04:05"),
		EventCount:    len(events),
		FilterSummary: filterSummary,
	}

	tmpl, err := template.New("export.html").Parse(exportHTMLTemplate)
	if err != nil {
		return fmt.Errorf("parse HTML template: %w", err)
	}

	return tmpl.Execute(w, data)
}

// marshalEventsJSON sérialise les événements en JSON sûr pour injection dans
// un <script>. En plus de l'échappement HTML fourni par json.Marshal
// (<, >, &, U+2028, U+2029), on neutralise explicitement les séquences
// capables de fermer le bloc script (</script> quelle que soit la casse) ou
// d'ouvrir un commentaire HTML (<!--), au cas où l'échappement serait un
// jour désactivé. Les remplacements sont des échappements JSON/JS valides :
// la valeur d'origine est préservée à la lecture.
func marshalEventsJSON(v any) (template.JS, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	s := string(raw)
	s = scriptBreakoutRegexp.ReplaceAllString(s, `<\/script`)
	s = strings.ReplaceAll(s, "<!--", `\u003C!--`)
	return template.JS(s), nil
}

// Close ferme la connexion à la base de données.
func (s *EventStore) Close() error {
	if s.db != nil {
		return s.db.Close()
	}
	return nil
}
