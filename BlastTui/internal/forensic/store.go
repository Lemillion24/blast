// Package forensic enregistre les événements de sécurité dans une timeline
// et permet leur export en JSON, CSV ou STIX pour analyse externe.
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
	"strconv"
	"strings"
	"time"

	_ "modernc.org/sqlite" // pure Go SQLite driver
)

// QueryOptions définit les options de filtrage pour Query.
type QueryOptions struct {
	Since      *time.Time // ts >= Since
	Until      *time.Time // ts <= Until
	Types      []string   // filtre sur type
	Sources    []string   // filtre sur source
	Severities []string   // filtre sur severity
	Limit      int        // max résultats (défaut 1000)
	Offset     int        // pagination
}

// EventStore gère la persistance des événements forensiques dans SQLite.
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
			"event_type":      e.Type,     // Custom field directly on observed-data
			"source":          e.Source,   // Custom field directly on observed-data
			"severity":        e.Severity, // Custom field directly on observed-data
			"detail":          e.Detail,   // Custom field directly on observed-data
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

// htmlTemplate est le template HTML pour l'export interactif.
const htmlTemplate = `<!DOCTYPE html>
<html lang="fr">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>BLAST Forensic Timeline</title>
  <script src="https://cdn.jsdelivr.net/npm/chart.js@4.4.1/dist/chart.umd.min.js"></script>
  <style>
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; background: #f5f5f5; color: #333; line-height: 1.6; }
    .container { max-width: 1400px; margin: 0 auto; padding: 20px; }
    header { background: #1a1a2e; color: #fff; padding: 20px; border-radius: 8px 8px 0 0; margin-bottom: 0; }
    header h1 { font-size: 1.5rem; font-weight: 600; }
    header .meta { opacity: 0.8; font-size: 0.9rem; margin-top: 4px; }
    .controls { background: #fff; padding: 20px; border-radius: 0 0 8px 8px; box-shadow: 0 2px 8px rgba(0,0,0,0.1); display: flex; flex-wrap: wrap; gap: 16px; align-items: flex-end; margin-bottom: 20px; }
    .filter-group { display: flex; flex-direction: column; gap: 4px; min-width: 160px; flex: 1; }
    .filter-group label { font-size: 0.75rem; font-weight: 600; text-transform: uppercase; color: #666; letter-spacing: 0.5px; }
    .filter-group select, .filter-group input { padding: 8px 12px; border: 1px solid #ddd; border-radius: 6px; font-size: 0.9rem; background: #fff; }
    .filter-group select:focus, .filter-group input:focus { outline: none; border-color: #3b82f6; box-shadow: 0 0 0 3px rgba(59,130,246,0.1); }
    .btn { padding: 10px 20px; border: none; border-radius: 6px; font-size: 0.9rem; font-weight: 600; cursor: pointer; transition: all 0.2s; }
    .btn-primary { background: #3b82f6; color: #fff; }
    .btn-primary:hover { background: #2563eb; }
    .btn-secondary { background: #64748b; color: #fff; }
    .btn-secondary:hover { background: #475569; }
    .chart-container { background: #fff; border-radius: 8px; box-shadow: 0 2px 8px rgba(0,0,0,0.1); padding: 20px; margin-bottom: 20px; position: relative; height: 400px; }
    @media (max-width: 768px) { .chart-container { height: 300px; } }
    .events-table { background: #fff; border-radius: 8px; box-shadow: 0 2px 8px rgba(0,0,0,0.1); overflow: hidden; }
    .events-table table { width: 100%; border-collapse: collapse; }
    .events-table th, .events-table td { padding: 12px 16px; text-align: left; border-bottom: 1px solid #eee; }
    .events-table th { background: #f8fafc; font-weight: 600; font-size: 0.75rem; text-transform: uppercase; letter-spacing: 0.5px; color: #64748b; }
    .events-table tr:hover { background: #f8fafc; }
    .events-table tr:last-child td { border-bottom: none; }
    .badge { display: inline-block; padding: 4px 8px; border-radius: 4px; font-size: 0.7rem; font-weight: 700; text-transform: uppercase; }
    .badge-critical { background: #fee2e2; color: #dc2626; }
    .badge-high { background: #ffedd5; color: #ea580c; }
    .badge-medium { background: #fef3c7; color: #d97706; }
    .badge-low { background: #dcfce7; color: #16a34a; }
    .badge-info { background: #dbeafe; color: #2563eb; }
    .badge-alert { background: #fee2e2; color: #dc2626; }
    .badge-scan { background: #dcfce7; color: #16a34a; }
    .badge-net { background: #dbeafe; color: #2563eb; }
    .badge-info-type { background: #f1f5f9; color: #64748b; }
    .detail-cell { max-width: 400px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; font-family: monospace; font-size: 0.85rem; }
    .detail-cell:hover { white-space: normal; word-break: break-word; }
    .empty-state { text-align: center; padding: 60px 20px; color: #94a3b8; }
    .modal { position: fixed; inset: 0; background: rgba(0,0,0,0.5); display: flex; align-items: center; justify-content: center; z-index: 1000; opacity: 0; visibility: hidden; transition: all 0.2s; }
    .modal.visible { opacity: 1; visibility: visible; }
    .modal-content { background: #fff; border-radius: 12px; max-width: 90vw; max-height: 90vh; width: 800px; overflow: hidden; transform: scale(0.95); transition: transform 0.2s; }
    .modal.visible .modal-content { transform: scale(1); }
    .modal-header { background: #1a1a2e; color: #fff; padding: 16px 24px; display: flex; justify-content: space-between; align-items: center; }
    .modal-header h3 { font-size: 1.1rem; font-weight: 600; }
    .modal-close { background: none; border: none; color: #fff; font-size: 1.5rem; cursor: pointer; opacity: 0.7; }
    .modal-close:hover { opacity: 1; }
    .modal-body { padding: 24px; max-height: 70vh; overflow: auto; }
    .json-viewer { background: #1e1e1e; color: #d4d4d4; padding: 16px; border-radius: 8px; font-family: 'Monaco', 'Menlo', monospace; font-size: 0.85rem; line-height: 1.5; overflow: auto; max-height: 60vh; }
    .json-key { color: #9cdcfe; }
    .json-string { color: #ce9178; }
    .json-number { color: #b5cea8; }
    .json-boolean { color: #569cd6; }
    .json-null { color: #808080; }
    .filter-badge { display: inline-flex; align-items: center; gap: 6px; background: #e0e7ff; color: #3730a3; padding: 4px 10px; border-radius: 20px; font-size: 0.75rem; font-weight: 500; }
    .filter-badge button { background: none; border: none; color: inherit; cursor: pointer; font-size: 1rem; line-height: 1; padding: 0 4px; opacity: 0.7; }
    .filter-badge button:hover { opacity: 1; }
    .active-filters { display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 16px; }
    .stats { display: flex; gap: 16px; margin-bottom: 16px; flex-wrap: wrap; }
    .stat-card { background: #fff; padding: 16px 24px; border-radius: 8px; box-shadow: 0 1px 3px rgba(0,0,0,0.1); min-width: 120px; }
    .stat-card .value { font-size: 1.5rem; font-weight: 700; color: #1a1a2e; }
    .stat-card .label { font-size: 0.75rem; color: #64748b; text-transform: uppercase; letter-spacing: 0.5px; }
    .chart-legend { display: flex; flex-wrap: wrap; gap: 12px; margin-top: 12px; justify-content: center; }
    .legend-item { display: flex; align-items: center; gap: 6px; font-size: 0.8rem; color: #64748b; }
    .legend-color { width: 12px; height: 12px; border-radius: 3px; }
  </style>
</head>
<body>
  <div class="container">
    <header>
      <h1>🔬 BLAST Forensic Timeline</h1>
      <div class="meta">Exporté le {{.ExportTime}} • {{.EventCount}} événement(s) • Filtres: {{.FilterSummary}}</div>
    </header>

    <div class="controls">
      <div class="filter-group">
        <label>Depuis</label>
        <input type="datetime-local" id="filterSince" />
      </div>
      <div class="filter-group">
        <label>Jusqu'à</label>
        <input type="datetime-local" id="filterUntil" />
      </div>
      <div class="filter-group">
        <label>Type</label>
        <select id="filterType" multiple>
          <option value="ALERT">ALERT</option>
          <option value="SCAN">SCAN</option>
          <option value="NET">NET</option>
          <option value="INFO">INFO</option>
        </select>
      </div>
      <div class="filter-group">
        <label>Source</label>
        <select id="filterSource" multiple>
          <option value="monitor">monitor</option>
          <option value="network">network</option>
          <option value="security">security</option>
          <option value="agent">agent</option>
        </select>
      </div>
      <div class="filter-group">
        <label>Sévérité</label>
        <select id="filterSeverity" multiple>
          <option value="critical">critical</option>
          <option value="high">high</option>
          <option value="medium">medium</option>
          <option value="low">low</option>
          <option value="info">info</option>
        </select>
      </div>
      <div class="filter-group">
        <label>Recherche détail</label>
        <input type="text" id="filterSearch" placeholder="Texte dans detail..." />
      </div>
      <button class="btn btn-primary" id="btnExportFiltered">📥 Exporter HTML filtré</button>
      <button class="btn btn-secondary" id="btnResetFilters">🔄 Réinitialiser</button>
    </div>

    <div class="active-filters" id="activeFilters"></div>

    <div class="stats" id="stats">
      <div class="stat-card"><div class="value" id="statTotal">0</div><div class="label">Total</div></div>
      <div class="stat-card"><div class="value" id="statCritical">0</div><div class="label">Critical</div></div>
      <div class="stat-card"><div class="value" id="statHigh">0</div><div class="label">High</div></div>
      <div class="stat-card"><div class="value" id="statMedium">0</div><div class="label">Medium</div></div>
      <div class="stat-card"><div class="value" id="statLow">0</div><div class="label">Low</div></div>
      <div class="stat-card"><div class="value" id="statInfo">0</div><div class="label">Info</div></div>
    </div>

    <div class="chart-container">
      <canvas id="timeline"></canvas>
    </div>

    <div class="chart-legend" id="chartLegend"></div>

    <div class="events-table">
      <table id="eventsTable">
        <thead>
          <tr>
            <th>Horodatage</th>
            <th>Type</th>
            <th>Source</th>
            <th>Sévérité</th>
            <th>Détail</th>
          </tr>
        </thead>
        <tbody id="eventsBody"></tbody>
      </table>
      <div class="empty-state" id="emptyState" style="display:none;">Aucun événement ne correspond aux filtres</div>
    </div>
  </div>

  <div class="modal" id="modal">
    <div class="modal-content">
      <div class="modal-header">
        <h3 id="modalTitle">Détails de l'événement</h3>
        <button class="modal-close" id="modalClose">&times;</button>
      </div>
      <div class="modal-body">
        <pre class="json-viewer" id="modalJson"></pre>
      </div>
    </div>
  </div>

  <script>
    // Données injectées par le template Go
    const rawEvents = {{.EventsJSON}};
    const exportTime = "{{.ExportTime}}";
    const filterSummary = "{{.FilterSummary}}";

    // État des filtres
    let filteredEvents = [...rawEvents];
    let chart = null;
    const severityColors = {
      critical: '#ef4444', high: '#f97316', medium: '#eab308',
      low: '#22c55e', info: '#3b82f6'
    };
    const typeColors = {
      ALERT: '#ef4444', SCAN: '#22c55e', NET: '#3b82f6', INFO: '#64748b'
    };
    const typeLabels = { ALERT: 'ALERT', SCAN: 'SCAN', NET: 'NET', INFO: 'INFO' };
    const severityLabels = { critical: 'CRITICAL', high: 'HIGH', medium: 'MEDIUM', low: 'LOW', info: 'INFO' };

    // Initialisation au chargement
    document.addEventListener('DOMContentLoaded', init);

    function init() {
      // Définir les valeurs par défaut des filtres de date
      const dates = rawEvents.map(e => new Date(e.timestamp)).filter(d => !isNaN(d));
      if (dates.length) {
        const min = new Date(Math.min(...dates));
        const max = new Date(Math.max(...dates));
        document.getElementById('filterSince').value = toLocalDatetimeLocal(min);
        document.getElementById('filterUntil').value = toLocalDatetimeLocal(max);
      }

      // Event listeners pour les filtres
      ['filterSince', 'filterUntil', 'filterType', 'filterSource', 'filterSeverity', 'filterSearch']
        .forEach(id => {
          const el = document.getElementById(id);
          if (el.tagName === 'SELECT') {
            el.addEventListener('change', applyFilters);
          } else {
            el.addEventListener('input', debounce(applyFilters, 150));
          }
        });

      document.getElementById('btnResetFilters').addEventListener('click', resetFilters);
      document.getElementById('btnExportFiltered').addEventListener('click', exportFilteredHTML);
      document.getElementById('modalClose').addEventListener('click', closeModal);
      document.getElementById('modal').addEventListener('click', e => {
        if (e.target.id === 'modal') closeModal();
      });
      document.addEventListener('keydown', e => {
        if (e.key === 'Escape') closeModal();
      });

      applyFilters();
    }

    function toLocalDatetimeLocal(date) {
      const d = new Date(date);
      d.setMinutes(d.getMinutes() - d.getTimezoneOffset());
      return d.toISOString().slice(0, 16);
    }

    function debounce(fn, ms) {
      let t; return (...args) => { clearTimeout(t); t = setTimeout(() => fn(...args), ms); };
    }

    function applyFilters() {
      const since = document.getElementById('filterSince').value ? new Date(document.getElementById('filterSince').value) : null;
      const until = document.getElementById('filterUntil').value ? new Date(document.getElementById('filterUntil').value) : null;
      const types = Array.from(document.getElementById('filterType').selectedOptions).map(o => o.value);
      const sources = Array.from(document.getElementById('filterSource').selectedOptions).map(o => o.value);
      const severities = Array.from(document.getElementById('filterSeverity').selectedOptions).map(o => o.value);
      const search = document.getElementById('filterSearch').value.toLowerCase();

      filteredEvents = rawEvents.filter(e => {
        const ts = new Date(e.timestamp);
        if (since && ts < since) return false;
        if (until && ts > until) return false;
        if (types.length && !types.includes(e.type)) return false;
        if (sources.length && !sources.includes(e.source)) return false;
        if (severities.length && !severities.includes(e.severity)) return false;
        if (search && !e.detail.toLowerCase().includes(search)) return false;
        return true;
      });

      renderAll();
    }

    function resetFilters() {
      document.getElementById('filterSince').value = '';
      document.getElementById('filterUntil').value = '';
      document.getElementById('filterType').selectedIndex = -1;
      document.getElementById('filterSource').selectedIndex = -1;
      document.getElementById('filterSeverity').selectedIndex = -1;
      document.getElementById('filterSearch').value = '';
      // Rétablir les dates par défaut
      const dates = rawEvents.map(e => new Date(e.timestamp)).filter(d => !isNaN(d));
      if (dates.length) {
        const min = new Date(Math.min(...dates));
        const max = new Date(Math.max(...dates));
        document.getElementById('filterSince').value = toLocalDatetimeLocal(min);
        document.getElementById('filterUntil').value = toLocalDatetimeLocal(max);
      }
      applyFilters();
    }

    function renderAll() {
      renderStats();
      renderChart();
      renderTable();
      renderActiveFilters();
    }

    function renderStats() {
      const counts = { total: filteredEvents.length, critical: 0, high: 0, medium: 0, low: 0, info: 0 };
      filteredEvents.forEach(e => { counts[e.severity] = (counts[e.severity] || 0) + 1; });
      document.getElementById('statTotal').textContent = counts.total;
      document.getElementById('statCritical').textContent = counts.critical;
      document.getElementById('statHigh').textContent = counts.high;
      document.getElementById('statMedium').textContent = counts.medium;
      document.getElementById('statLow').textContent = counts.low;
      document.getElementById('statInfo').textContent = counts.info;
    }

    function renderChart() {
      const ctx = document.getElementById('timeline').getContext('2d');
      
      // Grouper par jour pour l'histogramme
      const buckets = {};
      filteredEvents.forEach(e => {
        const d = new Date(e.timestamp);
        const key = d.toISOString().slice(0, 10); // YYYY-MM-DD
        if (!buckets[key]) buckets[key] = { total: 0, byType: {}, bySeverity: {} };
        buckets[key].total++;
        buckets[key].byType[e.type] = (buckets[key].byType[e.type] || 0) + 1;
        buckets[key].bySeverity[e.severity] = (buckets[key].bySeverity[e.severity] || 0) + 1;
      });

      const sortedKeys = Object.keys(buckets).sort();
      const datasets = [
        { label: 'ALERT', data: [], backgroundColor: typeColors.ALERT, borderColor: typeColors.ALERT },
        { label: 'SCAN', data: [], backgroundColor: typeColors.SCAN, borderColor: typeColors.SCAN },
        { label: 'NET', data: [], backgroundColor: typeColors.NET, borderColor: typeColors.NET },
        { label: 'INFO', data: [], backgroundColor: typeColors.INFO, borderColor: typeColors.INFO },
      ];
      sortedKeys.forEach(key => {
        datasets[0].data.push(buckets[key].byType.ALERT || 0);
        datasets[1].data.push(buckets[key].byType.SCAN || 0);
        datasets[2].data.push(buckets[key].byType.NET || 0);
        datasets[3].data.push(buckets[key].byType.INFO || 0);
      });

      if (chart) chart.destroy();
      chart = new Chart(ctx, {
        type: 'bar',
        data: { labels: sortedKeys, datasets },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          interaction: { mode: 'index', intersect: false },
          plugins: {
            legend: { display: false },
            tooltip: {
              callbacks: {
                label: ctx => {
                  const d = buckets[ctx.label];
                  return [
                    ctx.dataset.label + ': ' + ctx.raw,
                    'Total: ' + d.total
                  ];
                }
              }
            },
            title: { display: true, text: 'Timeline des événements par jour', font: { size: 14 } }
          },
          scales: {
            x: { stacked: true, title: { display: true, text: 'Date' } },
            y: { stacked: true, beginAtZero: true, title: { display: true, text: 'Nombre d\'événements' }, ticks: { stepSize: 1 } }
          }
        }
      });

      renderLegend();
    }

    function renderLegend() {
      const container = document.getElementById('chartLegend');
      container.innerHTML = '';
      const types = ['ALERT', 'SCAN', 'NET', 'INFO'];
      types.forEach(t => {
        const count = filteredEvents.filter(e => e.type === t).length;
        if (count === 0) return;
        const item = document.createElement('div');
        item.className = 'legend-item';
        item.innerHTML = \`<span class="legend-color" style="background:\${typeColors[t]}"></span> \${typeLabels[t]}: \${count}\`;
        container.appendChild(item);
      });
    }

    function renderTable() {
      const tbody = document.getElementById('eventsBody');
      const emptyState = document.getElementById('emptyState');
      
      if (filteredEvents.length === 0) {
        tbody.innerHTML = '';
        emptyState.style.display = 'block';
        return;
      }
      emptyState.style.display = 'none';

      // Trier par timestamp décroissant (plus récent en premier)
      const sorted = [...filteredEvents].sort((a, b) => new Date(b.timestamp) - new Date(a.timestamp));
      
      tbody.innerHTML = sorted.map((e, idx) => \`
        <tr data-index="\${rawEvents.findIndex(re => re.id === e.id)}">
          <td>\${formatDate(e.timestamp)}</td>
          <td><span class="badge badge-\${e.type.toLowerCase()}">\${typeLabels[e.type]}</span></td>
          <td>\${e.source}</td>
          <td><span class="badge badge-\${e.severity}">\${severityLabels[e.severity]}</span></td>
          <td class="detail-cell" title="\${escapeHtml(e.detail)}">\${escapeHtml(e.detail)}</td>
        </tr>
      \`).join('');

      // Clic sur une ligne -> modal
      tbody.querySelectorAll('tr').forEach(tr => {
        tr.style.cursor = 'pointer';
        tr.addEventListener('click', () => openModal(parseInt(tr.dataset.index)));
      });
    }

    function renderActiveFilters() {
      const container = document.getElementById('activeFilters');
      const filters = [];
      const since = document.getElementById('filterSince').value;
      const until = document.getElementById('filterUntil').value;
      const types = Array.from(document.getElementById('filterType').selectedOptions).map(o => o.value);
      const sources = Array.from(document.getElementById('filterSource').selectedOptions).map(o => o.value);
      const severities = Array.from(document.getElementById('filterSeverity').selectedOptions).map(o => o.value);
      const search = document.getElementById('filterSearch').value;

      if (since) filters.push({ label: 'Depuis', value: since });
      if (until) filters.push({ label: 'Jusqu\\'à', value: until });
      types.forEach(v => filters.push({ label: 'Type', value: v }));
      sources.forEach(v => filters.push({ label: 'Source', value: v }));
      severities.forEach(v => filters.push({ label: 'Sévérité', value: v }));
      if (search) filters.push({ label: 'Recherche', value: search });

      if (filters.length === 0) {
        container.innerHTML = '';
        return;
      }
      container.innerHTML = filters.map(f => \`
        <span class="filter-badge">\${f.label}: \${f.value} <button data-filter="\${f.label.toLowerCase()}" data-value="\${f.value}">×</button></span>
      \`).join('');
      container.querySelectorAll('button').forEach(btn => {
        btn.addEventListener('click', e => {
          e.stopPropagation();
          removeFilter(btn.dataset.filter, btn.dataset.value);
        });
      });
    }

    function removeFilter(type, value) {
      switch(type) {
        case 'depuis': document.getElementById('filterSince').value = ''; break;
        case 'jusqu\\'à': document.getElementById('filterUntil').value = ''; break;
        case 'type': deselectOption('filterType', value); break;
        case 'source': deselectOption('filterSource', value); break;
        case 'sévérité': deselectOption('filterSeverity', value); break;
        case 'recherche': document.getElementById('filterSearch').value = ''; break;
      }
      applyFilters();
    }

    function deselectOption(selectId, value) {
      const select = document.getElementById(selectId);
      Array.from(select.options).forEach(opt => { if (opt.value === value) opt.selected = false; });
    }

    function formatDate(iso) {
      const d = new Date(iso);
      return d.toLocaleString('fr-FR', { day: '2-digit', month: '2-digit', year: 'numeric', hour: '2-digit', minute: '2-digit', second: '2-digit' });
    }

    function escapeHtml(text) {
      const div = document.createElement('div');
      div.textContent = text;
      return div.innerHTML;
    }

    function openModal(rawIndex) {
      const event = rawEvents[rawIndex];
      if (!event) return;
      document.getElementById('modalTitle').textContent = \`Événement \${event.type} - \${event.severity.toUpperCase()}\`;
      document.getElementById('modalJson').innerHTML = syntaxHighlight(JSON.stringify(event, null, 2));
      document.getElementById('modal').classList.add('visible');
    }

    function closeModal() {
      document.getElementById('modal').classList.remove('visible');
    }

    function syntaxHighlight(json) {
      return json.replace(/("(\\\\u[a-zA-Z0-9]{4}|\\\\[^u]|[^\\\\"])*"(\s*:)?|\b(true|false|null)\b|-?\d+(?:\.\d*)?(?:[eE][+-]?\d+)?)/g, match => {
        let cls = 'json-number';
        if (/^"/.test(match)) {
          if (/:$/.test(match)) cls = 'json-key';
          else cls = 'json-string';
        } else if (/true|false/.test(match)) cls = 'json-boolean';
        else if (/null/.test(match)) cls = 'json-null';
        return '<span class="\${cls}">\${match}</span>';
      });
    }

    function exportFilteredHTML() {
      // Créer un nouveau HTML avec les événements filtrés
      const filteredJSON = JSON.stringify(filteredEvents);
      const html = document.documentElement.outerHTML
        .replace('{{.EventsJSON}}', filteredJSON)
        .replace('{{.FilterSummary}}', getFilterSummary())
        .replace('{{.EventCount}}', filteredEvents.length.toString())
        .replace('{{.ExportTime}}', new Date().toLocaleString('fr-FR'));
      
      const blob = new Blob([html], { type: 'text/html' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = 'blast_timeline_filtered_' + new Date().toISOString().slice(0,19).replace(/:/g, '-') + '.html';
      a.click();
      URL.revokeObjectURL(url);
    }

    function getFilterSummary() {
      const parts = [];
      const since = document.getElementById('filterSince').value;
      const until = document.getElementById('filterUntil').value;
      const types = Array.from(document.getElementById('filterType').selectedOptions).map(o => o.value);
      const sources = Array.from(document.getElementById('filterSource').selectedOptions).map(o => o.value);
      const severities = Array.from(document.getElementById('filterSeverity').selectedOptions).map(o => o.value);
      const search = document.getElementById('filterSearch').value;
      if (since) parts.push('since:' + since);
      if (until) parts.push('until:' + until);
      if (types.length) parts.push('types:' + types.join(','));
      if (sources.length) parts.push('sources:' + sources.join(','));
      if (severities.length) parts.push('severities:' + severities.join(','));
      if (search) parts.push('search:' + search);
      return parts.join(' | ') || 'aucun';
    }
  </script>
</body>
</html>
`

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

	tmpl, err := template.New("html").Parse(htmlTemplate)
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