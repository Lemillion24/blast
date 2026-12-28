// Package forensic fournit le stockage persistant des événements forensiques.
package forensic

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

// TestNewEventStore crée un EventStore en mémoire (fichier temporaire).
func TestNewEventStore(t *testing.T) {
	tmpDir := t.TempDir()
	dbPath := tmpDir + "/test.db"

	store, err := NewEventStore(dbPath)
	if err != nil {
		t.Fatalf("NewEventStore failed: %v", err)
	}
	defer func() { _ = store.Close() }()

	if store.db == nil {
		t.Fatal("EventStore.db is nil")
	}

	// Vérifier que la table existe
	var count int
	err = store.db.QueryRow("SELECT COUNT(*) FROM events").Scan(&count)
	if err != nil {
		t.Fatalf("table events not created: %v", err)
	}
}

// TestInsert insère et récupère un événement.
func TestInsert(t *testing.T) {
	tmpDir := t.TempDir()
	store, err := NewEventStore(tmpDir + "/test.db")
	if err != nil {
		t.Fatalf("NewEventStore: %v", err)
	}
	defer func() { _ = store.Close() }()

	ctx := context.Background()
	now := time.Now().UTC()

	e := Event{
		Timestamp: now,
		Type:      "ALERT",
		Source:    "monitor",
		Severity:  "high",
		Detail:    `{"msg": "test alert"}`,
		PID:       4242,
		CreatedAt: now,
	}

	if err := store.Insert(ctx, e); err != nil {
		t.Fatalf("Insert failed: %v", err)
	}

	// Vérifier l'insertion
	events, err := store.Query(ctx, QueryOptions{Limit: 10})
	if err != nil {
		t.Fatalf("Query failed: %v", err)
	}

	if len(events) != 1 {
		t.Fatalf("expected 1 event, got %d", len(events))
	}

	evt := events[0]
	if evt.Type != "ALERT" || evt.Source != "monitor" || evt.Severity != "high" {
		t.Errorf("event mismatch: %+v", evt)
	}
	if evt.Detail != `{"msg": "test alert"}` {
		t.Errorf("detail mismatch: %s", evt.Detail)
	}
	if evt.ID != 1 {
		t.Errorf("expected ID 1, got %d", evt.ID)
	}
	if evt.PID != 4242 {
		t.Errorf("expected PID 4242, got %d", evt.PID)
	}
}

// TestInsertAutoTimestamp vérifie que les timestamps sont auto-générés.
func TestInsertAutoTimestamp(t *testing.T) {
	tmpDir := t.TempDir()
	store, err := NewEventStore(tmpDir + "/test.db")
	if err != nil {
		t.Fatalf("NewEventStore: %v", err)
	}
	defer func() { _ = store.Close() }()

	ctx := context.Background()
	e := Event{
		Type:     "INFO",
		Source:   "test",
		Severity: "info",
		Detail:   "auto timestamp test",
	}

	if err := store.Insert(ctx, e); err != nil {
		t.Fatalf("Insert failed: %v", err)
	}

	events, err := store.Query(ctx, QueryOptions{Limit: 1})
	if err != nil {
		t.Fatalf("Query failed: %v", err)
	}

	if len(events) != 1 {
		t.Fatalf("expected 1 event")
	}

	evt := events[0]
	if evt.Timestamp.IsZero() {
		t.Error("Timestamp should be auto-set")
	}
	if evt.CreatedAt.IsZero() {
		t.Error("CreatedAt should be auto-set")
	}
	if evt.Timestamp.Sub(evt.CreatedAt).Abs() > time.Second {
		t.Errorf("Timestamp and CreatedAt should be close: ts=%v, created=%v", evt.Timestamp, evt.CreatedAt)
	}
}

// TestQueryFilters teste les filtres de Query.
func TestQueryFilters(t *testing.T) {
	tmpDir := t.TempDir()
	store, err := NewEventStore(tmpDir + "/test.db")
	if err != nil {
		t.Fatalf("NewEventStore: %v", err)
	}
	defer func() { _ = store.Close() }()

	ctx := context.Background()
	baseTime := time.Date(2024, 1, 15, 12, 0, 0, 0, time.UTC)

	events := []Event{
		{Timestamp: baseTime.Add(-2 * time.Hour), Type: "ALERT", Source: "monitor", Severity: "critical", Detail: "old alert", CreatedAt: baseTime},
		{Timestamp: baseTime.Add(-1 * time.Hour), Type: "SCAN", Source: "network", Severity: "high", Detail: "scan 1", CreatedAt: baseTime},
		{Timestamp: baseTime.Add(30 * time.Minute), Type: "ALERT", Source: "security", Severity: "medium", Detail: "alert 2", CreatedAt: baseTime},
		{Timestamp: baseTime.Add(1 * time.Hour), Type: "NET", Source: "network", Severity: "low", Detail: "net event", CreatedAt: baseTime},
		{Timestamp: baseTime.Add(2 * time.Hour), Type: "INFO", Source: "agent", Severity: "info", Detail: "info event", CreatedAt: baseTime},
	}

	for _, e := range events {
		if err := store.Insert(ctx, e); err != nil {
			t.Fatalf("Insert failed: %v", err)
		}
	}

	// Test Since filter
	since := baseTime.Add(-30 * time.Minute)
	res, err := store.Query(ctx, QueryOptions{Since: &since, Limit: 10})
	if err != nil {
		t.Fatalf("Query Since failed: %v", err)
	}
	if len(res) != 3 {
		t.Errorf("Since filter: expected 3 events, got %d", len(res))
	}

	// Test Until filter
	until := baseTime.Add(45 * time.Minute)
	res, err = store.Query(ctx, QueryOptions{Until: &until, Limit: 10})
	if err != nil {
		t.Fatalf("Query Until failed: %v", err)
	}
	if len(res) != 3 {
		t.Errorf("Until filter: expected 3 events, got %d", len(res))
	}

	// Test Type filter
	res, err = store.Query(ctx, QueryOptions{Types: []string{"ALERT"}, Limit: 10})
	if err != nil {
		t.Fatalf("Query Types failed: %v", err)
	}
	if len(res) != 2 {
		t.Errorf("Type filter: expected 2 ALERT events, got %d", len(res))
	}

	// Test Source filter
	res, err = store.Query(ctx, QueryOptions{Sources: []string{"network"}, Limit: 10})
	if err != nil {
		t.Fatalf("Query Sources failed: %v", err)
	}
	if len(res) != 2 {
		t.Errorf("Source filter: expected 2 network events, got %d", len(res))
	}

	// Test Severity filter
	res, err = store.Query(ctx, QueryOptions{Severities: []string{"critical", "high"}, Limit: 10})
	if err != nil {
		t.Fatalf("Query Severities failed: %v", err)
	}
	if len(res) != 2 {
		t.Errorf("Severity filter: expected 2 high/critical events, got %d", len(res))
	}

	// Test Limit
	res, err = store.Query(ctx, QueryOptions{Limit: 2})
	if err != nil {
		t.Fatalf("Query Limit failed: %v", err)
	}
	if len(res) != 2 {
		t.Errorf("Limit: expected 2 events, got %d", len(res))
	}

	// Test Offset (pagination)
	res1, err := store.Query(ctx, QueryOptions{Limit: 2, Offset: 0})
	if err != nil {
		t.Fatalf("Query Offset 0 failed: %v", err)
	}
	res2, err := store.Query(ctx, QueryOptions{Limit: 2, Offset: 2})
	if err != nil {
		t.Fatalf("Query Offset 2 failed: %v", err)
	}
	if len(res1) != 2 || len(res2) != 2 {
		t.Errorf("Pagination: expected 2+2 events, got %d+%d", len(res1), len(res2))
	}
	// Vérifier que les événements sont différents (ordonnés par ts DESC)
	if res1[0].ID == res2[0].ID {
		t.Error("Pagination returned same first event")
	}
}

// TestExportJSON exporte en JSON.
func TestExportJSON(t *testing.T) {
	tmpDir := t.TempDir()
	store, err := NewEventStore(tmpDir + "/test.db")
	if err != nil {
		t.Fatalf("NewEventStore: %v", err)
	}
	defer func() { _ = store.Close() }()

	ctx := context.Background()
	now := time.Now().UTC()

	events := []Event{
		{Timestamp: now, Type: "ALERT", Source: "monitor", Severity: "high", Detail: `{"msg": "alert 1"}`, CreatedAt: now},
		{Timestamp: now.Add(time.Hour), Type: "SCAN", Source: "network", Severity: "medium", Detail: "scan 1", CreatedAt: now},
	}

	for _, e := range events {
		if err := store.Insert(ctx, e); err != nil {
			t.Fatalf("Insert failed: %v", err)
		}
	}

	var buf strings.Builder
	if err := store.Export(ctx, &buf, "json", QueryOptions{Limit: 10}); err != nil {
		t.Fatalf("Export JSON failed: %v", err)
	}

	var exported []Event
	if err := json.Unmarshal([]byte(buf.String()), &exported); err != nil {
		t.Fatalf("Unmarshal JSON failed: %v", err)
	}

	if len(exported) != 2 {
		t.Errorf("Expected 2 exported events, got %d", len(exported))
	}
	if exported[0].Type != "SCAN" || exported[1].Type != "ALERT" {
		t.Errorf("Events should be ordered by ts DESC: got %s, %s", exported[0].Type, exported[1].Type)
	}
}

// TestExportCSV exporte en CSV.
func TestExportCSV(t *testing.T) {
	tmpDir := t.TempDir()
	store, err := NewEventStore(tmpDir + "/test.db")
	if err != nil {
		t.Fatalf("NewEventStore: %v", err)
	}
	defer func() { _ = store.Close() }()

	ctx := context.Background()
	now := time.Now().UTC()

	e := Event{Timestamp: now, Type: "ALERT", Source: "monitor", Severity: "high", Detail: `{"test": true}`, PID: 42, CreatedAt: now}
	if err := store.Insert(ctx, e); err != nil {
		t.Fatalf("Insert failed: %v", err)
	}

	var buf strings.Builder
	if err := store.Export(ctx, &buf, "csv", QueryOptions{Limit: 10}); err != nil {
		t.Fatalf("Export CSV failed: %v", err)
	}

	reader := csv.NewReader(strings.NewReader(buf.String()))
	records, err := reader.ReadAll()
	if err != nil {
		t.Fatalf("CSV read failed: %v", err)
	}

	// Header + 1 data row
	if len(records) != 2 {
		t.Errorf("Expected 2 rows (header + data), got %d", len(records))
	}

	header := records[0]
	expectedHeader := []string{"id", "timestamp", "type", "source", "severity", "detail", "pid", "created_at"}
	for i, h := range expectedHeader {
		if i >= len(header) || header[i] != h {
			t.Errorf("Header mismatch at %d: got %v, expected %v", i, header, expectedHeader)
			break
		}
	}

	data := records[1]
	if data[2] != "ALERT" || data[3] != "monitor" || data[4] != "high" {
		t.Errorf("Data row mismatch: %v", data)
	}
	if data[6] != "42" {
		t.Errorf("PID missing from CSV row: %v", data)
	}
}

// TestExportSTIX exporte au format STIX 2.1.
func TestExportSTIX_v2(t *testing.T) {
	tmpDir := t.TempDir()
	store, err := NewEventStore(tmpDir + "/test.db")
	if err != nil {
		t.Fatalf("NewEventStore: %v", err)
	}
	defer func() { _ = store.Close() }()

	ctx := context.Background()
	now := time.Now().UTC()

	e := Event{Timestamp: now, Type: "ALERT", Source: "monitor", Severity: "critical", Detail: `{"rule": "test"}`, CreatedAt: now}
	if err := store.Insert(ctx, e); err != nil {
		t.Fatalf("Insert failed: %v", err)
	}

	var buf strings.Builder
	if err := store.Export(ctx, &buf, "stix", QueryOptions{Limit: 10}); err != nil {
		t.Fatalf("Export STIX failed: %v", err)
	}

	var bundle map[string]any
	if err := json.Unmarshal([]byte(buf.String()), &bundle); err != nil {
		t.Fatalf("Unmarshal STIX failed: %v", err)
	}

	if bundle["type"] != "bundle" {
		t.Errorf("Expected bundle type, got %v", bundle["type"])
	}
	if bundle["spec_version"] != "2.1" {
		t.Errorf("Expected spec_version 2.1, got %v", bundle["spec_version"])
	}

	objects := bundle["objects"].([]any)
	if len(objects) != 1 {
		t.Errorf("Expected 1 object in bundle, got %d", len(objects))
	}

	obj := objects[0].(map[string]any)
	if obj["type"] != "observed-data" {
		t.Errorf("Expected observed-data type, got %v", obj["type"])
	}
	if obj["event_type"] != "ALERT" {
		t.Errorf("Expected event_type ALERT in custom object")
	}
}

// TestExportInvalidFormat teste l'export avec un format invalide.
func TestExportInvalidFormat(t *testing.T) {
	tmpDir := t.TempDir()
	store, err := NewEventStore(tmpDir + "/test.db")
	if err != nil {
		t.Fatalf("NewEventStore: %v", err)
	}
	defer func() { _ = store.Close() }()

	ctx := context.Background()
	var buf strings.Builder
	err = store.Export(ctx, &buf, "xml", QueryOptions{Limit: 10})
	if err == nil {
		t.Error("Expected error for invalid format")
	}
	if !strings.Contains(err.Error(), "unsupported export format") {
		t.Errorf("Expected unsupported format error, got: %v", err)
	}
}

// TestConcurrentInsert teste les insertions concurrentes (WAL mode).
func TestConcurrentInsert(t *testing.T) {
	tmpDir := t.TempDir()
	store, err := NewEventStore(tmpDir + "/test.db")
	if err != nil {
		t.Fatalf("NewEventStore: %v", err)
	}
	defer func() { _ = store.Close() }()

	ctx := context.Background()
	numGoroutines := 10
	eventsPerGoroutine := 50

	errCh := make(chan error, numGoroutines)

	for i := 0; i < numGoroutines; i++ {
		go func(id int) {
			for j := 0; j < eventsPerGoroutine; j++ {
				e := Event{
					Timestamp: time.Now().UTC(),
					Type:      "NET",
					Source:    "network",
					Severity:  "info",
					Detail:    fmt.Sprintf("event-%d-%d", id, j),
					CreatedAt: time.Now().UTC(),
				}
				if err := store.Insert(ctx, e); err != nil {
					errCh <- err
					return
				}
			}
			errCh <- nil
		}(i)
	}

	for i := 0; i < numGoroutines; i++ {
		if err := <-errCh; err != nil {
			t.Fatalf("Concurrent insert failed: %v", err)
		}
	}

	// Vérifier le total
	events, err := store.Query(ctx, QueryOptions{Limit: 1000})
	if err != nil {
		t.Fatalf("Query failed: %v", err)
	}
	expected := numGoroutines * eventsPerGoroutine
	if len(events) != expected {
		t.Errorf("Expected %d events, got %d", expected, len(events))
	}
}

// TestClose ferme la base de données.
func TestClose(t *testing.T) {
	tmpDir := t.TempDir()
	store, err := NewEventStore(tmpDir + "/test.db")
	if err != nil {
		t.Fatalf("NewEventStore: %v", err)
	}

	if err := store.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}

	// Double close devrait être sûr
	if err := store.Close(); err != nil {
		t.Errorf("Double close failed: %v", err)
	}
}

// TestQueryEmptyDB teste Query sur une DB vide.
func TestQueryEmptyDB(t *testing.T) {
	tmpDir := t.TempDir()
	store, err := NewEventStore(tmpDir + "/test.db")
	if err != nil {
		t.Fatalf("NewEventStore: %v", err)
	}
	defer func() { _ = store.Close() }()

	ctx := context.Background()
	events, err := store.Query(ctx, QueryOptions{Limit: 10})
	if err != nil {
		t.Fatalf("Query failed: %v", err)
	}
	if len(events) != 0 {
		t.Errorf("Expected 0 events, got %d", len(events))
	}
}

// TestWALMode vérifie que le mode WAL est activé.
func TestWALMode(t *testing.T) {
	tmpDir := t.TempDir()
	store, err := NewEventStore(tmpDir + "/test.db")
	if err != nil {
		t.Fatalf("NewEventStore: %v", err)
	}
	defer func() { _ = store.Close() }()

	var journalMode string
	err = store.db.QueryRow("PRAGMA journal_mode").Scan(&journalMode)
	if err != nil {
		t.Fatalf("PRAGMA journal_mode failed: %v", err)
	}
	if journalMode != "wal" {
		t.Errorf("Expected WAL mode, got %s", journalMode)
	}
}

// TestInsertWithContextCancellation teste l'annulation via context.
func TestInsertWithContextCancellation(t *testing.T) {
	tmpDir := t.TempDir()
	store, err := NewEventStore(tmpDir + "/test.db")
	if err != nil {
		t.Fatalf("NewEventStore: %v", err)
	}
	defer func() { _ = store.Close() }()

	ctx, cancel := context.WithCancel(context.Background())
	cancel() // Annuler immédiatement

	e := Event{
		Timestamp: time.Now().UTC(),
		Type:      "ALERT",
		Source:    "monitor",
		Severity:  "high",
		Detail:    "test",
		CreatedAt: time.Now().UTC(),
	}

	err = store.Insert(ctx, e)
	if err == nil {
		t.Error("Expected context cancellation error")
	}
	if !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("Expected context error, got: %v", err)
	}
}

// TestExportToFile teste l'export vers un fichier.
func TestExportToFile(t *testing.T) {
	tmpDir := t.TempDir()
	store, err := NewEventStore(tmpDir + "/test.db")
	if err != nil {
		t.Fatalf("NewEventStore: %v", err)
	}
	defer func() { _ = store.Close() }()

	ctx := context.Background()
	now := time.Now().UTC()

	events := []Event{
		{Timestamp: now, Type: "ALERT", Source: "monitor", Severity: "high", Detail: "alert 1", CreatedAt: now},
		{Timestamp: now.Add(time.Hour), Type: "SCAN", Source: "network", Severity: "medium", Detail: "scan 1", CreatedAt: now},
	}
	for _, e := range events {
		if err := store.Insert(ctx, e); err != nil {
			t.Fatalf("Insert failed: %v", err)
		}
	}

	// Export JSON vers fichier
	jsonPath := tmpDir + "/export.json"
	f, err := os.Create(jsonPath)
	if err != nil {
		t.Fatalf("Create file: %v", err)
	}
	if err := store.Export(ctx, f, "json", QueryOptions{Limit: 10}); err != nil {
		_ = f.Close()
		t.Fatalf("Export to file failed: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("Close export file: %v", err)
	}

	// Vérifier le fichier
	data, err := os.ReadFile(jsonPath)
	if err != nil {
		t.Fatalf("Read file: %v", err)
	}
	var exported []Event
	if err := json.Unmarshal(data, &exported); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	if len(exported) != 2 {
		t.Errorf("Expected 2 events in file, got %d", len(exported))
	}

	// Export CSV vers fichier
	csvPath := tmpDir + "/export.csv"
	f, err = os.Create(csvPath)
	if err != nil {
		t.Fatalf("Create CSV file: %v", err)
	}
	if err := store.Export(ctx, f, "csv", QueryOptions{Limit: 10}); err != nil {
		_ = f.Close()
		t.Fatalf("Export CSV to file failed: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("Close export file: %v", err)
	}

	data, err = os.ReadFile(csvPath)
	if err != nil {
		t.Fatalf("Read CSV file: %v", err)
	}
	if !strings.Contains(string(data), "ALERT") || !strings.Contains(string(data), "SCAN") {
		t.Errorf("CSV missing expected events: %s", string(data))
	}
}

// TestMultipleTypes teste l'insertion de tous les types d'événements valides.
func TestMultipleTypes(t *testing.T) {
	tmpDir := t.TempDir()
	store, err := NewEventStore(tmpDir + "/test.db")
	if err != nil {
		t.Fatalf("NewEventStore: %v", err)
	}
	defer func() { _ = store.Close() }()

	ctx := context.Background()
	types := []string{"ALERT", "SCAN", "NET", "INFO"}
	sources := []string{"monitor", "network", "security", "agent"}
	severities := []string{"critical", "high", "medium", "low", "info"}

	for i, typ := range types {
		e := Event{
			Timestamp: time.Now().UTC(),
			Type:      typ,
			Source:    sources[i%len(sources)],
			Severity:  severities[i%len(severities)],
			Detail:    fmt.Sprintf("detail %d", i),
			CreatedAt: time.Now().UTC(),
		}
		if err := store.Insert(ctx, e); err != nil {
			t.Fatalf("Insert %s failed: %v", typ, err)
		}
	}

	// Vérifier tous les types
	for _, typ := range types {
		res, err := store.Query(ctx, QueryOptions{Types: []string{typ}, Limit: 10})
		if err != nil {
			t.Fatalf("Query %s failed: %v", typ, err)
		}
		if len(res) != 1 {
			t.Errorf("Type %s: expected 1 event, got %d", typ, len(res))
		}
	}
}

// TestQueryOrdering vérifie l'ordre DESC par timestamp.
func TestQueryOrdering(t *testing.T) {
	tmpDir := t.TempDir()
	store, err := NewEventStore(tmpDir + "/test.db")
	if err != nil {
		t.Fatalf("NewEventStore: %v", err)
	}
	defer func() { _ = store.Close() }()

	ctx := context.Background()
	base := time.Date(2024, 1, 1, 12, 0, 0, 0, time.UTC)

	// Insérer dans le désordre
	events := []Event{
		{Timestamp: base.Add(3 * time.Hour), Type: "INFO", Source: "a", Severity: "info", Detail: "3", CreatedAt: base},
		{Timestamp: base.Add(1 * time.Hour), Type: "INFO", Source: "a", Severity: "info", Detail: "1", CreatedAt: base},
		{Timestamp: base.Add(2 * time.Hour), Type: "INFO", Source: "a", Severity: "info", Detail: "2", CreatedAt: base},
	}

	for _, e := range events {
		if err := store.Insert(ctx, e); err != nil {
			t.Fatalf("Insert failed: %v", err)
		}
	}

	res, err := store.Query(ctx, QueryOptions{Limit: 10})
	if err != nil {
		t.Fatalf("Query failed: %v", err)
	}

	if len(res) != 3 {
		t.Fatalf("Expected 3 events, got %d", len(res))
	}

	// Doit être ordonné DESC par timestamp
	if res[0].Detail != "3" || res[1].Detail != "2" || res[2].Detail != "1" {
		t.Errorf("Events not ordered by ts DESC: %v %v %v", res[0].Detail, res[1].Detail, res[2].Detail)
	}
}

// TestEventSeverityValues teste les valeurs de sévérité valides.
func TestEventSeverityValues(t *testing.T) {
	tmpDir := t.TempDir()
	store, err := NewEventStore(tmpDir + "/test.db")
	if err != nil {
		t.Fatalf("NewEventStore: %v", err)
	}
	defer func() { _ = store.Close() }()

	ctx := context.Background()
	severities := []string{"critical", "high", "medium", "low", "info"}

	for i, sev := range severities {
		e := Event{
			Timestamp: time.Now().UTC(),
			Type:      "INFO",
			Source:    "test",
			Severity:  sev,
			Detail:    fmt.Sprintf("sev %d", i),
			CreatedAt: time.Now().UTC(),
		}
		if err := store.Insert(ctx, e); err != nil {
			t.Fatalf("Insert %s failed: %v", sev, err)
		}
	}

	for _, sev := range severities {
		res, err := store.Query(ctx, QueryOptions{Severities: []string{sev}, Limit: 10})
		if err != nil {
			t.Fatalf("Query %s failed: %v", sev, err)
		}
		if len(res) != 1 {
			t.Errorf("Severity %s: expected 1 event, got %d", sev, len(res))
		}
	}
}

// TestEventTypeValues teste les valeurs de type valides.
func TestEventTypeValues(t *testing.T) {
	tmpDir := t.TempDir()
	store, err := NewEventStore(tmpDir + "/test.db")
	if err != nil {
		t.Fatalf("NewEventStore: %v", err)
	}
	defer func() { _ = store.Close() }()

	ctx := context.Background()
	types := []string{"ALERT", "SCAN", "NET", "INFO"}

	for i, typ := range types {
		e := Event{
			Timestamp: time.Now().UTC(),
			Type:      typ,
			Source:    "test",
			Severity:  "info",
			Detail:    fmt.Sprintf("type %d", i),
			CreatedAt: time.Now().UTC(),
		}
		if err := store.Insert(ctx, e); err != nil {
			t.Fatalf("Insert %s failed: %v", typ, err)
		}
	}

	for _, typ := range types {
		res, err := store.Query(ctx, QueryOptions{Types: []string{typ}, Limit: 10})
		if err != nil {
			t.Fatalf("Query %s failed: %v", typ, err)
		}
		if len(res) != 1 {
			t.Errorf("Type %s: expected 1 event, got %d", typ, len(res))
		}
	}
}

// TestEventSourceValues teste les valeurs de source valides.
func TestEventSourceValues(t *testing.T) {
	tmpDir := t.TempDir()
	store, err := NewEventStore(tmpDir + "/test.db")
	if err != nil {
		t.Fatalf("NewEventStore: %v", err)
	}
	defer func() { _ = store.Close() }()

	ctx := context.Background()
	sources := []string{"monitor", "network", "security", "agent"}

	for i, src := range sources {
		e := Event{
			Timestamp: time.Now().UTC(),
			Type:      "INFO",
			Source:    src,
			Severity:  "info",
			Detail:    fmt.Sprintf("source %d", i),
			CreatedAt: time.Now().UTC(),
		}
		if err := store.Insert(ctx, e); err != nil {
			t.Fatalf("Insert %s failed: %v", src, err)
		}
	}

	for _, src := range sources {
		res, err := store.Query(ctx, QueryOptions{Sources: []string{src}, Limit: 10})
		if err != nil {
			t.Fatalf("Query %s failed: %v", src, err)
		}
		if len(res) != 1 {
			t.Errorf("Source %s: expected 1 event, got %d", src, len(res))
		}
	}
}

// TestLargeDetail teste l'insertion de détails volumineux.
func TestLargeDetail(t *testing.T) {
	tmpDir := t.TempDir()
	store, err := NewEventStore(tmpDir + "/test.db")
	if err != nil {
		t.Fatalf("NewEventStore: %v", err)
	}
	defer func() { _ = store.Close() }()

	ctx := context.Background()
	largeDetail := strings.Repeat("x", 100000) // 100KB

	e := Event{
		Timestamp: time.Now().UTC(),
		Type:      "ALERT",
		Source:    "monitor",
		Severity:  "high",
		Detail:    largeDetail,
		CreatedAt: time.Now().UTC(),
	}

	if err := store.Insert(ctx, e); err != nil {
		t.Fatalf("Insert large detail failed: %v", err)
	}

	res, err := store.Query(ctx, QueryOptions{Limit: 1})
	if err != nil {
		t.Fatalf("Query failed: %v", err)
	}

	if len(res) != 1 || res[0].Detail != largeDetail {
		t.Error("Large detail not preserved correctly")
	}
}

// TestComplexQueryFilter teste les filtres combinés.
func TestComplexQueryFilter(t *testing.T) {
	tmpDir := t.TempDir()
	store, err := NewEventStore(tmpDir + "/test.db")
	if err != nil {
		t.Fatalf("NewEventStore: %v", err)
	}
	defer func() { _ = store.Close() }()

	ctx := context.Background()
	base := time.Date(2024, 6, 15, 12, 0, 0, 0, time.UTC)

	testEvents := []Event{
		{Timestamp: base.Add(-1 * time.Hour), Type: "ALERT", Source: "monitor", Severity: "critical", Detail: "1", CreatedAt: base},
		{Timestamp: base.Add(-30 * time.Minute), Type: "ALERT", Source: "security", Severity: "high", Detail: "2", CreatedAt: base},
		{Timestamp: base, Type: "SCAN", Source: "network", Severity: "medium", Detail: "3", CreatedAt: base},
		{Timestamp: base.Add(30 * time.Minute), Type: "NET", Source: "network", Severity: "low", Detail: "4", CreatedAt: base},
		{Timestamp: base.Add(1 * time.Hour), Type: "INFO", Source: "agent", Severity: "info", Detail: "5", CreatedAt: base},
	}

	for _, e := range testEvents {
		if err := store.Insert(ctx, e); err != nil {
			t.Fatalf("Insert failed: %v", err)
		}
	}

	// Filtre combiné : Since + Types + Severities
	since := base.Add(-45 * time.Minute)
	res, err := store.Query(ctx, QueryOptions{
		Since:      &since,
		Types:      []string{"ALERT", "SCAN"},
		Severities: []string{"critical", "high", "medium"},
		Limit:      10,
	})
	if err != nil {
		t.Fatalf("Complex query failed: %v", err)
	}

	// Devrait retourner : ALERT high (base-30m), SCAN medium (base)
	// ALERT critical (base-1h) est EXCLU (avant since = base - 45 min)
	if len(res) != 2 {
		t.Errorf("Complex filter: expected 2 events, got %d", len(res))
		for _, e := range res {
			t.Logf("  %s %s %s", e.Type, e.Severity, e.Timestamp.Format(time.RFC3339))
		}
	}
}

// TestStoreIntegration teste l'intégration complète.
func TestStoreIntegration(t *testing.T) {
	tmpDir := t.TempDir()
	dbPath := tmpDir + "/integration.db"

	// Premier store : insérer des événements
	store1, err := NewEventStore(dbPath)
	if err != nil {
		t.Fatalf("NewEventStore 1: %v", err)
	}

	ctx := context.Background()
	now := time.Now().UTC()

	events := []Event{
		{Timestamp: now, Type: "ALERT", Source: "monitor", Severity: "critical", Detail: `{"rule": "test"}`, CreatedAt: now},
		{Timestamp: now.Add(time.Hour), Type: "SCAN", Source: "network", Severity: "high", Detail: "scan complete", CreatedAt: now},
	}

	for _, e := range events {
		if err := store1.Insert(ctx, e); err != nil {
			t.Fatalf("Insert: %v", err)
		}
	}

	if err := store1.Close(); err != nil {
		t.Fatalf("Close 1: %v", err)
	}

	// Deuxième store : rouvrir la même DB et vérifier la persistance
	store2, err := NewEventStore(dbPath)
	if err != nil {
		t.Fatalf("NewEventStore 2: %v", err)
	}
	defer func() { _ = store2.Close() }()

	res, err := store2.Query(ctx, QueryOptions{Limit: 10})
	if err != nil {
		t.Fatalf("Query after reopen: %v", err)
	}

	if len(res) != 2 {
		t.Fatalf("Expected 2 persisted events, got %d", len(res))
	}

	// Export depuis le deuxième store
	var buf strings.Builder
	if err := store2.Export(ctx, &buf, "json", QueryOptions{Limit: 10}); err != nil {
		t.Fatalf("Export after reopen: %v", err)
	}

	var exported []Event
	if err := json.Unmarshal([]byte(buf.String()), &exported); err != nil {
		t.Fatalf("Unmarshal export: %v", err)
	}

	if len(exported) != 2 {
		t.Errorf("Export has %d events, expected 2", len(exported))
	}
}
