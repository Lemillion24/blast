// Package forensic fournit le stockage persistant des événements forensiques.
package forensic

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestExportHTML exporte au format HTML interactif.
func TestExportHTML(t *testing.T) {
	tmpDir := t.TempDir()
	store, err := NewEventStore(tmpDir + "/test.db")
	if err != nil {
		t.Fatalf("NewEventStore: %v", err)
	}
	defer func() { _ = store.Close() }()

	ctx := context.Background()
	now := time.Now().UTC()

	events := []Event{
		{Timestamp: now, Type: "ALERT", Source: "monitor", Severity: "critical", Detail: `{"rule": "test"}`, CreatedAt: now},
		{Timestamp: now.Add(time.Hour), Type: "SCAN", Source: "network", Severity: "medium", Detail: "scan 1", CreatedAt: now},
		{Timestamp: now.Add(2 * time.Hour), Type: "NET", Source: "network", Severity: "low", Detail: "net event", CreatedAt: now},
	}

	for _, e := range events {
		if err := store.Insert(ctx, e); err != nil {
			t.Fatalf("Insert failed: %v", err)
		}
	}

	// Exporter vers un fichier
	htmlPath := tmpDir + "/export.html"
	f, err := os.Create(htmlPath)
	if err != nil {
		t.Fatalf("Create file: %v", err)
	}
	if err := store.ExportHTML(ctx, f, QueryOptions{Limit: 10}); err != nil {
		_ = f.Close()
		t.Fatalf("Export HTML failed: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("Close export file: %v", err)
	}

	// Vérifier le fichier
	data, err := os.ReadFile(htmlPath)
	if err != nil {
		t.Fatalf("Read file: %v", err)
	}

	html := string(data)

	// Vérifier la structure HTML de base
	if !strings.Contains(html, "<!DOCTYPE html>") {
		t.Error("Missing DOCTYPE")
	}
	if !strings.Contains(html, "<html") {
		t.Error("Missing html tag")
	}
	if !strings.Contains(html, "BLAST Forensic Timeline") {
		t.Error("Missing title")
	}
	if !strings.Contains(html, "Content-Security-Policy") {
		t.Error("Missing restrictive CSP")
	}
	if strings.Contains(html, "https://cdn.") {
		t.Error("Forensic export must not load third-party scripts")
	}

	// Vérifier que EventsJSON est injecté
	if !strings.Contains(html, "rawEvents") {
		t.Error("Missing rawEvents JavaScript variable")
	}
	if !strings.Contains(html, "ALERT") || !strings.Contains(html, "SCAN") || !strings.Contains(html, "NET") {
		t.Error("Missing event types in HTML")
	}

	// Vérifier que les 3 événements sont présents dans le JSON injecté
	if !strings.Contains(html, `"type":"ALERT"`) {
		t.Error("Missing ALERT event in JSON")
	}

	// Vérifier les métadonnées
	if !strings.Contains(html, "Exporté le") {
		t.Error("Missing export time")
	}
	if !strings.Contains(html, "3 événement") {
		t.Error("Missing event count")
	}

	// Vérifier que le fichier est un HTML valide (ouvrable dans un navigateur)
	if !strings.HasPrefix(strings.TrimSpace(html), "<!DOCTYPE html>") {
		t.Error("HTML doesn't start with DOCTYPE")
	}
}

func TestExportHTMLTreatsEventsAsUntrustedText(t *testing.T) {
	store, err := NewEventStore(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	malicious := `</script><img src=x onerror=alert(1)>`
	if err := store.Insert(context.Background(), Event{
		Timestamp: time.Now(), Type: malicious, Source: malicious,
		Severity: malicious, Detail: malicious,
	}); err != nil {
		t.Fatal(err)
	}
	var output strings.Builder
	if err := store.ExportHTML(context.Background(), &output, QueryOptions{Limit: 10}); err != nil {
		t.Fatal(err)
	}
	html := output.String()
	if strings.Contains(html, malicious) {
		t.Fatal("untrusted event was embedded as executable markup")
	}
	if !strings.Contains(html, `\u003c/script\u003e`) {
		t.Fatal("expected JSON HTML escaping is missing")
	}
	if !strings.Contains(html, "detail.textContent") {
		t.Fatal("event table does not use textContent")
	}
}

// TestExportHTMLScriptBreakout vérifie que les données ne peuvent pas fermer
// le bloc <script> ni ouvrir un commentaire HTML, quelle que soit la casse.
func TestExportHTMLScriptBreakout(t *testing.T) {
	store, err := NewEventStore(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()

	payloads := []string{
		`</script><script>alert(1)</script>`,
		`</SCRIPT><script>alert(1)</SCRIPT>`,
		`<!-- comment malveillant -->`,
		`-->`,
		"ligne séparateur \u2028 ligne2 \u2029 fin",
		`]]><img src=x onerror=alert(2)>`,
	}
	for i, p := range payloads {
		if err := store.Insert(context.Background(), Event{
			Timestamp: time.Now(), Type: "ALERT", Source: "attacker",
			Severity: "high", Detail: p, CreatedAt: time.Now(),
			PID: i + 1,
		}); err != nil {
			t.Fatal(err)
		}
	}

	var output strings.Builder
	if err := store.ExportHTML(context.Background(), &output, QueryOptions{Limit: 10}); err != nil {
		t.Fatal(err)
	}
	html := output.String()

	// Le template contient exactement 2 balises de fermeture </script>.
	// Aucune donnée injectée ne doit en ajouter une.
	if got := strings.Count(html, "</script>"); got != 2 {
		t.Fatalf("data closed a script block: found %d </script>, want 2", got)
	}
	if strings.Contains(strings.ToLower(html), "<!--") {
		t.Fatal("data opened an HTML comment")
	}
	// L'échappement HTML de json.Marshal doit être présent.
	if !strings.Contains(html, `\u003c`) {
		t.Fatal("expected \\u003c escaping of '<'")
	}
	if !strings.Contains(html, `\u2028`) && !strings.Contains(html, `\u2029`) {
		t.Fatal("expected U+2028/U+2029 escaping")
	}
}

// TestExportHTMLWithFilters exporte HTML avec filtres appliqués.
func TestExportHTMLWithFilters(t *testing.T) {
	tmpDir := t.TempDir()
	store, err := NewEventStore(tmpDir + "/test.db")
	if err != nil {
		t.Fatalf("NewEventStore: %v", err)
	}
	defer func() { _ = store.Close() }()

	ctx := context.Background()
	base := time.Date(2024, 6, 15, 12, 0, 0, 0, time.UTC)

	events := []Event{
		{Timestamp: base.Add(-2 * time.Hour), Type: "ALERT", Source: "monitor", Severity: "critical", Detail: "old alert", CreatedAt: base},
		{Timestamp: base.Add(-1 * time.Hour), Type: "SCAN", Source: "network", Severity: "high", Detail: "scan 1", CreatedAt: base},
		{Timestamp: base.Add(30 * time.Minute), Type: "ALERT", Source: "security", Severity: "medium", Detail: "alert 2", CreatedAt: base},
	}

	for _, e := range events {
		if err := store.Insert(ctx, e); err != nil {
			t.Fatalf("Insert failed: %v", err)
		}
	}

	// Export avec filtre Since
	since := base.Add(-30 * time.Minute)
	var buf strings.Builder
	if err := store.ExportHTML(ctx, &buf, QueryOptions{Since: &since, Limit: 10}); err != nil {
		t.Fatalf("Export HTML with filter failed: %v", err)
	}

	html := buf.String()

	// Vérifier que le résumé des filtres est présent
	if !strings.Contains(html, "FilterSummary") && !strings.Contains(html, "since:") {
		t.Error("Filter summary not found in HTML")
	}

	// Le JSON injecté ne devrait contenir que les événements filtrés
	if strings.Contains(html, "old alert") {
		t.Error("Filtered event should not appear in export")
	}
	if !strings.Contains(html, "alert 2") {
		t.Error("Filtered event should appear in export")
	}
}

// TestExportSTIX exporte au format STIX 2.1 bundle valide.
func TestExportSTIX(t *testing.T) {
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

	// Vérifier la structure du bundle STIX 2.1
	if bundle["type"] != "bundle" {
		t.Errorf("Expected bundle type, got %v", bundle["type"])
	}
	if bundle["spec_version"] != "2.1" {
		t.Errorf("Expected spec_version 2.1, got %v", bundle["spec_version"])
	}

	// Vérifier l'ID du bundle (format bundle--uuid)
	bundleID := bundle["id"].(string)
	if !strings.HasPrefix(bundleID, "bundle--") {
		t.Errorf("Bundle ID must start with 'bundle--', got %s", bundleID)
	}
	if !isValidUUID(bundleID[8:]) {
		t.Errorf("Bundle ID must have valid UUID after prefix, got %s", bundleID)
	}

	objects := bundle["objects"].([]any)
	if len(objects) != 1 {
		t.Errorf("Expected 1 object in bundle, got %d", len(objects))
	}

	obj := objects[0].(map[string]any)

	// Vérifier le type observed-data
	if obj["type"] != "observed-data" {
		t.Errorf("Expected observed-data type, got %v", obj["type"])
	}

	// Vérifier spec_version sur l'objet
	if obj["spec_version"] != "2.1" {
		t.Errorf("Expected object spec_version 2.1, got %v", obj["spec_version"])
	}

	// Vérifier l'ID de l'objet (format observed-data--uuid)
	objID := obj["id"].(string)
	if !strings.HasPrefix(objID, "observed-data--") {
		t.Errorf("Object ID must start with 'observed-data--', got %s", objID)
	}
	if !isValidUUID(objID[15:]) {
		t.Errorf("Object ID must have valid UUID after prefix, got %s", objID)
	}

	// Vérifier les champs obligatoires STIX 2.1 observed-data
	requiredFields := []string{"created", "modified", "first_observed", "last_observed", "number_observed"}
	for _, field := range requiredFields {
		if obj[field] == nil {
			t.Errorf("Missing required field: %s", field)
		}
	}

	// Vérifier number_observed = 1
	if obj["number_observed"] != float64(1) {
		t.Errorf("Expected number_observed=1, got %v", obj["number_observed"])
	}

	// Vérifier les champs custom (extensions STIX)
	if obj["event_type"] != "ALERT" {
		t.Errorf("Expected event_type ALERT, got %v", obj["event_type"])
	}
	if obj["source"] != "monitor" {
		t.Errorf("Expected source monitor, got %v", obj["source"])
	}
	if obj["severity"] != "critical" {
		t.Errorf("Expected severity critical, got %v", obj["severity"])
	}
	if obj["detail"] != `{"rule": "test"}` {
		t.Errorf("Expected detail preserved, got %v", obj["detail"])
	}

	// Vérifier les timestamps sont au format RFC3339
	for _, field := range []string{"created", "modified", "first_observed", "last_observed"} {
		val := obj[field].(string)
		if _, err := time.Parse(time.RFC3339, val); err != nil {
			t.Errorf("Field %s is not valid RFC3339: %v", field, err)
		}
	}
}

// TestExportSTIXMultipleEvents teste l'export STIX avec plusieurs événements.
func TestExportSTIXMultipleEvents(t *testing.T) {
	tmpDir := t.TempDir()
	store, err := NewEventStore(tmpDir + "/test.db")
	if err != nil {
		t.Fatalf("NewEventStore: %v", err)
	}
	defer func() { _ = store.Close() }()

	ctx := context.Background()
	now := time.Now().UTC()

	events := []Event{
		{Timestamp: now, Type: "ALERT", Source: "monitor", Severity: "critical", Detail: "alert 1", CreatedAt: now},
		{Timestamp: now.Add(time.Hour), Type: "SCAN", Source: "network", Severity: "medium", Detail: "scan 1", CreatedAt: now},
		{Timestamp: now.Add(2 * time.Hour), Type: "NET", Source: "network", Severity: "low", Detail: "net 1", CreatedAt: now},
	}

	for _, e := range events {
		if err := store.Insert(ctx, e); err != nil {
			t.Fatalf("Insert failed: %v", err)
		}
	}

	var buf strings.Builder
	if err := store.Export(ctx, &buf, "stix", QueryOptions{Limit: 10}); err != nil {
		t.Fatalf("Export STIX failed: %v", err)
	}

	var bundle map[string]any
	if err := json.Unmarshal([]byte(buf.String()), &bundle); err != nil {
		t.Fatalf("Unmarshal STIX failed: %v", err)
	}

	objects := bundle["objects"].([]any)
	if len(objects) != 3 {
		t.Errorf("Expected 3 objects in bundle, got %d", len(objects))
	}

	// Vérifier que chaque objet a un UUID unique
	seenUUIDs := make(map[string]bool)
	for _, o := range objects {
		obj := o.(map[string]any)
		id := obj["id"].(string)
		if seenUUIDs[id] {
			t.Errorf("Duplicate UUID found: %s", id)
		}
		seenUUIDs[id] = true

		// Vérifier les champs custom par type
		switch obj["event_type"] {
		case "ALERT":
			if obj["source"] != "monitor" || obj["severity"] != "critical" {
				t.Errorf("ALERT object custom fields mismatch: %v", obj)
			}
		case "SCAN":
			if obj["source"] != "network" || obj["severity"] != "medium" {
				t.Errorf("SCAN object custom fields mismatch: %v", obj)
			}
		case "NET":
			if obj["source"] != "network" || obj["severity"] != "low" {
				t.Errorf("NET object custom fields mismatch: %v", obj)
			}
		}
	}
}

// TestExportSTIXToFile teste l'export STIX vers un fichier.
func TestExportSTIXToFile(t *testing.T) {
	tmpDir := t.TempDir()
	store, err := NewEventStore(tmpDir + "/test.db")
	if err != nil {
		t.Fatalf("NewEventStore: %v", err)
	}
	defer func() { _ = store.Close() }()

	ctx := context.Background()
	now := time.Now().UTC()

	e := Event{Timestamp: now, Type: "ALERT", Source: "monitor", Severity: "high", Detail: "test", CreatedAt: now}
	if err := store.Insert(ctx, e); err != nil {
		t.Fatalf("Insert failed: %v", err)
	}

	// Export vers fichier
	stixPath := tmpDir + "/export.stix.json"
	f, err := os.Create(stixPath)
	if err != nil {
		t.Fatalf("Create file: %v", err)
	}
	if err := store.Export(ctx, f, "stix", QueryOptions{Limit: 10}); err != nil {
		_ = f.Close()
		t.Fatalf("Export to file failed: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("Close export file: %v", err)
	}

	// Vérifier le fichier
	data, err := os.ReadFile(stixPath)
	if err != nil {
		t.Fatalf("Read file: %v", err)
	}

	var bundle map[string]any
	if err := json.Unmarshal(data, &bundle); err != nil {
		t.Fatalf("Unmarshal file: %v", err)
	}

	if bundle["type"] != "bundle" || bundle["spec_version"] != "2.1" {
		t.Errorf("Invalid bundle structure in file")
	}
}

// TestExportHTMLToFile teste l'export HTML vers un fichier.
func TestExportHTMLToFile(t *testing.T) {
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

	// Export HTML vers fichier
	htmlPath := tmpDir + "/export.html"
	f, err := os.Create(htmlPath)
	if err != nil {
		t.Fatalf("Create file: %v", err)
	}
	if err := store.ExportHTML(ctx, f, QueryOptions{Limit: 10}); err != nil {
		_ = f.Close()
		t.Fatalf("Export HTML to file failed: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("Close export file: %v", err)
	}

	// Vérifier le fichier
	data, err := os.ReadFile(htmlPath)
	if err != nil {
		t.Fatalf("Read file: %v", err)
	}

	html := string(data)
	if !strings.Contains(html, "<!DOCTYPE html>") {
		t.Error("HTML file missing DOCTYPE")
	}
	if !strings.Contains(html, "BLAST Forensic Timeline") {
		t.Error("HTML file missing title")
	}
	if !strings.Contains(html, "renderChart") {
		t.Error("HTML file missing chart renderer")
	}
}

// TestSTIXBundleValidation valide la structure complète d'un bundle STIX 2.1.
func TestSTIXBundleValidation(t *testing.T) {
	tmpDir := t.TempDir()
	store, err := NewEventStore(tmpDir + "/test.db")
	if err != nil {
		t.Fatalf("NewEventStore: %v", err)
	}
	defer func() { _ = store.Close() }()

	ctx := context.Background()
	now := time.Now().UTC()

	// Insérer des événements de différents types
	events := []Event{
		{Timestamp: now, Type: "ALERT", Source: "monitor", Severity: "critical", Detail: `{"rule": "brute_force"}`, CreatedAt: now},
		{Timestamp: now.Add(time.Hour), Type: "SCAN", Source: "network", Severity: "high", Detail: "port scan detected", CreatedAt: now},
		{Timestamp: now.Add(2 * time.Hour), Type: "INFO", Source: "agent", Severity: "info", Detail: "heartbeat", CreatedAt: now},
	}

	for _, e := range events {
		if err := store.Insert(ctx, e); err != nil {
			t.Fatalf("Insert failed: %v", err)
		}
	}

	var buf strings.Builder
	if err := store.Export(ctx, &buf, "stix", QueryOptions{Limit: 10}); err != nil {
		t.Fatalf("Export STIX failed: %v", err)
	}

	var bundle map[string]any
	if err := json.Unmarshal([]byte(buf.String()), &bundle); err != nil {
		t.Fatalf("Unmarshal failed: %v", err)
	}

	// Validation complète STIX 2.1 bundle
	validateSTIXBundle(t, bundle)
}

// validateSTIXBundle valide la conformité STIX 2.1 d'un bundle.
func validateSTIXBundle(t *testing.T, bundle map[string]any) {
	t.Helper()

	// Bundle level
	if bundle["type"] != "bundle" {
		t.Errorf("Bundle type must be 'bundle', got %v", bundle["type"])
	}
	if bundle["spec_version"] != "2.1" {
		t.Errorf("Bundle spec_version must be '2.1', got %v", bundle["spec_version"])
	}

	bundleID := bundle["id"].(string)
	if !strings.HasPrefix(bundleID, "bundle--") {
		t.Errorf("Bundle ID must start with 'bundle--', got %s", bundleID)
	}
	if !isValidUUID(bundleID[8:]) {
		t.Errorf("Bundle ID UUID part invalid: %s", bundleID[8:])
	}

	objects := bundle["objects"].([]any)
	if len(objects) == 0 {
		t.Error("Bundle must contain at least one object")
	}

	seenIDs := make(map[string]bool)
	for i, o := range objects {
		obj := o.(map[string]any)

		// observed-data type
		if obj["type"] != "observed-data" {
			t.Errorf("Object %d: type must be 'observed-data', got %v", i, obj["type"])
		}

		// Object spec_version
		if obj["spec_version"] != "2.1" {
			t.Errorf("Object %d: spec_version must be '2.1'", i)
		}

		// Object ID
		objID := obj["id"].(string)
		if !strings.HasPrefix(objID, "observed-data--") {
			t.Errorf("Object %d: ID must start with 'observed-data--', got %s", i, objID)
		}
		if !isValidUUID(objID[15:]) {
			t.Errorf("Object %d: invalid UUID in ID: %s", i, objID)
		}
		if seenIDs[objID] {
			t.Errorf("Object %d: duplicate ID %s", i, objID)
		}
		seenIDs[objID] = true

		// Required fields
		required := []string{"created", "modified", "first_observed", "last_observed", "number_observed"}
		for _, field := range required {
			if obj[field] == nil {
				t.Errorf("Object %d: missing required field %s", i, field)
			}
		}

		// number_observed = 1
		if obj["number_observed"] != float64(1) {
			t.Errorf("Object %d: number_observed must be 1, got %v", i, obj["number_observed"])
		}

		// Custom fields (STIX extensions pattern)
		customFields := []string{"event_type", "source", "severity", "detail", "event_timestamp"}
		for _, field := range customFields {
			if obj[field] == nil {
				t.Errorf("Object %d: missing custom field %s", i, field)
			}
		}

		// Validate timestamps are RFC3339
		for _, field := range []string{"created", "modified", "first_observed", "last_observed"} {
			val := obj[field].(string)
			if _, err := time.Parse(time.RFC3339, val); err != nil {
				t.Errorf("Object %d: field %s not RFC3339: %v", i, field, err)
			}
		}
	}
}

// isValidUUID vérifie qu'une chaîne est un UUID valide (format xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx).
func isValidUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	// Format: 8-4-4-4-12
	parts := strings.Split(s, "-")
	if len(parts) != 5 {
		return false
	}
	expectedLengths := []int{8, 4, 4, 4, 12}
	for i, part := range parts {
		if len(part) != expectedLengths[i] {
			return false
		}
		for _, c := range part {
			if (c < '0' || c > '9') && (c < 'a' || c > 'f') && (c < 'A' || c > 'F') {
				return false
			}
		}
	}
	// Vérifier version 4 (bit 12 = 4) et variant RFC4122 (bit 16 = 8, 9, a, b)
	if parts[2][0] != '4' {
		return false
	}
	variantChar := parts[3][0]
	if variantChar != '8' && variantChar != '9' && variantChar != 'a' && variantChar != 'b' &&
		variantChar != 'A' && variantChar != 'B' {
		return false
	}
	return true
}
