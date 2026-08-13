package consent

import (
	"path/filepath"
	"testing"
)

func TestIsAccepted_absent(t *testing.T) {
	ok, err := IsAccepted(filepath.Join(t.TempDir(), "nope.json"))
	if err != nil {
		t.Fatalf("IsAccepted: %v", err)
	}
	if ok {
		t.Fatal("un fichier absent ne doit pas valider le consentement")
	}
}

func TestMarkThenAccepted(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "consent.json")
	if err := MarkAccepted(path); err != nil {
		t.Fatalf("MarkAccepted: %v", err)
	}
	ok, err := IsAccepted(path)
	if err != nil {
		t.Fatalf("IsAccepted: %v", err)
	}
	if !ok {
		t.Fatal("le consentement marqué doit être accepté")
	}
}

func TestAccepted_invalidated_on_corruption(t *testing.T) {
	path := filepath.Join(t.TempDir(), "consent.json")
	if err := MarkAccepted(path); err != nil {
		t.Fatalf("MarkAccepted: %v", err)
	}
	if err := writeRaw(path, `{"schema_version": 1, "accepted_at": "not-a-time", "notice_hash": "zz"}`); err != nil {
		t.Fatalf("writeRaw: %v", err)
	}
	if _, err := IsAccepted(path); err == nil {
		t.Fatal("un marqueur corrompu doit produire une erreur explicite")
	}
}

func TestAccepted_old_schema_means_refused(t *testing.T) {
	path := filepath.Join(t.TempDir(), "consent.json")
	if err := MarkAccepted(path); err != nil {
		t.Fatalf("MarkAccepted: %v", err)
	}
	// Un consentement d'un schéma antérieur doit être refusé sans erreur.
	if err := writeRaw(path, `{"schema_version": 0, "accepted_at": "2026-01-01T00:00:00Z", "notice_hash": "x"}`); err != nil {
		t.Fatalf("writeRaw: %v", err)
	}
	ok, err := IsAccepted(path)
	if err != nil {
		t.Fatalf("IsAccepted: %v", err)
	}
	if ok {
		t.Fatal("un schéma obsolète doit invalider le consentement")
	}
}
