package security

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// FuzzYaraPath — propriété CRIT-01 : un chemin accepté par validateTargetPath
// doit toujours rester contenu dans les allowed scan roots, sans crash ni
// path traversal possible malgré les symlinks/traversal.
func FuzzYaraPath(f *testing.F) {
	root := filepath.Join(f.TempDir(), "root")
	if err := os.MkdirAll(root, 0o755); err != nil {
		f.Fatal(err)
	}

	target := filepath.Join(root, "target.bin")
	if err := os.WriteFile(target, []byte("x"), 0o600); err != nil {
		f.Fatal(err)
	}
	sub := filepath.Join(root, "sub")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		f.Fatal(err)
	}
	nested := filepath.Join(sub, "nested.txt")
	if err := os.WriteFile(nested, []byte("y"), 0o600); err != nil {
		f.Fatal(err)
	}

	s := NewYaraScanner(filepath.Join(root, "rules"), time.Second, "", []string{root})

	seeds := []string{
		target, nested, sub, root,
		"/etc/passwd", "/etc/shadow",
		"../etc/passwd", "../../etc/passwd", "../../../",
		"..", ".", "", " ", "/", "\\",
		filepath.Join(root, "..", "escape"),
		root + "/../escape",
	}
	for _, seed := range seeds {
		f.Add(seed)
	}

	f.Fuzz(func(t *testing.T, path string) {
		resolved, err := s.validateTargetPath(path)
		if err != nil {
			return
		}
		rel, err := filepath.Rel(root, resolved)
		if err != nil {
			t.Fatalf("filepath.Rel(%q, %q): %v", root, resolved, err)
		}
		if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
			t.Fatalf("path traversal: %q resolved to %q escapes root %q (rel=%q)", path, resolved, root, rel)
		}
	})
}
