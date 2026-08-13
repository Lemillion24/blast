package security

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSafeCompileRegex_Normal(t *testing.T) {
	tests := []struct {
		name    string
		pattern string
		wantErr bool
	}{
		{"simple extension", `\.sh`, false},
		{"pipe-separated shells", `bash|sh|zsh`, false},
		{"single word", `bash`, false},
		{"with dot", `\.exe`, false},
		{"alphanumeric", `python[0-9]`, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			re, err := safeCompileRegex(tt.pattern)
			if (err != nil) != tt.wantErr {
				t.Errorf("safeCompileRegex(%q) error = %v, wantErr %v", tt.pattern, err, tt.wantErr)
				return
			}
			if err == nil && re == nil {
				t.Errorf("safeCompileRegex(%q) returned nil regex with no error", tt.pattern)
			}
		})
	}
}

func TestSafeCompileRegex_ReDoS(t *testing.T) {
	tests := []struct {
		name    string
		pattern string
	}{
		{"nested plus", `(a+)+`},
		{"nested star", `(a*)*`},
		{"nested optional", `(a?)?`},
		{"nested quantifier optional", `(a?)?`},
		{"nested alternation plus", `(a|b)+`},
		{"group then quantifier inside group", `((a)+)+`},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := safeCompileRegex(tt.pattern)
			if err == nil {
				t.Errorf("safeCompileRegex(%q) should reject ReDoS pattern", tt.pattern)
			}
		})
	}
}

func TestSafeCompileRegex_TooLong(t *testing.T) {
	long := ""
	for i := 0; i < 300; i++ {
		long += "a"
	}
	_, err := safeCompileRegex(long)
	if err == nil {
		t.Error("safeCompileRegex should reject patterns longer than 200 chars")
	}
}

func TestHasNestedQuantifiers(t *testing.T) {
	tests := []struct {
		pattern string
		want    bool
	}{
		{`(a+)`, false},
		{`(a+)+`, true},
		{`(a*)*`, true},
		{`(a|b)`, false},
		{`(a|b)+`, true},
		{`bash|sh|zsh`, false},
		{`\.(exe|com|bat)`, false},
		{`((a)+)`, false}, // outer group not quantified → not nested
		{`a+`, false},
		{`(a)`, false},
	}

	for _, tt := range tests {
		t.Run(tt.pattern, func(t *testing.T) {
			got := hasNestedQuantifiers(tt.pattern)
			if got != tt.want {
				t.Errorf("hasNestedQuantifiers(%q) = %v, want %v", tt.pattern, got, tt.want)
			}
		})
	}
}

func TestCompileRule_Valid(t *testing.T) {
	br := BehaviorRule{
		Name:        "test_rule",
		Description: "test",
		Severity:    "high",
		Conditions: map[string]string{
			"file_extension": `\.sh`,
		},
		Action: "alert",
	}

	cr, err := compileRule(br)
	if err != nil {
		t.Fatalf("compileRule(valid) error = %v", err)
	}
	if cr.Name != "test_rule" {
		t.Errorf("compileRule Name = %q, want %q", cr.Name, "test_rule")
	}
	if cr.fileExtensionRe == nil {
		t.Error("compileRule fileExtensionRe should be compiled")
	}
}

func TestCompileRule_InvalidSeverity(t *testing.T) {
	br := BehaviorRule{
		Name:     "bad_rule",
		Severity: "ultra_critical",
		Conditions: map[string]string{
			"file_extension": `\.sh`,
		},
	}

	_, err := compileRule(br)
	if err == nil {
		t.Error("compileRule should reject invalid severity")
	}
}

func TestCompileRule_InvalidAction(t *testing.T) {
	br := BehaviorRule{
		Name:     "bad_action",
		Severity: "high",
		Conditions: map[string]string{
			"file_extension": `\.sh`,
		},
		Action: "nuke",
	}

	_, err := compileRule(br)
	if err == nil {
		t.Error("compileRule should reject invalid action")
	}
}

func TestCompileRule_ReDoSRejection(t *testing.T) {
	br := BehaviorRule{
		Name:     "evil_rule",
		Severity: "high",
		Conditions: map[string]string{
			"process_name": `(a+)+`,
		},
		Action: "alert",
	}

	_, err := compileRule(br)
	if err == nil {
		t.Error("compileRule should reject ReDoS patterns")
	}
}

func TestCompileRuleRejectsUnknownAndInvalidConditions(t *testing.T) {
	tests := []BehaviorRule{
		{Name: "unknown", Severity: "high", Conditions: map[string]string{"typo": "true"}},
		{Name: "boolean", Severity: "high", Conditions: map[string]string{"file_hidden": "yes"}},
		{Name: "port", Severity: "high", Conditions: map[string]string{"connection_port_not_in": "99999"}},
		{Name: "mixed", Severity: "high", Conditions: map[string]string{
			"file_hidden": "true", "process_name": "bash",
		}},
	}
	for _, rule := range tests {
		t.Run(rule.Name, func(t *testing.T) {
			if _, err := compileRule(rule); err == nil {
				t.Fatalf("compileRule(%q) accepted invalid conditions", rule.Name)
			}
		})
	}
}

func TestNetworkOnlyRuleNeverMatchesFile(t *testing.T) {
	rule, err := compileRule(BehaviorRule{
		Name:     "reverse_shell",
		Severity: "critical",
		Conditions: map[string]string{
			"process_name":            "bash|sh",
			"has_outbound_connection": "true",
			"connection_port_not_in":  "80,443",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "sample")
	if err := os.WriteFile(path, []byte("data"), 0o600); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if matchBehaviorRule(rule, path, info) {
		t.Fatal("network-only rule matched a file")
	}
}

func TestBooleanFalseConditionIsEnforced(t *testing.T) {
	rule, err := compileRule(BehaviorRule{
		Name:       "visible_file",
		Severity:   "low",
		Conditions: map[string]string{"file_hidden": "false"},
	})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	hidden := filepath.Join(dir, ".hidden")
	if err := os.WriteFile(hidden, []byte("data"), 0o600); err != nil {
		t.Fatal(err)
	}
	info, _ := os.Stat(hidden)
	if matchBehaviorRule(rule, hidden, info) {
		t.Fatal("file_hidden=false matched a hidden file")
	}
}

func TestValidSeverities(t *testing.T) {
	expected := map[string]bool{
		"critical": true, "high": true, "medium": true, "low": true, "info": true,
	}
	for s, want := range expected {
		got := validSeverities[s]
		if got != want {
			t.Errorf("validSeverities[%q] = %v, want %v", s, got, want)
		}
	}
}

func TestValidActions(t *testing.T) {
	expected := map[string]bool{
		"alert": true, "kill": true, "suspend": true,
	}
	for a, want := range expected {
		got := validActions[a]
		if got != want {
			t.Errorf("validActions[%q] = %v, want %v", a, got, want)
		}
	}
}
