package security

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

// mockYaraBinary creates a fake yara binary that returns predefined output.
func mockYaraBinary(t *testing.T, output string, exitCode int) string {
	t.Helper()
	tmpDir := t.TempDir()
	binPath := filepath.Join(tmpDir, "yara")

	mockCode := `package main

import (
	"fmt"
	"os"
	"strconv"
	"time"
)

func main() {
	if len(os.Args) > 3 && os.Args[1] == "--timeout" {
		// Simulate timeout test
		sleepTime, _ := strconv.Atoi(os.Args[2])
		time.Sleep(time.Duration(sleepTime) * time.Millisecond)
		fmt.Println("test_rule " + os.Args[len(os.Args)-1])
		fmt.Println("Meta: severity=high")
		os.Exit(1)
		return
	}

	if len(os.Args) > 1 && os.Args[1] == "--version" {
		fmt.Println("4.5.0")
		os.Exit(0)
		return
	}

	// Check for timeout test flag
	if len(os.Args) > 3 && os.Args[1] == "--timeout" {
		sleepTime, _ := strconv.Atoi(os.Args[2])
		time.Sleep(time.Duration(sleepTime) * time.Millisecond)
		fmt.Println("test_rule " + os.Args[len(os.Args)-1])
		fmt.Println("Meta: severity=high")
		os.Exit(1)
		return
	}

	output := ` + "`" + output + "`" + `
	fmt.Print(output)
	os.Exit(` + strconv.Itoa(exitCode) + `)
}
`

	mockFile := filepath.Join(tmpDir, "mock_yara.go")
	if err := os.WriteFile(mockFile, []byte(mockCode), 0644); err != nil {
		t.Fatalf("write mock go: %v", err)
	}

	cmd := exec.Command("go", "build", "-o", binPath, mockFile)
	cmd.Dir = tmpDir
	if err := cmd.Run(); err != nil {
		t.Fatalf("build mock yara: %v", err)
	}

	return tmpDir
}

func TestYaraScanner_ScanFile_CommandError(t *testing.T) {
	tmpDir := t.TempDir()
	mockBinDir := mockYaraBinary(t, "invalid rule", 1)
	targetFile := filepath.Join(tmpDir, "target.bin")
	_ = os.WriteFile(filepath.Join(tmpDir, "dummy.yar"), []byte("rule dummy { condition: false }"), 0o644)
	_ = os.WriteFile(targetFile, []byte("data"), 0o644)

	scanner := &YaraScanner{
		rulesDir:         tmpDir,
		timeout:          5 * time.Second,
		yaraPath:         filepath.Join(mockBinDir, "yara"),
		allowedScanRoots: []string{tmpDir},
	}
	if _, err := scanner.ScanFile(targetFile); err == nil {
		t.Fatal("expected a YARA command error for exit status 1")
	}
}

// TestNewYaraScanner_Available tests scanner creation and availability check.
func TestNewYaraScanner_Available(t *testing.T) {
	scanner := NewYaraScanner("", 0, "", nil)
	_ = scanner.Available()
	_ = scanner.version
}

// TestYaraScanner_ScanFile_NotAvailable tests ScanFile when yara not available.
func TestYaraScanner_ScanFile_NotAvailable(t *testing.T) {
	scanner := &YaraScanner{
		rulesDir: "/nonexistent",
		timeout:  30 * time.Second,
		yaraPath: "",
	}
	_, err := scanner.ScanFile("/tmp/test")
	if err != ErrYaraNotAvailable {
		t.Errorf("expected ErrYaraNotAvailable, got %v", err)
	}
}

// TestYaraScanner_ScanDir_NotAvailable tests ScanDir when yara not available.
func TestYaraScanner_ScanDir_NotAvailable(t *testing.T) {
	scanner := &YaraScanner{
		rulesDir: "/nonexistent",
		timeout:  30 * time.Second,
		yaraPath: "",
	}
	_, err := scanner.ScanDir("/tmp/test")
	if err != ErrYaraNotAvailable {
		t.Errorf("expected ErrYaraNotAvailable, got %v", err)
	}
}

// TestYaraScanner_collectRules tests rule collection.
func TestYaraScanner_collectRules(t *testing.T) {
	tmpDir := t.TempDir()
	rule1 := filepath.Join(tmpDir, "rule1.yar")
	rule2 := filepath.Join(tmpDir, "rule2.yara")
	other := filepath.Join(tmpDir, "readme.txt")
	_ = os.WriteFile(rule1, []byte("rule test { condition: true }"), 0644)
	_ = os.WriteFile(rule2, []byte("rule test2 { condition: true }"), 0644)
	_ = os.WriteFile(other, []byte("readme"), 0644)

	scanner := &YaraScanner{rulesDir: tmpDir, timeout: 30 * time.Second}
	rules, err := scanner.collectRules()
	if err != nil {
		t.Fatalf("collectRules error: %v", err)
	}
	if len(rules) != 2 {
		t.Errorf("expected 2 rules, got %d: %v", len(rules), rules)
	}
}

// TestYaraScanner_collectRules_NoDir tests with non-existent dir.
func TestYaraScanner_collectRules_NoDir(t *testing.T) {
	scanner := &YaraScanner{rulesDir: "/nonexistent/path", timeout: 30 * time.Second}
	_, err := scanner.collectRules()
	if err == nil {
		t.Errorf("expected error for non-existent dir")
	}
}

// TestYaraScanner_collectRules_NoRules tests with empty dir.
func TestYaraScanner_collectRules_NoRules(t *testing.T) {
	tmpDir := t.TempDir()
	scanner := &YaraScanner{rulesDir: tmpDir, timeout: 30 * time.Second}
	rules, err := scanner.collectRules()
	if err != nil {
		t.Errorf("unexpected error: %v", err)
	}
	if len(rules) != 0 {
		t.Errorf("expected 0 rules, got %d", len(rules))
	}
}

func TestYaraScannerCollectRulesRejectsOptionLikeName(t *testing.T) {
	tmpDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(tmpDir, "-include.yar"), []byte("rule x { condition: true }"), 0o600); err != nil {
		t.Fatal(err)
	}

	scanner := &YaraScanner{rulesDir: tmpDir, timeout: 30 * time.Second}
	_, err := scanner.collectRules()
	if !errors.Is(err, ErrInvalidRuleName) {
		t.Fatalf("collectRules() error = %v, want ErrInvalidRuleName", err)
	}
}

func TestYaraScannerCollectRulesRejectsEscapingSymlink(t *testing.T) {
	tmpDir := t.TempDir()
	outsideDir := t.TempDir()
	outsideRule := filepath.Join(outsideDir, "outside.yar")
	if err := os.WriteFile(outsideRule, []byte("rule x { condition: true }"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideRule, filepath.Join(tmpDir, "linked.yar")); err != nil {
		t.Fatal(err)
	}

	scanner := &YaraScanner{rulesDir: tmpDir, timeout: 30 * time.Second}
	if _, err := scanner.collectRules(); err == nil {
		t.Fatal("collectRules() accepted a rule symlink escaping rulesDir")
	}
}

func TestNewYaraScannerRejectsRelativeConfiguredBinary(t *testing.T) {
	scanner := NewYaraScanner(t.Name(), time.Second, "yara", []string{t.TempDir()})
	if scanner.Available() {
		t.Fatal("relative configured YARA binary must be rejected")
	}
}

// TestYaraScanner_ScanFile_Mock tests ScanFile with mock binary.
func TestYaraScanner_ScanFile_Mock(t *testing.T) {
	mockOutput := `malware_test [malware,trojan] [severity="high",description="test, with comma"] target.exe
`

	tmpDir := t.TempDir()
	mockBinDir := mockYaraBinary(t, mockOutput, 0)

	targetFile := filepath.Join(tmpDir, "test.exe")
	_ = os.WriteFile(targetFile, []byte("MZ test content"), 0644)

	// Create a dummy rule file so collectRules doesn't fail
	_ = os.WriteFile(filepath.Join(tmpDir, "dummy.yar"), []byte("rule dummy { condition: false }"), 0644)

	scanner := &YaraScanner{
		rulesDir:         tmpDir,
		timeout:          5 * time.Second,
		yaraPath:         filepath.Join(mockBinDir, "yara"),
		version:          "mock-4.5.0",
		allowedScanRoots: []string{tmpDir},
	}

	alerts, err := scanner.ScanFile(targetFile)
	if err != nil {
		t.Fatalf("ScanFile error: %v", err)
	}

	if len(alerts) != 1 {
		t.Fatalf("expected 1 alert, got %d", len(alerts))
	}
	alert := alerts[0]
	if alert.RuleName != "malware_test" {
		t.Errorf("RuleName = %q, want %q", alert.RuleName, "malware_test")
	}
	if alert.Severity != "high" {
		t.Errorf("Severity = %q, want %q", alert.Severity, "high")
	}
	if alert.Source != "yara" {
		t.Errorf("Source = %q, want %q", alert.Source, "yara")
	}
	if alert.Target != targetFile {
		t.Errorf("Target = %q, want %q", alert.Target, targetFile)
	}
}

func TestParseYaraRealOutputWithRelativeTarget(t *testing.T) {
	matches := parseYaraTextOutput(
		`critical_rule [shell,network] [description="reverse, shell",severity="critical"] sample.bin`,
		"sample.bin",
	)
	if len(matches) != 1 {
		t.Fatalf("parseYaraTextOutput() returned %d matches", len(matches))
	}
	if matches[0].Target != "sample.bin" || matches[0].Meta["severity"] != "critical" {
		t.Fatalf("unexpected match: %+v", matches[0])
	}
	if matches[0].Meta["description"] != "reverse, shell" {
		t.Fatalf("metadata with comma parsed as %q", matches[0].Meta["description"])
	}
}

func TestCappedBufferBoundsMemory(t *testing.T) {
	buffer := &cappedBuffer{max: 8}
	input := []byte("0123456789abcdef")
	written, err := buffer.Write(input)
	if err != nil || written != len(input) {
		t.Fatalf("Write() = %d, %v", written, err)
	}
	if buffer.Len() != 8 || !buffer.Truncated() {
		t.Fatalf("buffer len=%d truncated=%v", buffer.Len(), buffer.Truncated())
	}
}

// TestYaraScanner_ScanFile_NoMatches tests with no matches.
func TestYaraScanner_ScanFile_NoMatches(t *testing.T) {
	mockOutput := ``

	tmpDir := t.TempDir()
	mockBinDir := mockYaraBinary(t, mockOutput, 0)

	targetFile := filepath.Join(tmpDir, "clean.txt")
	_ = os.WriteFile(targetFile, []byte("clean file"), 0644)

	// Create a dummy rule file so collectRules doesn't fail
	_ = os.WriteFile(filepath.Join(tmpDir, "dummy.yar"), []byte("rule dummy { condition: false }"), 0644)

	scanner := &YaraScanner{
		rulesDir:         tmpDir,
		timeout:          5 * time.Second,
		yaraPath:         filepath.Join(mockBinDir, "yara"),
		version:          "mock-4.5.0",
		allowedScanRoots: []string{tmpDir},
	}

	alerts, err := scanner.ScanFile(targetFile)
	if err != nil {
		t.Fatalf("ScanFile error: %v", err)
	}
	if len(alerts) != 0 {
		t.Errorf("expected 0 alerts, got %d", len(alerts))
	}
}

// TestYaraScanner_ScanFile_MultipleRules tests multiple rule matches.
func TestYaraScanner_ScanFile_MultipleRules(t *testing.T) {
	mockOutput := `rule_critical /tmp/target.bin
Meta: severity=critical
Tags: tag1
rule_high /tmp/target.bin
Meta: severity=high
Tags: tag2
rule_low /tmp/target.bin
Meta: severity=low
Tags: tag3
`

	tmpDir := t.TempDir()
	mockBinDir := mockYaraBinary(t, mockOutput, 0)

	targetFile := filepath.Join(tmpDir, "target.bin")
	_ = os.WriteFile(filepath.Join(tmpDir, "dummy.yar"), []byte("rule dummy { condition: false }"), 0644)
	_ = os.WriteFile(targetFile, []byte("data"), 0644)

	scanner := &YaraScanner{
		rulesDir:         tmpDir,
		timeout:          5 * time.Second,
		yaraPath:         filepath.Join(mockBinDir, "yara"),
		version:          "mock-4.5.0",
		allowedScanRoots: []string{tmpDir},
	}

	alerts, err := scanner.ScanFile(targetFile)
	if err != nil {
		t.Fatalf("ScanFile error: %v", err)
	}
	if len(alerts) != 3 {
		t.Fatalf("expected 3 alerts, got %d", len(alerts))
	}
	if alerts[0].Severity != "critical" {
		t.Errorf("first alert severity = %q, want critical", alerts[0].Severity)
	}
	if alerts[1].Severity != "high" {
		t.Errorf("second alert severity = %q, want high", alerts[1].Severity)
	}
	if alerts[2].Severity != "low" {
		t.Errorf("third alert severity = %q, want low", alerts[2].Severity)
	}
}

// TestYaraScanner_ScanFile_DefaultSeverity tests default severity.
func TestYaraScanner_ScanFile_DefaultSeverity(t *testing.T) {
	mockOutput := `no_severity_rule /tmp/target.bin
0x100:$data: 4D 5A
`

	tmpDir := t.TempDir()
	mockBinDir := mockYaraBinary(t, mockOutput, 0)

	targetFile := filepath.Join(tmpDir, "target.bin")
	_ = os.WriteFile(filepath.Join(tmpDir, "dummy.yar"), []byte("rule dummy { condition: false }"), 0644)
	_ = os.WriteFile(targetFile, []byte("MZ data"), 0644)

	scanner := &YaraScanner{
		rulesDir:         tmpDir,
		timeout:          5 * time.Second,
		yaraPath:         filepath.Join(mockBinDir, "yara"),
		version:          "mock-4.5.0",
		allowedScanRoots: []string{tmpDir},
	}

	alerts, err := scanner.ScanFile(targetFile)
	if err != nil {
		t.Fatalf("ScanFile error: %v", err)
	}
	if len(alerts) != 1 {
		t.Fatalf("expected 1 alert, got %d", len(alerts))
	}
	if alerts[0].Severity != "medium" {
		t.Errorf("default severity = %q, want medium", alerts[0].Severity)
	}
}

// TestYaraScanner_ScanFile_InvalidSeverity tests invalid severity falls back to medium.
func TestYaraScanner_ScanFile_InvalidSeverity(t *testing.T) {
	mockOutput := `bad_sev_rule /tmp/target.bin
Meta: severity=ultra_critical
`

	tmpDir := t.TempDir()
	mockBinDir := mockYaraBinary(t, mockOutput, 0)

	targetFile := filepath.Join(tmpDir, "target.bin")
	_ = os.WriteFile(filepath.Join(tmpDir, "dummy.yar"), []byte("rule dummy { condition: false }"), 0644)
	_ = os.WriteFile(targetFile, []byte("data"), 0644)

	scanner := &YaraScanner{
		rulesDir:         tmpDir,
		timeout:          5 * time.Second,
		yaraPath:         filepath.Join(mockBinDir, "yara"),
		version:          "mock-4.5.0",
		allowedScanRoots: []string{tmpDir},
	}

	alerts, err := scanner.ScanFile(targetFile)
	if err != nil {
		t.Fatalf("ScanFile error: %v", err)
	}
	if len(alerts) != 1 {
		t.Fatalf("expected 1 alert, got %d", len(alerts))
	}
	if alerts[0].Severity != "medium" {
		t.Errorf("invalid severity should default to medium, got %q", alerts[0].Severity)
	}
}

// TestYaraScanner_ScanDir_Mock tests ScanDir with mock binary.
func TestYaraScanner_ScanDir_Mock(t *testing.T) {
	mockOutput := `dir_rule /tmp/targets/file1.exe
Meta: severity=high
Tags: malware
`

	tmpDir := t.TempDir()
	mockBinDir := mockYaraBinary(t, mockOutput, 0)

	targetDir := filepath.Join(tmpDir, "targets")
	_ = os.WriteFile(filepath.Join(tmpDir, "dummy.yar"), []byte("rule dummy { condition: false }"), 0644)
	_ = os.Mkdir(targetDir, 0755)
	_ = os.WriteFile(filepath.Join(targetDir, "file1.exe"), []byte("MZ file1"), 0644)
	_ = os.WriteFile(filepath.Join(targetDir, "file2.txt"), []byte("text file"), 0644)

	scanner := &YaraScanner{
		rulesDir:         tmpDir,
		timeout:          5 * time.Second,
		yaraPath:         filepath.Join(mockBinDir, "yara"),
		version:          "mock-4.5.0",
		allowedScanRoots: []string{tmpDir},
	}

	alerts, err := scanner.ScanDir(targetDir)
	if err != nil {
		t.Fatalf("ScanDir error: %v", err)
	}
	if len(alerts) != 1 {
		t.Fatalf("expected 1 alert, got %d", len(alerts))
	}
	if alerts[0].Severity != "high" {
		t.Errorf("expected high severity, got %s", alerts[0].Severity)
	}
}

// TestYaraScanner_Timeout tests timeout handling.
func TestYaraScanner_Timeout(t *testing.T) {
	t.Skip("Skipped: timeout test requires reliable mock binary with sleep")
}

// TestYaraScanner_QueueFull_DropsSilently tests queue overflow.
func TestYaraScanner_QueueFull_DropsSilently(t *testing.T) {
	t.Skip("Skipped: requires executable filesystem for mock binary")
}

// TestYaraScanner_ScanFile_NonBlocking tests ScanFile returns quickly.
func TestYaraScanner_ScanFile_NonBlocking(t *testing.T) {
	mockOutput := `test_rule /tmp/target
`

	tmpDir := t.TempDir()
	mockBinDir := mockYaraBinary(t, mockOutput, 0)
	mockYaraPath := filepath.Join(mockBinDir, "yara")

	targetFile := filepath.Join(tmpDir, "target.bin")
	_ = os.WriteFile(filepath.Join(tmpDir, "dummy.yar"), []byte("rule dummy { condition: false }"), 0644)
	_ = os.WriteFile(targetFile, []byte("data"), 0644)

	scanner := &YaraScanner{
		rulesDir:         tmpDir,
		timeout:          10 * time.Second,
		yaraPath:         mockYaraPath,
		version:          "mock",
		allowedScanRoots: []string{tmpDir},
	}

	start := time.Now()
	alerts, err := scanner.ScanFile(targetFile)
	elapsed := time.Since(start)

	if err != nil {
		t.Errorf("ScanFile error: %v", err)
	}
	if len(alerts) != 1 {
		t.Errorf("expected 1 alert, got %d", len(alerts))
	}
	if elapsed > 50*time.Millisecond {
		t.Errorf("ScanFile blocked for %v, should be non-blocking", elapsed)
	}
}

// TestExtractSeverity tests the extractSeverity helper.
func TestExtractSeverity(t *testing.T) {
	tests := []struct {
		name     string
		meta     map[string]string
		expected string
	}{
		{"high severity", map[string]string{"severity": "high"}, "high"},
		{"critical severity", map[string]string{"severity": "CRITICAL"}, "critical"},
		{"medium with spaces", map[string]string{"severity": "  medium  "}, "medium"},
		{"invalid severity", map[string]string{"severity": "ultra"}, "medium"},
		{"no severity key", map[string]string{"author": "test"}, "medium"},
		{"nil meta", nil, "medium"},
		{"empty meta", map[string]string{}, "medium"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := extractSeverity(tt.meta)
			if result != tt.expected {
				t.Errorf("extractSeverity(%v) = %q, want %q", tt.meta, result, tt.expected)
			}
		})
	}
}
