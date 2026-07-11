package security

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/Lemillion24/blast/internal/config"
)

// YaraScanner implements the YaraScanner interface using yara binary as sidecar.
type YaraScanner struct {
	rulesDir        string
	timeout         time.Duration
	yaraPath        string
	version         string
	allowedScanRoots []string // allowed root directories for scanning
}

// ErrYaraNotAvailable is returned when yara binary is not found.
var ErrYaraNotAvailable = errors.New("yara binary not available")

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

// yaraTextMatch represents a match from yara text output.
type yaraTextMatch struct {
	RuleName string
	Tags     []string
	Meta     map[string]string
	Target   string
}

// NewYaraScanner creates a new YARA sidecar scanner.
// rulesDir: directory containing .yar/.yara rule files.
// timeout: maximum time to wait for yara scan (default 30s if 0).
// yaraBinaryPath: absolute path to yara binary (empty = auto-detect).
// allowedScanRoots: list of allowed root directories for scanning.
func NewYaraScanner(rulesDir string, timeout time.Duration, yaraBinaryPath string, allowedScanRoots []string) *YaraScanner {
	if timeout <= 0 {
		timeout = 30 * time.Second
	}

	yaraPath := yaraBinaryPath
	if yaraPath == "" {
		yaraPath, _ = exec.LookPath("yara")
	}
	version := ""
	if yaraPath != "" {
		version = getYaraVersion(yaraPath)
	}

	// Default allowed scan roots if none provided
	allowedRoots := allowedScanRoots
	if len(allowedRoots) == 0 {
		allowedRoots = []string{"/tmp", "/var/tmp", "/home", "/root", "/opt", "/var"}
	}

	return &YaraScanner{
		rulesDir:         rulesDir,
		timeout:          timeout,
		yaraPath:         yaraPath,
		version:          version,
		allowedScanRoots: allowedRoots,
	}
}

// NewYaraScannerFromConfig creates a YaraScanner from config.
func NewYaraScannerFromConfig(cfg *config.YaraConfig) *YaraScanner {
	timeout := 30 * time.Second
	if cfg.RulesDir != "" {
		// timeout could be configurable later
	}
	return NewYaraScanner(cfg.RulesDir, timeout, cfg.BinaryPath, cfg.AllowedScanRoots)
}

// ScanFile scans a single file with YARA rules.
func (s *YaraScanner) ScanFile(path string) ([]Alert, error) {
	if !s.Available() {
		return nil, ErrYaraNotAvailable
	}
	// Validate target path is in allowed scan roots
	if err := s.validateTargetPath(path); err != nil {
		return nil, err
	}
	rules, err := s.collectRules()
	if err != nil {
		return nil, err
	}
	if len(rules) == 0 {
		return nil, ErrNoRules
	}
	return s.runYara(rules, path)
}

// ScanDir scans a directory recursively with YARA rules.
func (s *YaraScanner) ScanDir(path string) ([]Alert, error) {
	if !s.Available() {
		return nil, ErrYaraNotAvailable
	}
	// Validate target path is in allowed scan roots
	if err := s.validateTargetPath(path); err != nil {
		return nil, err
	}
	rules, err := s.collectRules()
	if err != nil {
		return nil, err
	}
	if len(rules) == 0 {
		return nil, ErrNoRules
	}
	return s.runYara(rules, path)
}

// runYara executes yara command with given rules and target.
// Parses text output format (yara 4.5.6 doesn't support JSON).
func (s *YaraScanner) runYara(rules []string, target string) ([]Alert, error) {
	ctx, cancel := context.WithTimeout(context.Background(), s.timeout)
	defer cancel()

	args := []string{"-w", "-s", "-m", "-g"} // warnings, strings, meta, tags
	args = append(args, rules...)
	args = append(args, target)

	cmd := exec.CommandContext(ctx, s.yaraPath, args...)
	output, err := cmd.CombinedOutput()

	if ctx.Err() == context.DeadlineExceeded {
		return nil, ErrTimeout
	}

	// yara returns exit code 1 when matches found (with -w), 0 when no matches, >1 on error
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			if exitErr.ExitCode() == 1 {
				// Matches found, parse output
			} else if exitErr.ExitCode() > 1 {
				return nil, fmt.Errorf("yara exit %d: %s", exitErr.ExitCode(), string(output))
			}
		} else {
			return nil, fmt.Errorf("yara exec: %w", err)
		}
	}

	var alerts []Alert
	if len(output) > 0 {
		matches := parseYaraTextOutput(string(output), target)
		for _, m := range matches {
			alerts = append(alerts, yaraMatchToAlert(m, target)...)
		}
	}
	return alerts, nil
}

// parseYaraTextOutput parses yara text output format.
// Example:
// rule_name /path/to/file
// 0x123:$string_name: matched data
// Meta: key=value
// Tags: tag1,tag2
func parseYaraTextOutput(output, target string) []yaraTextMatch {
	var results []yaraTextMatch
	lines := strings.Split(output, "\n")

	var currentMatch *yaraTextMatch
	// Rule match line: "rule_name /path/to/file"
	// Rule name: valid YARA identifier [a-zA-Z_][a-zA-Z0-9_]*
	// Target: path-like (starts with /, ./, ~/ or contains / or \)
	ruleNameRegex := regexp.MustCompile(`^([a-zA-Z_][a-zA-Z0-9_]*)\s+((?:[./~]|.*[/\\]).*)$`)
	// Meta line: "Meta: severity=high" or "Meta = severity=high" (optionally indented)
	metaRegex := regexp.MustCompile(`^\s*Meta\s*[:=]\s*(.+)$`)
	// Tags line: "Tags: tag1,tag2" or "Tags = tag1,tag2" (optionally indented)
	tagsRegex := regexp.MustCompile(`^\s*Tags\s*[:=]\s*(.+)$`)

	for _, line := range lines {
		line = strings.TrimRight(line, "\r")
		if line == "" {
			continue
		}

		// Skip string match lines: 0xOFFSET:$STRING_NAME: DATA
		if strings.HasPrefix(line, "0x") && strings.Contains(line, ":$") {
			continue
		}

		// Check for rule match line
		if m := ruleNameRegex.FindStringSubmatch(line); m != nil {
			if currentMatch != nil {
				results = append(results, *currentMatch)
			}
			currentMatch = &yaraTextMatch{
				RuleName: m[1],
				Target:   m[2],
				Meta:     make(map[string]string),
			}
			continue
		}

		if currentMatch == nil {
			continue
		}

		// Check for meta line: "Meta: severity=high" or "Meta = severity=high"
		if m := metaRegex.FindStringSubmatch(line); m != nil {
			value := strings.TrimSpace(m[1])
			// Parse "severity=high" or "key1=val1, key2=val2"
			for _, pair := range strings.Split(value, ",") {
				pair = strings.TrimSpace(pair)
				if kv := strings.SplitN(pair, "=", 2); len(kv) == 2 {
					currentMatch.Meta[strings.TrimSpace(kv[0])] = strings.TrimSpace(kv[1])
				}
			}
			continue
		}

		// Check for tags line: "Tags: tag1,tag2" or "Tags = tag1,tag2"
		if m := tagsRegex.FindStringSubmatch(line); m != nil {
			tagsStr := strings.TrimSpace(m[1])
			currentMatch.Tags = strings.Split(tagsStr, ",")
			for i := range currentMatch.Tags {
				currentMatch.Tags[i] = strings.TrimSpace(currentMatch.Tags[i])
			}
			continue
		}
	}

	if currentMatch != nil {
		results = append(results, *currentMatch)
	}

	return results
}

// yaraMatchToAlert converts a parsed yara text match to Alert(s).
// Uses the actual target file that was scanned, not the one from yara output.
func yaraMatchToAlert(match yaraTextMatch, actualTarget string) []Alert {
	severity := extractSeverity(match.Meta)
	detail := buildDetail(match.RuleName, match.Tags, match.Meta)

	alert := Alert{
		Timestamp: time.Now(),
		Severity:  severity,
		RuleName:  match.RuleName,
		Target:    actualTarget, // Use actual scanned file, not yara output
		Detail:    detail,
		Source:    "yara",
	}
	return []Alert{alert}
}

// extractSeverity extracts severity from rule meta, defaults to "medium".
func extractSeverity(meta map[string]string) string {
	if meta == nil {
		return "medium"
	}
	if sev, ok := meta["severity"]; ok {
		sev = strings.ToLower(strings.TrimSpace(sev))
		if validSeverities[sev] {
			return sev
		}
	}
	return "medium"
}

// buildDetail creates alert detail string from rule info.
func buildDetail(ruleName string, tags []string, meta map[string]string) string {
	parts := []string{fmt.Sprintf("YARA: %s", ruleName)}
	if len(tags) > 0 {
		parts = append(parts, fmt.Sprintf("tags: %s", strings.Join(tags, ", ")))
	}
	if desc, ok := meta["description"]; ok && desc != "" {
		parts = append(parts, fmt.Sprintf("desc: %s", desc))
	}
	return strings.Join(parts, " | ")
}

// validateTargetPath validates that the target path is within allowed scan roots.
func (s *YaraScanner) validateTargetPath(path string) error {
	absPath, err := filepath.Abs(path)
	if err != nil {
		return fmt.Errorf("invalid path: %w", err)
	}

	// Check if path is within any allowed scan root
	for _, root := range s.allowedScanRoots {
		absRoot, err := filepath.Abs(root)
		if err != nil {
			continue
		}
		// Check if path is within the allowed root
		rel, err := filepath.Rel(absRoot, absPath)
		if err != nil {
			continue
		}
		if !strings.HasPrefix(rel, "..") {
			return nil // Path is within allowed root
		}
	}
	return ErrPathNotAllowed
}

// collectRules finds all .yar and .yara files in rulesDir with validation.
func (s *YaraScanner) collectRules() ([]string, error) {
	if s.rulesDir == "" {
		return nil, ErrNoRulesDir
	}
	entries, err := os.ReadDir(s.rulesDir)
	if err != nil {
		return nil, fmt.Errorf("read rules dir: %w", err)
	}
	var rules []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if strings.HasSuffix(name, ".yar") || strings.HasSuffix(name, ".yara") {
			// Validate rule filename for security
			if strings.ContainsAny(name, ";|&$(){}[]<>\"'") {
				// Log warning but continue - don't fail the whole scan
				fmt.Fprintf(os.Stderr, "[YARA] WARNING: skipping rule with invalid characters in filename: %s\n", name)
				continue
			}
			rules = append(rules, filepath.Join(s.rulesDir, name))
		}
	}
	return rules, nil
}

// Available returns true if yara binary is available.
func (s *YaraScanner) Available() bool {
	return s.yaraPath != ""
}

// getYaraVersion runs yara --version to get version string.
func getYaraVersion(yaraPath string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, yaraPath, "--version")
	out, err := cmd.Output()
	if err != nil {
		return "unknown"
	}
	return strings.TrimSpace(string(out))
}