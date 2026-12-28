package security

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Lemillion24/blast/internal/config"
)

// YaraScanner implements the YaraScanner interface using yara binary as sidecar.
type YaraScanner struct {
	rulesDir         string
	timeout          time.Duration
	yaraPath         string
	version          string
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

var ErrYaraOutputTooLarge = errors.New("yara output exceeds safety limit")

var validRuleFileName = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]*\.(yar|yara)$`)

const maxYaraOutputBytes = 4 << 20
const maxYaraTargetBytes = 1 << 30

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

	yaraPath := resolveYaraPath(yaraBinaryPath)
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

func resolveYaraPath(configuredPath string) string {
	path := configuredPath
	if path == "" {
		path, _ = exec.LookPath("yara")
	}
	if path == "" {
		return ""
	}
	if configuredPath != "" && !filepath.IsAbs(path) {
		return ""
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return ""
	}
	absPath, err := filepath.Abs(resolved)
	if err != nil {
		return ""
	}
	info, err := os.Stat(absPath)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 {
		return ""
	}
	return absPath
}

// NewYaraScannerFromConfig creates a YaraScanner from config.
func NewYaraScannerFromConfig(cfg *config.YaraConfig) *YaraScanner {
	timeout := 30 * time.Second
	// timeout could be configurable later via cfg
	_ = cfg
	return NewYaraScanner(cfg.RulesDir, timeout, cfg.BinaryPath, cfg.AllowedScanRoots)
}

// ScanFile scans a single file with YARA rules.
func (s *YaraScanner) ScanFile(path string) ([]Alert, error) {
	if !s.Available() {
		return nil, ErrYaraNotAvailable
	}
	// Validate target path is in allowed scan roots
	resolvedTarget, err := s.validateTargetPath(path)
	if err != nil {
		return nil, err
	}
	info, err := os.Stat(resolvedTarget)
	if err != nil {
		return nil, fmt.Errorf("stat scan target: %w", err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("scan target is not a regular file: %s", resolvedTarget)
	}
	if info.Size() > maxYaraTargetBytes {
		return nil, fmt.Errorf("scan target exceeds %d bytes: %s", maxYaraTargetBytes, resolvedTarget)
	}
	rules, err := s.collectRules()
	if err != nil {
		return nil, err
	}
	if len(rules) == 0 {
		return nil, ErrNoRules
	}
	return s.runYara(rules, resolvedTarget, false)
}

// ScanDir scans a directory recursively with YARA rules.
func (s *YaraScanner) ScanDir(path string) ([]Alert, error) {
	if !s.Available() {
		return nil, ErrYaraNotAvailable
	}
	// Validate target path is in allowed scan roots
	resolvedTarget, err := s.validateTargetPath(path)
	if err != nil {
		return nil, err
	}
	info, err := os.Stat(resolvedTarget)
	if err != nil {
		return nil, fmt.Errorf("stat scan target: %w", err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("scan directory target is not a directory: %s", resolvedTarget)
	}
	rules, err := s.collectRules()
	if err != nil {
		return nil, err
	}
	if len(rules) == 0 {
		return nil, ErrNoRules
	}
	return s.runYara(rules, resolvedTarget, true)
}

// runYara executes yara command with given rules and target.
// Parses text output format (yara 4.5.6 doesn't support JSON).
func (s *YaraScanner) runYara(rules []string, target string, recursive bool) ([]Alert, error) {
	ctx, cancel := context.WithTimeout(context.Background(), s.timeout)
	defer cancel()

	timeoutSeconds := int((s.timeout + time.Second - 1) / time.Second)
	if timeoutSeconds < 1 {
		timeoutSeconds = 1
	}
	args := []string{"-w", "-m", "-g", "-l", "10000", "-a", strconv.Itoa(timeoutSeconds)}
	if recursive {
		args = append(args, "-r", "-N", "-z", strconv.FormatInt(maxYaraTargetBytes, 10))
	}
	args = append(args, rules...)
	targetArgument := target
	var targetFile *os.File
	if !recursive && runtime.GOOS == "linux" {
		var err error
		targetFile, err = os.Open(target)
		if err != nil {
			return nil, fmt.Errorf("open stable scan target: %w", err)
		}
		defer func() { _ = targetFile.Close() }()
		info, err := targetFile.Stat()
		if err != nil || !info.Mode().IsRegular() || info.Size() > maxYaraTargetBytes {
			return nil, fmt.Errorf("scan target changed during validation: %s", target)
		}
		targetArgument = "/proc/self/fd/3"
	}
	args = append(args, targetArgument)

	cmd := exec.CommandContext(ctx, s.yaraPath, args...)
	if targetFile != nil {
		cmd.ExtraFiles = []*os.File{targetFile}
	}
	output := &cappedBuffer{max: maxYaraOutputBytes}
	cmd.Stdout = output
	cmd.Stderr = output
	err := cmd.Run()

	if ctx.Err() == context.DeadlineExceeded {
		return nil, ErrTimeout
	}
	if output.Truncated() {
		return nil, ErrYaraOutputTooLarge
	}

	// YARA retourne 0 pour une exécution valide, avec ou sans match, et une
	// valeur non nulle pour une erreur de règle, d'entrée ou d'exécution.
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return nil, fmt.Errorf("yara exit %d: %s", exitErr.ExitCode(), strings.TrimSpace(output.String()))
		} else {
			return nil, fmt.Errorf("yara exec: %w", err)
		}
	}

	var alerts []Alert
	if output.Len() > 0 {
		matches := parseYaraTextOutput(output.String(), target)
		for _, m := range matches {
			alerts = append(alerts, yaraMatchToAlert(m, target)...)
		}
	}
	return alerts, nil
}

type cappedBuffer struct {
	mu        sync.Mutex
	buffer    bytes.Buffer
	max       int
	truncated bool
}

func (b *cappedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	written := len(p)
	remaining := b.max - b.buffer.Len()
	if remaining <= 0 {
		b.truncated = true
		return written, nil
	}
	if len(p) > remaining {
		p = p[:remaining]
		b.truncated = true
	}
	_, _ = b.buffer.Write(p)
	return written, nil
}

func (b *cappedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buffer.String()
}

func (b *cappedBuffer) Len() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buffer.Len()
}

func (b *cappedBuffer) Truncated() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.truncated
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
	// Real YARA -m -g format: rule_name [tags] [key="value"] target
	realRuleRegex := regexp.MustCompile(`^([a-zA-Z_][a-zA-Z0-9_]*)\s+\[([^]]*)\]\s+\[(.*)\]\s+(.+)$`)
	// Legacy/minimal format: "rule_name target"
	// Rule name: valid YARA identifier [a-zA-Z_][a-zA-Z0-9_]*
	// Target: path-like (starts with /, ./, ~/ or contains / or \)
	ruleNameRegex := regexp.MustCompile(`^([a-zA-Z_][a-zA-Z0-9_]*)\s+(.+)$`)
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

		if m := realRuleRegex.FindStringSubmatch(line); m != nil {
			if currentMatch != nil {
				results = append(results, *currentMatch)
			}
			currentMatch = &yaraTextMatch{
				RuleName: m[1],
				Tags:     splitYaraFields(m[2]),
				Target:   m[4],
				Meta:     parseYaraMetadata(m[3]),
			}
			continue
		}

		// Check for legacy rule match line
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

func splitYaraFields(value string) []string {
	var fields []string
	start := 0
	inQuotes := false
	escaped := false
	for i, char := range value {
		if escaped {
			escaped = false
			continue
		}
		if char == '\\' && inQuotes {
			escaped = true
			continue
		}
		if char == '"' {
			inQuotes = !inQuotes
			continue
		}
		if char == ',' && !inQuotes {
			if field := strings.TrimSpace(value[start:i]); field != "" {
				fields = append(fields, field)
			}
			start = i + 1
		}
	}
	if field := strings.TrimSpace(value[start:]); field != "" {
		fields = append(fields, field)
	}
	return fields
}

func parseYaraMetadata(value string) map[string]string {
	metadata := make(map[string]string)
	for _, field := range splitYaraFields(value) {
		key, rawValue, ok := strings.Cut(field, "=")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		rawValue = strings.TrimSpace(rawValue)
		if unquoted, err := strconv.Unquote(rawValue); err == nil {
			rawValue = unquoted
		}
		metadata[key] = rawValue
	}
	return metadata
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
// Resolves symlinks to prevent bypass via symlinks pointing outside allowed roots.
func (s *YaraScanner) validateTargetPath(path string) (string, error) {
	// Resolve symlinks to prevent bypass via symlinks
	absPath, err := filepath.EvalSymlinks(path)
	if err != nil {
		return "", fmt.Errorf("resolve scan target: %w", err)
	}
	absPath, err = filepath.Abs(absPath)
	if err != nil {
		return "", fmt.Errorf("absolute scan target: %w", err)
	}

	// Check if path is within any allowed scan root
	for _, root := range s.allowedScanRoots {
		// Also resolve symlinks in the allowed root
		absRoot, err := filepath.EvalSymlinks(root)
		if err != nil {
			continue
		}
		absRoot, err = filepath.Abs(absRoot)
		if err != nil {
			continue
		}
		// Check if path is within the allowed root
		rel, err := filepath.Rel(absRoot, absPath)
		if err != nil {
			continue
		}
		if rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return absPath, nil // Path is within allowed root
		}
	}
	return "", ErrPathNotAllowed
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
	resolvedRoot, err := filepath.EvalSymlinks(s.rulesDir)
	if err != nil {
		return nil, fmt.Errorf("resolve rules dir: %w", err)
	}
	resolvedRoot, err = filepath.Abs(resolvedRoot)
	if err != nil {
		return nil, fmt.Errorf("absolute rules dir: %w", err)
	}
	var rules []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if strings.HasSuffix(name, ".yar") || strings.HasSuffix(name, ".yara") {
			if !validRuleFileName.MatchString(name) {
				return nil, fmt.Errorf("%w: %s", ErrInvalidRuleName, name)
			}
			rulePath, err := filepath.EvalSymlinks(filepath.Join(s.rulesDir, name))
			if err != nil {
				return nil, fmt.Errorf("resolve yara rule %s: %w", name, err)
			}
			rulePath, err = filepath.Abs(rulePath)
			if err != nil {
				return nil, fmt.Errorf("absolute yara rule %s: %w", name, err)
			}
			rel, err := filepath.Rel(resolvedRoot, rulePath)
			if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
				return nil, fmt.Errorf("yara rule escapes rules directory: %s", name)
			}
			info, err := os.Stat(rulePath)
			if err != nil || !info.Mode().IsRegular() {
				return nil, fmt.Errorf("yara rule is not a regular file: %s", name)
			}
			rules = append(rules, rulePath)
		}
	}
	sort.Strings(rules)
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
