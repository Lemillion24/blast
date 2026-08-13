// Package security gère la détection de menaces :
// - Scan YARA des fichiers (via go-yara/CGO)
// - Règles comportementales custom (YAML)
// - Alertes et scoring de risque
package security

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"gopkg.in/yaml.v3"

	"github.com/Lemillion24/blast/internal/config"
)

// Alert représente une menace détectée.
type Alert struct {
	Timestamp time.Time
	Severity  string // "critical" | "high" | "medium" | "low"
	RuleName  string
	Target    string // fichier ou PID concerné
	Detail    string
	Source    string // "yara" | "behavior" | "network"
}

// Rule représente une règle de détection chargée.
type Rule struct {
	Name        string
	Source      string // "yara" | "yaml"
	Description string
	Severity    string
	Enabled     bool
}

// BehaviorRule est une règle comportementale définie en YAML.
type BehaviorRule struct {
	Name        string            `yaml:"name"`
	Description string            `yaml:"description"`
	Severity    string            `yaml:"severity"`
	Conditions  map[string]string `yaml:"conditions"`
	Action      string            `yaml:"action"` // "alert" | "kill" | "suspend"
}

// compiledBehaviorRule est une BehaviorRule avec ses regex pré-compilées.
type compiledBehaviorRule struct {
	BehaviorRule
	fileExtensionRe *regexp.Regexp // pré-compilée depuis conditions["file_extension"]
	processNameRe   *regexp.Regexp // pré-compilée depuis conditions["process_name"]
	fileSizeGt      int64          // pré-parsée depuis conditions["file_size_gt"]
	fileRule        bool
	networkRule     bool
	boolConditions  map[string]bool
	excludedPorts   map[int]struct{}
}

// validSeverities est la whitelist des niveaux de sévérité acceptés.
var validSeverities = map[string]bool{
	"critical": true, "high": true, "medium": true, "low": true, "info": true,
}

// validActions est la whitelist des actions acceptées.
var validActions = map[string]bool{
	"alert": true, "kill": true, "suspend": true,
}

// maxWalkFiles limite le nombre de fichiers scannés par Walk pour éviter les DoS.
const maxWalkFiles = 10000

// Scanner orchestre les différents moteurs de détection.
type Scanner struct {
	mu            sync.RWMutex
	rules         []Rule
	behaviorRules []compiledBehaviorRule
	rulesDir      string
	yaraScanner   *YaraScanner // sidecar YARA scanner
}

// NewScanner crée un scanner avec le répertoire de règles donné.
func NewScanner(rulesDir string, yaraCfg *config.YaraConfig) *Scanner {
	if strings.TrimSpace(rulesDir) == "" {
		rulesDir = "rules"
	}
	if yaraCfg == nil {
		yaraCfg = &config.YaraConfig{}
	}
	return &Scanner{
		rulesDir:    rulesDir,
		yaraScanner: NewYaraScannerFromConfig(yaraCfg),
	}
}

// safeCompileRegex compile un pattern avec validation anti-ReDoS :
// limite de longueur, interdiction des patterns à backtracing exponentiel.
func safeCompileRegex(pattern string) (*regexp.Regexp, error) {
	if len(pattern) > 200 {
		return nil, fmt.Errorf("pattern too long (%d chars, max 200)", len(pattern))
	}

	// Bloque les patterns à risque ReDoS : répétitions imbriquées
	if hasNestedQuantifiers(pattern) {
		return nil, fmt.Errorf("pattern contains nested quantifiers (potential ReDoS): %q", pattern)
	}

	re, err := regexp.Compile("^(" + pattern + ")$")
	if err != nil {
		return nil, err
	}
	return re, nil
}

// hasNestedQuantifiers détecte les patterns ReDoS comme (a+)+, (a*)*, (a|b)+, etc.
// Principe : un groupe quantifié (suivi de +, *, ?, {) contient soit :
// - un autre quantifieur à l'intérieur (a+)+
// - une alternance (|) à l'intérieur (a|b)+
func hasNestedQuantifiers(pattern string) bool {
	stack := make([]int, 0, 16)

	for i := 0; i < len(pattern); i++ {
		switch pattern[i] {
		case '(':
			stack = append(stack, i)
		case ')':
			if len(stack) == 0 {
				continue
			}
			openPos := stack[len(stack)-1]
			stack = stack[:len(stack)-1]

			groupIsQuantified := false
			quantPos := i + 1
			if quantPos < len(pattern) {
				switch pattern[quantPos] {
				case '+', '*', '?', '{':
					groupIsQuantified = true
				}
			}

			if !groupIsQuantified {
				continue
			}

			for j := openPos + 1; j < i; j++ {
				switch pattern[j] {
				case '+', '*', '?', '{', '|':
					return true
				}
			}
		}
	}
	return false
}

// compileRule valide et pré-compile les regex d'une BehaviorRule.
func compileRule(br BehaviorRule) (compiledBehaviorRule, error) {
	cr := compiledBehaviorRule{
		BehaviorRule:   br,
		boolConditions: make(map[string]bool),
		excludedPorts:  make(map[int]struct{}),
	}
	if strings.TrimSpace(br.Name) == "" {
		return cr, fmt.Errorf("nom de règle vide")
	}
	if len(br.Conditions) == 0 {
		return cr, fmt.Errorf("règle %q: aucune condition", br.Name)
	}

	// Valider severity
	if !validSeverities[strings.ToLower(br.Severity)] {
		return cr, fmt.Errorf("règle %q: severity invalide %q", br.Name, br.Severity)
	}

	// Valider action
	if br.Action != "" && !validActions[strings.ToLower(br.Action)] {
		return cr, fmt.Errorf("règle %q: action invalide %q", br.Name, br.Action)
	}

	// Pré-compiler file_extension regex avec safeCompile
	if pattern, ok := br.Conditions["file_extension"]; ok {
		re, err := safeCompileRegex(pattern)
		if err != nil {
			return cr, fmt.Errorf("règle %q: regex file_extension invalide: %w", br.Name, err)
		}
		cr.fileExtensionRe = re
	}

	// Pré-compiler process_name regex avec safeCompile
	if pattern, ok := br.Conditions["process_name"]; ok {
		re, err := safeCompileRegex(pattern)
		if err != nil {
			return cr, fmt.Errorf("règle %q: regex process_name invalide: %w", br.Name, err)
		}
		cr.processNameRe = re
	}

	// Pré-parser file_size_gt
	if sizeStr, ok := br.Conditions["file_size_gt"]; ok {
		size, err := strconv.ParseInt(sizeStr, 10, 64)
		if err != nil || size < 0 {
			return cr, fmt.Errorf("règle %q: file_size_gt non numérique %q", br.Name, sizeStr)
		}
		cr.fileSizeGt = size
	}

	for key, value := range br.Conditions {
		switch key {
		case "file_extension", "file_size_gt":
			cr.fileRule = true
		case "file_executable", "file_hidden", "file_in_tmp":
			parsed, err := strconv.ParseBool(strings.TrimSpace(value))
			if err != nil {
				return cr, fmt.Errorf("règle %q: %s doit être true ou false", br.Name, key)
			}
			cr.boolConditions[key] = parsed
			cr.fileRule = true
		case "process_name":
			cr.networkRule = true
		case "has_outbound_connection":
			parsed, err := strconv.ParseBool(strings.TrimSpace(value))
			if err != nil {
				return cr, fmt.Errorf("règle %q: %s doit être true ou false", br.Name, key)
			}
			cr.boolConditions[key] = parsed
			cr.networkRule = true
		case "connection_port_not_in":
			for _, rawPort := range strings.Split(value, ",") {
				port, err := strconv.Atoi(strings.TrimSpace(rawPort))
				if err != nil || port < 1 || port > 65535 {
					return cr, fmt.Errorf("règle %q: port invalide %q", br.Name, rawPort)
				}
				cr.excludedPorts[port] = struct{}{}
			}
			cr.networkRule = true
		default:
			return cr, fmt.Errorf("règle %q: condition inconnue %q", br.Name, key)
		}
	}
	if cr.fileRule && cr.networkRule {
		return cr, fmt.Errorf("règle %q: conditions fichier et réseau mélangées", br.Name)
	}

	return cr, nil
}

// LoadRules charge les règles YARA et YAML depuis le répertoire configuré.
// Les règles avec des regex invalides ou des champs incorrects sont rejetées.
func (s *Scanner) LoadRules() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.rules = nil
	s.behaviorRules = nil

	yamlDir := filepath.Join(s.rulesDir, "custom")
	entries, err := os.ReadDir(yamlDir)
	if err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("lecture répertoire règles: %w", err)
	}

	var loadErrors []string

	for _, entry := range entries {
		if filepath.Ext(entry.Name()) != ".yaml" && filepath.Ext(entry.Name()) != ".yml" {
			continue
		}
		path := filepath.Join(yamlDir, entry.Name())
		data, err := os.ReadFile(path)
		if err != nil {
			loadErrors = append(loadErrors, fmt.Sprintf("%s: %v", entry.Name(), err))
			continue
		}
		var br BehaviorRule
		if err := yaml.Unmarshal(data, &br); err != nil {
			loadErrors = append(loadErrors, fmt.Sprintf("%s: YAML invalide: %v", entry.Name(), err))
			continue
		}

		// Valider et pré-compiler
		cr, err := compileRule(br)
		if err != nil {
			loadErrors = append(loadErrors, err.Error())
			continue
		}

		s.behaviorRules = append(s.behaviorRules, cr)
		s.rules = append(s.rules, Rule{
			Name:        br.Name,
			Source:      "yaml",
			Description: br.Description,
			Severity:    br.Severity,
			Enabled:     true,
		})
	}

	// Load YARA rules if yara is available
	if s.yaraScanner != nil && s.yaraScanner.Available() {
		// Just verify rules directory exists and has .yar/.yara files
		yaraDir := filepath.Join(s.rulesDir, "yara")
		if yaraEntries, err := os.ReadDir(yaraDir); err == nil {
			hasRules := false
			for _, e := range yaraEntries {
				if !e.IsDir() && (strings.HasSuffix(e.Name(), ".yar") || strings.HasSuffix(e.Name(), ".yara")) {
					hasRules = true
					break
				}
			}
			if hasRules {
				s.rules = append(s.rules, Rule{
					Name:        "yara_ruleset",
					Source:      "yara",
					Description: "YARA rules from " + yaraDir,
					Severity:    "medium",
					Enabled:     true,
				})
			}
		}
	}

	if len(loadErrors) > 0 {
		return fmt.Errorf("erreurs chargement règles: %s", strings.Join(loadErrors, "; "))
	}
	return nil
}

// ScanFile analyse un fichier avec toutes les règles comportementales YAML.
func (s *Scanner) ScanFile(path string) ([]Alert, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var alerts []Alert

	info, err := os.Stat(path)
	if err != nil {
		return alerts, fmt.Errorf("stat %s: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return alerts, fmt.Errorf("scan refusé pour un fichier non régulier: %s", path)
	}

	for _, rule := range s.behaviorRules {
		if matchBehaviorRule(rule, path, info) {
			alerts = append(alerts, Alert{
				Timestamp: time.Now(),
				Severity:  rule.Severity,
				RuleName:  rule.Name,
				Target:    path,
				Detail:    rule.Description,
				Source:    "behavior",
			})
		}
	}

	// Détection générique : script exécutable (si aucune règle YAML ne l'a couvert)
	if filepath.Ext(path) == ".sh" && info.Mode()&0o111 != 0 {
		alreadyCovered := false
		for _, a := range alerts {
			if a.Target == path {
				alreadyCovered = true
				break
			}
		}
		if !alreadyCovered {
			alerts = append(alerts, Alert{
				Timestamp: time.Now(),
				Severity:  "medium",
				RuleName:  "executable_script",
				Target:    path,
				Detail:    "Script shell exécutable détecté",
				Source:    "behavior",
			})
		}
	}

	// YARA scan (sidecar)
	if s.yaraScanner != nil && s.yaraScanner.Available() {
		yaraAlerts, err := s.yaraScanner.ScanFile(path)
		if err != nil && err != ErrNoRules && err != ErrNoRulesDir {
			return alerts, fmt.Errorf("scan YARA %s: %w", path, err)
		}
		alerts = append(alerts, yaraAlerts...)
	}

	return alerts, nil
}

// matchBehaviorRule évalue les conditions pré-compilées d'une règle sur un fichier.
func matchBehaviorRule(rule compiledBehaviorRule, path string, info os.FileInfo) bool {
	if !rule.fileRule {
		return false
	}
	for key, value := range rule.Conditions {
		switch key {
		case "file_extension":
			if rule.fileExtensionRe != nil && !rule.fileExtensionRe.MatchString(filepath.Ext(path)) {
				return false
			}
		case "file_executable":
			if (info.Mode()&0o111 != 0) != rule.boolConditions[key] {
				return false
			}
		case "file_hidden":
			if strings.HasPrefix(filepath.Base(path), ".") != rule.boolConditions[key] {
				return false
			}
		case "file_in_tmp":
			cleanPath := filepath.Clean(path)
			inTmp := cleanPath == "/tmp" || strings.HasPrefix(cleanPath, "/tmp/") ||
				cleanPath == "/dev/shm" || strings.HasPrefix(cleanPath, "/dev/shm/") ||
				cleanPath == "/var/tmp" || strings.HasPrefix(cleanPath, "/var/tmp/")
			if inTmp != rule.boolConditions[key] {
				return false
			}
		case "file_size_gt":
			if info.Size() <= rule.fileSizeGt {
				return false
			}
		case "process_name", "has_outbound_connection", "connection_port_not_in":
			return false
		}
		_ = value
	}
	return true
}

// ScanConnections évalue les règles comportementales sur une connexion réseau.
// Utilise les regex pré-compilées pour la corrélation processus ↔ connexion.
func (s *Scanner) ScanConnections(processName string, remoteAddr string, remotePort int) []Alert {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var alerts []Alert

	for _, rule := range s.behaviorRules {
		if !rule.networkRule {
			continue
		}
		if hasOutbound, ok := rule.boolConditions["has_outbound_connection"]; ok && !hasOutbound {
			continue
		}
		if rule.processNameRe != nil && !rule.processNameRe.MatchString(processName) {
			continue
		}

		// Vérifier l'exclusion de ports
		if _, excluded := rule.excludedPorts[remotePort]; excluded {
			continue
		}

		alerts = append(alerts, Alert{
			Timestamp: time.Now(),
			Severity:  rule.Severity,
			RuleName:  rule.Name,
			Target:    processName,
			Detail:    fmt.Sprintf("%s → %s:%d", processName, remoteAddr, remotePort),
			Source:    "behavior",
		})
	}
	return alerts
}

// RulesLoadedMsg transporte les règles chargées depuis le disque.
type RulesLoadedMsg []Rule

// ScanResultMsg transporte les alertes issues d'un scan.
type ScanResultMsg []Alert

// SecurityErrorMsg signale un scan ou chargement incomplet au TUI.
type SecurityErrorMsg struct {
	Operation string
	Err       error
}

// LoadRulesCmd est la commande Bubbletea pour charger les règles.
func LoadRulesCmd() tea.Cmd {
	return LoadRulesForScannerCmd(NewScanner("rules", nil))
}

// LoadRulesForScannerCmd charge les règles du scanner injecté.
func LoadRulesForScannerCmd(scanner *Scanner) tea.Cmd {
	return func() tea.Msg {
		if scanner == nil {
			return SecurityErrorMsg{Operation: "load rules", Err: fmt.Errorf("scanner unavailable")}
		}
		if err := scanner.LoadRules(); err != nil {
			return SecurityErrorMsg{Operation: "load rules", Err: err}
		}
		return RulesLoadedMsg(scanner.Rules())
	}
}

// Rules retourne une copie des règles chargées.
func (s *Scanner) Rules() []Rule {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return append([]Rule(nil), s.rules...)
}

// QuickScanCmd lance un scan rapide sur /tmp et /dev/shm (zones à risque).
// Limité à maxWalkFiles fichiers pour éviter les scans infinis.
func QuickScanCmd() tea.Cmd {
	return QuickScanTargetsCmd(
		NewScanner("rules", nil),
		[]string{"/tmp", "/dev/shm", "/var/tmp"},
	)
}

// QuickScanTargetsCmd lance un scan avec le scanner et les cibles configurés.
func QuickScanTargetsCmd(scanner *Scanner, targets []string) tea.Cmd {
	return func() tea.Msg {
		if scanner == nil {
			return SecurityErrorMsg{Operation: "quick scan", Err: fmt.Errorf("scanner unavailable")}
		}
		if len(targets) == 0 {
			targets = []string{"/tmp", "/dev/shm", "/var/tmp"}
		}
		if err := scanner.LoadRules(); err != nil {
			return SecurityErrorMsg{Operation: "load rules", Err: err}
		}

		var allAlerts []Alert
		fileCount := 0

		for _, target := range targets {
			walkErr := filepath.Walk(target, func(path string, info os.FileInfo, err error) error {
				if err != nil {
					return err
				}
				if info == nil || info.IsDir() || !info.Mode().IsRegular() {
					return nil
				}
				fileCount++
				if fileCount > maxWalkFiles {
					return filepath.SkipAll
				}
				alerts, scanErr := scanner.ScanFile(path)
				if scanErr != nil {
					return scanErr
				}
				allAlerts = append(allAlerts, alerts...)
				return nil
			})
			if walkErr != nil {
				return SecurityErrorMsg{Operation: "quick scan", Err: walkErr}
			}
		}

		return ScanResultMsg(allAlerts)
	}
}
