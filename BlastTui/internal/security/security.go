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
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"gopkg.in/yaml.v3"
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
// Elle décrit des patterns suspects (ex: process qui écoute sur un port > 1024
// et envoie plus de 10 Mo en moins d'une minute).
type BehaviorRule struct {
	Name        string            `yaml:"name"`
	Description string            `yaml:"description"`
	Severity    string            `yaml:"severity"`
	Conditions  map[string]string `yaml:"conditions"`
	Action      string            `yaml:"action"` // "alert" | "kill" | "suspend"
}

// Scanner orchestre les différents moteurs de détection.
type Scanner struct {
	rules         []Rule
	behaviorRules []BehaviorRule
	rulesDir      string
	// yaraScanner  *yara.Scanner  // décommenter quand CGO yara disponible
}

// NewScanner crée un scanner avec le répertoire de règles donné.
func NewScanner(rulesDir string) *Scanner {
	return &Scanner{rulesDir: rulesDir}
}

// LoadRules charge les règles YARA et YAML depuis le répertoire configuré.
func (s *Scanner) LoadRules() error {
	s.rules = nil

	// Charger les règles comportementales YAML
	yamlDir := filepath.Join(s.rulesDir, "custom")
	entries, err := os.ReadDir(yamlDir)
	if err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("lecture répertoire règles: %w", err)
	}

	for _, entry := range entries {
		if filepath.Ext(entry.Name()) != ".yaml" && filepath.Ext(entry.Name()) != ".yml" {
			continue
		}
		path := filepath.Join(yamlDir, entry.Name())
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		var br BehaviorRule
		if err := yaml.Unmarshal(data, &br); err != nil {
			continue
		}
		s.behaviorRules = append(s.behaviorRules, br)
		s.rules = append(s.rules, Rule{
			Name:        br.Name,
			Source:      "yaml",
			Description: br.Description,
			Severity:    br.Severity,
			Enabled:     true,
		})
	}

	// TODO Phase 3 : charger les règles YARA via go-yara
	// yaraDir := filepath.Join(s.rulesDir, "yara")
	// compiler, _ := yara.NewCompiler()
	// ... compiler.AddFile(f) pour chaque .yar ...
	// s.yaraScanner, _ = yara.NewScanner(compiler.GetRules())

	return nil
}

// ScanFile analyse un fichier avec toutes les règles comportementales YAML.
func (s *Scanner) ScanFile(path string) ([]Alert, error) {
	var alerts []Alert

	// TODO Phase 3 : scan YARA réel
	// matches, err := s.yaraScanner.ScanFile(path)
	// for _, m := range matches { alerts = append(alerts, yaraMatchToAlert(m, path)) }

	info, err := os.Stat(path)
	if err != nil {
		return alerts, nil
	}

	// Évaluer chaque règle comportementale YAML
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

	return alerts, nil
}

// matchBehaviorRule évalue les conditions d'une règle YAML sur un fichier.
// Conditions supportées :
//   - file_extension: ".sh|.py|.pl" (regex sur l'extension)
//   - file_executable: "true" (fichier avec bit d'exécution)
//   - file_hidden: "true" (nom commence par .)
//   - file_in_tmp: "true" (dans /tmp, /dev/shm, /var/tmp)
//   - file_size_gt: "1048576" (taille en bytes)
//   - process_name: "bash|sh|zsh" (regex, pour corrélation future)
func matchBehaviorRule(rule BehaviorRule, path string, info os.FileInfo) bool {
	for key, value := range rule.Conditions {
		switch key {
		case "file_extension":
			ext := filepath.Ext(path)
			matched, _ := regexp.MatchString("^("+value+")$", ext)
			if !matched {
				return false
			}
		case "file_executable":
			if value == "true" && info.Mode()&0o111 == 0 {
				return false
			}
		case "file_hidden":
			if value == "true" && !strings.HasPrefix(filepath.Base(path), ".") {
				return false
			}
		case "file_in_tmp":
			if value == "true" {
				inTmp := strings.HasPrefix(path, "/tmp") ||
					strings.HasPrefix(path, "/dev/shm") ||
					strings.HasPrefix(path, "/var/tmp")
				if !inTmp {
					return false
				}
			}
		case "file_size_gt":
			var threshold int64
			fmt.Sscanf(value, "%d", &threshold)
			if info.Size() <= threshold {
				return false
			}
		case "process_name", "has_outbound_connection", "connection_port_not_in":
			// Conditions réseau/process : pas évaluables sur un fichier seul,
			// évaluées séparément dans ScanConnections()
			continue
		default:
			// Condition inconnue — ignorer plutôt que bloquer
			continue
		}
	}
	return true
}

// ScanConnections évalue les règles comportementales qui impliquent
// une corrélation processus ↔ connexion réseau (ex: reverse shell detection).
func (s *Scanner) ScanConnections(processName string, remoteAddr string, remotePort int) []Alert {
	var alerts []Alert

	for _, rule := range s.behaviorRules {
		namePattern, hasName := rule.Conditions["process_name"]
		_, hasOutbound := rule.Conditions["has_outbound_connection"]

		if !hasName || !hasOutbound {
			continue
		}

		matched, _ := regexp.MatchString("^("+namePattern+")$", processName)
		if !matched {
			continue
		}

		// Vérifier l'exclusion de ports
		if excludePorts, ok := rule.Conditions["connection_port_not_in"]; ok {
			portStr := fmt.Sprintf("%d", remotePort)
			excluded := false
			for _, p := range strings.Split(excludePorts, ",") {
				if strings.TrimSpace(p) == portStr {
					excluded = true
					break
				}
			}
			if excluded {
				continue
			}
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

// LoadRulesCmd est la commande Bubbletea pour charger les règles.
func LoadRulesCmd() tea.Cmd {
	return func() tea.Msg {
		scanner := NewScanner("rules")
		if err := scanner.LoadRules(); err != nil {
			return RulesLoadedMsg(nil)
		}
		return RulesLoadedMsg(scanner.rules)
	}
}

// QuickScanCmd lance un scan rapide sur /tmp et /dev/shm (zones à risque).
func QuickScanCmd() tea.Cmd {
	return func() tea.Msg {
		scanner := NewScanner("rules")
		_ = scanner.LoadRules()

		var allAlerts []Alert
		targets := []string{"/tmp", "/dev/shm", "/var/tmp"}

		for _, target := range targets {
			_ = filepath.Walk(target, func(path string, info os.FileInfo, err error) error {
				if err != nil || info.IsDir() {
					return nil
				}
				alerts, _ := scanner.ScanFile(path)
				allAlerts = append(allAlerts, alerts...)
				return nil
			})
		}

		return ScanResultMsg(allAlerts)
	}
}
