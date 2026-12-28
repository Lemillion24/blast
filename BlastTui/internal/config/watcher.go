package config

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/fsnotify/fsnotify"
	"gopkg.in/yaml.v3"
)

// Config représente la configuration BLAST (extensible)
type Config struct {
	App struct {
		LogLevel        string        `yaml:"log_level"`
		LogFile         string        `yaml:"log_file"`
		RefreshInterval time.Duration `yaml:"refresh_interval"`
		ConsentFile     string        `yaml:"consent_file"`
	} `yaml:"app"`

	Monitor struct {
		TopProcesses int    `yaml:"top_processes"`
		DiskPath     string `yaml:"disk_path"`
	} `yaml:"monitor"`

	Network struct {
		CaptureInterface string        `yaml:"capture_interface"`
		ResolveDNS       bool          `yaml:"resolve_dns"`
		DNSCacheTTL      time.Duration `yaml:"dns_cache_ttl"`
	} `yaml:"network"`

	Security struct {
		RulesDir         string   `yaml:"rules_dir"`
		ScanOnStart      bool     `yaml:"scan_on_start"`
		QuickScanTargets []string `yaml:"quick_scan_targets"`
	} `yaml:"security"`

	Yara YaraConfig `yaml:"yara"`

	Forensic struct {
		DBPath    string `yaml:"db_path"`
		ExportDir string `yaml:"export_dir"`
		MaxEvents int    `yaml:"max_events"`
	} `yaml:"forensic"`

	Alerts struct {
		NotifySend     bool   `yaml:"notify_send"`
		LogFile        string `yaml:"log_file"`
		MinLevelNotify string `yaml:"min_level_notify"`
	} `yaml:"alerts"`

	Agent AgentConfig `yaml:"agent"`
}

// AgentConfig configure la remontée des alertes vers l'agent IA.
type AgentConfig struct {
	URL    string `yaml:"url"`
	APIKey string `yaml:"api_key" json:"-"`
}

// AlertsConfig holds alerts configuration
type AlertsConfig struct {
	NotifySend     bool   `yaml:"notify_send"`
	LogFile        string `yaml:"log_file"`
	MinLevelNotify string `yaml:"min_level_notify"`
}

// YaraConfig représente la configuration YARA
type YaraConfig struct {
	BinaryPath       string   `yaml:"binary_path"`        // chemin absolu vers binaire yara (vide = auto-detect)
	RulesDir         string   `yaml:"rules_dir"`          // répertoire des règles YARA (.yar, .yara)
	AllowedScanRoots []string `yaml:"allowed_scan_roots"` // répertoires autorisés pour scan
}

// LoadConfig charge et parse le YAML
func LoadConfig(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	cfg := DefaultConfig()
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	if err := decoder.Decode(cfg); err != nil {
		return nil, err
	}
	if cfg.App.RefreshInterval < 250*time.Millisecond {
		return nil, fmt.Errorf("app.refresh_interval must be at least 250ms")
	}
	if cfg.Monitor.TopProcesses < 1 || cfg.Monitor.TopProcesses > 100 {
		return nil, fmt.Errorf("monitor.top_processes must be between 1 and 100")
	}
	if cfg.Forensic.MaxEvents < 1 || cfg.Forensic.MaxEvents > 10000 {
		return nil, fmt.Errorf("forensic.max_events must be between 1 and 10000")
	}
	return cfg, nil
}

// DefaultConfig fournit un comportement cohérent même sans fichier de configuration.
func DefaultConfig() *Config {
	cfg := &Config{}
	cfg.App.LogLevel = "info"
	cfg.App.LogFile = "logs/blast.log"
	cfg.App.RefreshInterval = time.Second
	cfg.App.ConsentFile = "data/consent.json"
	cfg.Monitor.TopProcesses = 15
	cfg.Monitor.DiskPath = "/"
	cfg.Network.CaptureInterface = "any"
	cfg.Network.ResolveDNS = true
	cfg.Network.DNSCacheTTL = 5 * time.Minute
	cfg.Security.RulesDir = "rules"
	cfg.Security.QuickScanTargets = []string{"/tmp", "/dev/shm", "/var/tmp"}
	cfg.Yara.RulesDir = "rules/yara"
	cfg.Yara.AllowedScanRoots = []string{"/tmp", "/dev/shm", "/var/tmp", "/home", "/opt"}
	cfg.Forensic.DBPath = "data/forensic.db"
	cfg.Forensic.ExportDir = "exports"
	cfg.Forensic.MaxEvents = 500
	cfg.Alerts.NotifySend = true
	cfg.Alerts.LogFile = "logs/blast_alerts.log"
	cfg.Alerts.MinLevelNotify = "high"
	return cfg
}

// WatchConfig surveille un fichier YAML et appelle onChange à chaque modification.
// Retourne une fonction de nettoyage (stop watching).
func WatchConfig(path string, onChange func(*Config)) (func() error, error) {
	if onChange == nil {
		return nil, fmt.Errorf("config watcher callback is required")
	}
	absPath, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("absolute config path: %w", err)
	}

	// Watch the directory first so that no update is lost between the initial
	// read and watcher registration (including atomic rename-based editors).
	watcher, err := fsnotify.NewWatcher()
	if err != nil {
		return nil, fmt.Errorf("watcher: %w", err)
	}

	// Watcher le répertoire (pas le fichier directement pour gérer rename)
	dir := filepath.Dir(absPath)
	if err := watcher.Add(dir); err != nil {
		_ = watcher.Close()
		return nil, fmt.Errorf("watch dir: %w", err)
	}
	cfg, err := LoadConfig(absPath)
	if err != nil {
		_ = watcher.Close()
		return nil, fmt.Errorf("config initiale: %w", err)
	}
	onChange(cfg)

	go func() {
		const debounce = 200 * time.Millisecond
		var timer *time.Timer
		var timerC <-chan time.Time
		defer func() {
			if timer != nil {
				timer.Stop()
			}
		}()

		scheduleReload := func() {
			if timer == nil {
				timer = time.NewTimer(debounce)
				timerC = timer.C
				return
			}
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			timer.Reset(debounce)
			timerC = timer.C
		}

		for {
			select {
			case event, ok := <-watcher.Events:
				if !ok {
					return
				}
				// Filtrer seulement notre fichier
				eventPath, err := filepath.Abs(event.Name)
				if err != nil || filepath.Clean(eventPath) != filepath.Clean(absPath) {
					continue
				}
				if event.Op&(fsnotify.Write|fsnotify.Create|fsnotify.Rename) == 0 {
					continue
				}
				scheduleReload()

			case <-timerC:
				timerC = nil
				cfg, err := LoadConfig(absPath)
				if err != nil {
					continue
				}
				onChange(cfg)
			case _, ok := <-watcher.Errors:
				if !ok {
					return
				}
			}
		}
	}()

	return watcher.Close, nil
}
