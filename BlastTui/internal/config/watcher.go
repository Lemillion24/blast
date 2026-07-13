package config

import (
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
		RulesDir        string   `yaml:"rules_dir"`
		ScanOnStart     bool     `yaml:"scan_on_start"`
		QuickScanTargets []string `yaml:"quick_scan_targets"`
	} `yaml:"security"`

	Yara YaraConfig `yaml:"yara"`

	Forensic struct {
		ExportDir  string `yaml:"export_dir"`
		MaxEvents  int    `yaml:"max_events"`
	} `yaml:"forensic"`

	Alerts struct {
		NotifySend       bool   `yaml:"notify_send"`
		LogFile          string `yaml:"log_file"`
		MinLevelNotify   string `yaml:"min_level_notify"`
	} `yaml:"alerts"`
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
	var cfg Config
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// WatchConfig surveille un fichier YAML et appelle onChange à chaque modification.
// Retourne une fonction de nettoyage (stop watching).
func WatchConfig(path string, onChange func(*Config)) (func() error, error) {
	// 1. Charger config initiale
	cfg, err := LoadConfig(path)
	if err != nil {
		return nil, fmt.Errorf("config initiale: %w", err)
	}
	onChange(cfg)

	// 2. Watcher fsnotify
	watcher, err := fsnotify.NewWatcher()
	if err != nil {
		return nil, fmt.Errorf("watcher: %w", err)
	}

	// Watcher le répertoire (pas le fichier directement pour gérer rename)
	dir := filepath.Dir(path)
	if err := watcher.Add(dir); err != nil {
		watcher.Close()
		return nil, fmt.Errorf("watch dir: %w", err)
	}

	// Debounce : éviter double événement write+rename
	var lastEvent time.Time
	debounce := 200 * time.Millisecond

	go func() {
		for {
			select {
			case event, ok := <-watcher.Events:
				if !ok {
					return
				}
				// Filtrer seulement notre fichier
				if filepath.Clean(event.Name) != filepath.Clean(path) {
					continue
				}
				if event.Op&(fsnotify.Write|fsnotify.Create|fsnotify.Rename) == 0 {
					continue
				}
				// Debounce
				if time.Since(lastEvent) < debounce {
					continue
				}
				lastEvent = time.Now()

				// Recharger
				cfg, err := LoadConfig(path)
				if err != nil {
					// Log erreur mais ne pas crasher
					fmt.Printf("[CONFIG] Erreur reload: %v\n", err)
					continue
				}
				onChange(cfg)

			case err, ok := <-watcher.Errors:
				if !ok {
					return
				}
				fmt.Printf("[CONFIG] Watcher error: %v\n", err)
			}
		}
	}()

	return watcher.Close, nil
}