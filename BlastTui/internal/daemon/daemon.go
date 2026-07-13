package daemon

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"runtime"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/Lemillion24/blast/internal/config"
	"github.com/Lemillion24/blast/internal/forensic"
	"github.com/Lemillion24/blast/internal/security"
)

type Daemon struct {
	mu           sync.RWMutex
	pidFile      string
	healthAddr   string
	store        *forensic.EventStore
	scanner      *security.Scanner
	server       *http.Server
	startTime    time.Time
	running      bool
	configPath   string
	muReload     sync.Mutex
	muConfig     sync.Mutex
	stopCancel   context.CancelFunc
	config       *config.Config
	configStop   func() error
}

type Config struct {
	PIDFile     string
	ConfigPath  string
	HTTPAddr    string
	ForensicDB  string
	YaraRules   string
}

// DefaultPIDFile returns the default PID file path.
func DefaultPIDFile() string {
	if os.Geteuid() == 0 {
		return "/var/run/blast.pid"
	}
	runtimeDir := os.Getenv("XDG_RUNTIME_DIR")
	if runtimeDir == "" {
		homeDir, _ := os.UserHomeDir()
		runtimeDir = homeDir + "/.local/run"
	}
	return runtimeDir + "/blast.pid"
}

// DefaultHealthAddr returns the default health check address.
func DefaultHealthAddr() string {
	return "127.0.0.1:8080"
}

// NewDaemon creates a new daemon instance.
func NewDaemon(pidFile, healthAddr, configPath string) (*Daemon, error) {
	forensicDB := "/var/lib/blast/forensic.db"
	if os.Geteuid() != 0 {
		homeDir, _ := os.UserHomeDir()
		forensicDB = homeDir + "/.local/share/blast/forensic.db"
	}

	// Ensure directory exists
	if err := os.MkdirAll(forensicDB[:len(forensicDB)-len("/forensic.db")], 0755); err != nil {
		return nil, fmt.Errorf("failed to create forensic db dir: %w", err)
	}

	// Load initial config
	var cfg *config.Config
	if configPath != "" {
		var err error
		cfg, err = config.LoadConfig(configPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[DAEMON] Warning: failed to load config: %v\n", err)
			cfg = &config.Config{}
		}
	} else {
		cfg = &config.Config{}
	}

	// Initialize forensic store
	store, err := forensic.NewEventStore(forensicDB)
	if err != nil {
		return nil, fmt.Errorf("failed to create forensic store: %w", err)
	}

	// Initialize security scanner with YARA config from config file
	yaraRulesDir := "rules/yara"
	allowedScanRoots := []string{"/tmp", "/var/tmp", "/home", "/root", "/opt", "/var"}
	if cfg != nil && cfg.Yara.RulesDir != "" {
		yaraRulesDir = cfg.Yara.RulesDir
	}
	if cfg != nil && len(cfg.Yara.AllowedScanRoots) > 0 {
		allowedScanRoots = cfg.Yara.AllowedScanRoots
	}

	scanner := security.NewScanner(yaraRulesDir, &config.YaraConfig{
		RulesDir:         yaraRulesDir,
		AllowedScanRoots: allowedScanRoots,
	})
	if err := scanner.LoadRules(); err != nil {
		return nil, fmt.Errorf("failed to load security rules: %w", err)
	}

	d := &Daemon{
		pidFile:    pidFile,
		healthAddr: healthAddr,
		store:      store,
		scanner:    scanner,
		configPath: configPath,
		config:     cfg,
		startTime:  time.Now(),
	}

	// Setup HTTP server for health endpoints
	mux := http.NewServeMux()
	mux.HandleFunc("/health", d.healthHandler)
	mux.HandleFunc("/healthz", d.healthzHandler)
	mux.HandleFunc("/metrics", d.metricsHandler)
	mux.HandleFunc("/config", d.configHandler)
	d.server = &http.Server{
		Addr:    healthAddr,
		Handler: mux,
	}

	return d, nil
}

// Start starts the daemon (blocking).
func (d *Daemon) Start() error {
	ctx, cancel := context.WithCancel(context.Background())
	d.stopCancel = cancel

	d.mu.Lock()
	d.running = true
	d.mu.Unlock()

	// Write PID file
	if err := d.writePIDFile(); err != nil {
		return fmt.Errorf("failed to write PID file: %w", err)
	}
	defer d.removePIDFile()

	// Start config watcher
	if d.configPath != "" {
		stop, err := config.WatchConfig(d.configPath, d.onConfigChange)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[DAEMON] Config watcher error: %v\n", err)
		} else {
			d.muConfig.Lock()
			d.configStop = stop
			d.muConfig.Unlock()
			fmt.Fprintf(os.Stderr, "[DAEMON] Config watcher started on %s\n", d.configPath)
		}
	}

	// Start HTTP server in background
	go func() {
		fmt.Fprintf(os.Stderr, "[DAEMON] Starting HTTP server on %s\n", d.server.Addr)
		if err := d.server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			fmt.Fprintf(os.Stderr, "Health server error: %v\n", err)
		}
		fmt.Fprintf(os.Stderr, "[DAEMON] HTTP server stopped\n")
	}()

	// Handle signals
	signalChan := make(chan os.Signal, 1)
	signal.Notify(signalChan, syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP)
	fmt.Fprintf(os.Stderr, "[DAEMON] Signal handling started, waiting for signals...\n")

	defer fmt.Fprintf(os.Stderr, "[DAEMON] Start() returning\n")

	for {
		select {
		case sig := <-signalChan:
			fmt.Fprintf(os.Stderr, "[DAEMON] Received signal: %v\n", sig)
			switch sig {
			case syscall.SIGTERM, syscall.SIGINT:
				return d.shutdown()
			case syscall.SIGHUP:
				d.reload()
			}
		case <-ctx.Done():
			fmt.Fprintf(os.Stderr, "[DAEMON] Context cancelled\n")
			return d.shutdown()
		}
	}
}

// Stop stops the daemon gracefully.
func (d *Daemon) Stop() error {
	d.mu.Lock()
	if !d.running {
		d.mu.Unlock()
		return nil
	}
	d.running = false
	d.mu.Unlock()

	// Stop config watcher
	d.muConfig.Lock()
	if d.configStop != nil {
		if err := d.configStop(); err != nil {
			fmt.Fprintf(os.Stderr, "[DAEMON] Config watcher stop error: %v\n", err)
		}
		d.configStop = nil
	}
	d.muConfig.Unlock()

	// Signal the Start() loop to exit
	if d.stopCancel != nil {
		d.stopCancel()
	}

	// Shutdown HTTP server gracefully
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := d.server.Shutdown(ctx); err != nil {
		return fmt.Errorf("server shutdown error: %w", err)
	}

	// Close forensic store
	if d.store != nil {
		d.store.Close()
	}

	d.removePIDFile()
	return nil
}

// IsRunning returns true if the daemon is running.
func (d *Daemon) IsRunning() bool {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.running
}

// GetPID returns the daemon's PID.
func (d *Daemon) GetPID() int {
	return os.Getpid()
}

func (d *Daemon) writePIDFile() error {
	pid := os.Getpid()
	return os.WriteFile(d.pidFile, []byte(strconv.Itoa(pid)), 0644)
}

func (d *Daemon) removePIDFile() {
	os.Remove(d.pidFile)
}

func (d *Daemon) shutdown() error {
	d.mu.Lock()
	defer d.mu.Unlock()

	if !d.running {
		return nil
	}
	d.running = false

	// Stop config watcher
	d.muConfig.Lock()
	if d.configStop != nil {
		if err := d.configStop(); err != nil {
			fmt.Fprintf(os.Stderr, "[DAEMON] Config watcher stop error: %v\n", err)
		}
		d.configStop = nil
	}
	d.muConfig.Unlock()

	// Shutdown HTTP server gracefully
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := d.server.Shutdown(ctx); err != nil {
		return fmt.Errorf("server shutdown error: %w", err)
	}

	// Close forensic store
	if d.store != nil {
		d.store.Close()
	}

	d.removePIDFile()
	return nil
}

// onConfigChange is called when the config file changes.
func (d *Daemon) onConfigChange(cfg *config.Config) {
	d.mu.Lock()
	d.config = cfg
	d.mu.Unlock()

	fmt.Fprintf(os.Stderr, "[DAEMON] Config reloaded from %s\n", d.configPath)

	// Reload YARA rules with new config
	if d.scanner != nil {
		if err := d.scanner.LoadRules(); err != nil {
			fmt.Fprintf(os.Stderr, "[DAEMON] Failed to reload YARA rules: %v\n", err)
		} else {
			fmt.Fprintf(os.Stderr, "[DAEMON] YARA rules reloaded successfully\n")
		}
	}
}

// Reload reloads the daemon configuration (called on SIGHUP).
func (d *Daemon) Reload() error {
	d.muReload.Lock()
	defer d.muReload.Unlock()

	fmt.Fprintf(os.Stderr, "[DAEMON] Manual reload triggered (SIGHUP)\n")

	// Reload config from file
	if d.configPath != "" {
		cfg, err := config.LoadConfig(d.configPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[DAEMON] Failed to reload config: %v\n", err)
			return err
		}
		d.onConfigChange(cfg)
	}

	// Reload scanner rules
	if d.scanner != nil {
		if err := d.scanner.LoadRules(); err != nil {
			fmt.Fprintf(os.Stderr, "[DAEMON] Failed to reload rules: %v\n", err)
			return err
		}
	}
	return nil
}

func (d *Daemon) reload() {
	d.muReload.Lock()
	defer d.muReload.Unlock()

	fmt.Fprintf(os.Stderr, "[DAEMON] Reloading configuration (SIGHUP)...\n")

	// Reload config from file
	if d.configPath != "" {
		cfg, err := config.LoadConfig(d.configPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[DAEMON] Failed to reload config: %v\n", err)
		} else {
			d.onConfigChange(cfg)
		}
	}

	// Reload scanner rules
	if d.scanner != nil {
		if err := d.scanner.LoadRules(); err != nil {
			fmt.Fprintf(os.Stderr, "[DAEMON] Failed to reload rules: %v\n", err)
		}
	}
}

// configHandler returns the current daemon configuration.
func (d *Daemon) configHandler(w http.ResponseWriter, r *http.Request) {
	d.mu.RLock()
	cfg := d.config
	d.mu.RUnlock()

	w.Header().Set("Content-Type", "application/json")
	if cfg != nil {
		_ = json.NewEncoder(w).Encode(cfg)
	} else {
		w.WriteHeader(http.StatusNotFound)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "no config loaded"})
	}
}

func (d *Daemon) healthHandler(w http.ResponseWriter, r *http.Request) {
	d.mu.RLock()
	running := d.running
	d.mu.RUnlock()

	if running {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("OK"))
	} else {
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte("Service Unavailable"))
	}
}

func (d *Daemon) healthzHandler(w http.ResponseWriter, r *http.Request) {
	d.mu.RLock()
	defer d.mu.RUnlock()

	status := map[string]interface{}{
		"status":      "healthy",
		"uptime":      time.Since(d.startTime).String(),
		"version":     "0.1.0-alpha",
		"timestamp":   time.Now().Format(time.RFC3339),
		"go_version":  runtime.Version(),
	}
	if !d.running {
		status["status"] = "unhealthy"
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(status)
}

func (d *Daemon) metricsHandler(w http.ResponseWriter, r *http.Request) {
	d.mu.RLock()
	defer d.mu.RUnlock()

	metrics := map[string]interface{}{
		"uptime_seconds": time.Since(d.startTime).Seconds(),
		"running":        d.running,
		"pid":            os.Getpid(),
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(metrics)
}