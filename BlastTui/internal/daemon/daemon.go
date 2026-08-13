package daemon

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/Lemillion24/blast/internal/agentapi"
	"github.com/Lemillion24/blast/internal/config"
	"github.com/Lemillion24/blast/internal/forensic"
	"github.com/Lemillion24/blast/internal/monitor"
	"github.com/Lemillion24/blast/internal/network"
	"github.com/Lemillion24/blast/internal/security"
)

type Daemon struct {
	mu             sync.RWMutex
	pidFile        string
	healthAddr     string
	store          *forensic.EventStore
	scanner        *security.Scanner
	server         *http.Server
	startTime      time.Time
	running        bool
	configPath     string
	muReload       sync.Mutex
	muConfig       sync.Mutex
	stopCancel     context.CancelFunc
	config         *config.Config
	configStop     func() error
	wg             sync.WaitGroup
	eventsStored   atomic.Uint64
	collectFails   atomic.Uint64
	alertCooldown  map[string]time.Time
	storeCloseOnce sync.Once
	storeCloseErr  error
	agent          *agentapi.BreakerClient
	agentCloseOnce sync.Once
}

type Config struct {
	PIDFile    string
	ConfigPath string
	HTTPAddr   string
	ForensicDB string
	YaraRules  string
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
	if addr := os.Getenv("BLAST_DAEMON_HEALTH_ADDR"); addr != "" {
		return addr
	}
	return "127.0.0.1:9090"
}

// NewDaemon creates a new daemon instance.
func NewDaemon(pidFile, healthAddr, configPath string) (*Daemon, error) {
	// Load initial config
	cfg := config.DefaultConfig()
	if configPath != "" {
		var err error
		cfg, err = config.LoadConfig(configPath)
		if err != nil {
			return nil, fmt.Errorf("load daemon config: %w", err)
		}
	}
	forensicDB := os.Getenv("BLAST_FORENSIC_DB")
	if forensicDB == "" {
		forensicDB = cfg.Forensic.DBPath
	}
	if forensicDB == "" {
		forensicDB = "/var/lib/blast/forensic.db"
		if os.Geteuid() != 0 {
			homeDir, _ := os.UserHomeDir()
			forensicDB = filepath.Join(homeDir, ".local", "share", "blast", "forensic.db")
		}
	}
	if err := os.MkdirAll(filepath.Dir(forensicDB), 0o750); err != nil {
		return nil, fmt.Errorf("create forensic db dir: %w", err)
	}

	// Initialize forensic store
	store, err := forensic.NewEventStore(forensicDB)
	if err != nil {
		return nil, fmt.Errorf("failed to create forensic store: %w", err)
	}

	// Initialize security scanner with YARA config from config file
	scanner := security.NewScanner(cfg.Security.RulesDir, &cfg.Yara)
	if err := scanner.LoadRules(); err != nil {
		_ = store.Close()
		return nil, fmt.Errorf("failed to load security rules: %w", err)
	}

	// Agent IA : URL et clé depuis la config, surchargées par l'environnement.
	if url := os.Getenv("BLAST_AGENT_URL"); url != "" {
		cfg.Agent.URL = url
	}
	if key := os.Getenv("BLAST_API_KEY"); key != "" {
		cfg.Agent.APIKey = key
	}
	var agentClient *agentapi.BreakerClient
	if cfg.Agent.URL != "" {
		agentClient = agentapi.NewBreakerClientWithKey(cfg.Agent.URL, cfg.Agent.APIKey, agentapi.BreakerConfig{})
		if err := agentClient.ConfigErr(); err != nil {
			fmt.Fprintf(os.Stderr, "[DAEMON] Agent IA ignoré (config invalide): %v\n", err)
			agentClient.Close()
			agentClient = nil
		}
	}

	d := &Daemon{
		pidFile:       pidFile,
		healthAddr:    healthAddr,
		store:         store,
		scanner:       scanner,
		configPath:    configPath,
		config:        cfg,
		startTime:     time.Now(),
		alertCooldown: make(map[string]time.Time),
		agent:         agentClient,
	}

	// Setup HTTP server for health endpoints
	mux := http.NewServeMux()
	mux.HandleFunc("/health", d.healthHandler)
	mux.HandleFunc("/healthz", d.healthzHandler)
	mux.HandleFunc("/metrics", d.metricsHandler)
	// NOTE: /config a été retiré : il exposait des chemins internes
	// (racines d'analyse, répertoires de règles, cibles) sans authentification.
	d.server = &http.Server{
		Addr:              healthAddr,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	return d, nil
}

// Start starts the daemon (blocking).
func (d *Daemon) Start() error {
	ctx, cancel := context.WithCancel(context.Background())

	// Write PID file
	if err := d.writePIDFile(); err != nil {
		cancel()
		_ = d.closeStore()
		return fmt.Errorf("failed to write PID file: %w", err)
	}
	defer d.removePIDFile()
	d.mu.Lock()
	d.stopCancel = cancel
	d.running = true
	cfg := d.config
	d.mu.Unlock()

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

	d.wg.Add(1)
	go d.collectLoop(ctx)
	if cfg != nil && cfg.Security.ScanOnStart {
		d.wg.Add(1)
		go d.scanTargets(ctx, cfg.Security.QuickScanTargets)
	}

	listener, err := net.Listen("tcp", d.server.Addr)
	if err != nil {
		_ = d.shutdown()
		return fmt.Errorf("listen health endpoint %s: %w", d.server.Addr, err)
	}
	listenAddr := listener.Addr().String()
	serverErrors := make(chan error, 1)

	// Start HTTP server in background
	go func() {
		fmt.Fprintf(os.Stderr, "[DAEMON] Starting HTTP server on %s\n", listenAddr)
		if err := d.server.Serve(listener); err != nil && err != http.ErrServerClosed {
			fmt.Fprintf(os.Stderr, "Health server error: %v\n", err)
			serverErrors <- err
		}
		fmt.Fprintf(os.Stderr, "[DAEMON] HTTP server stopped\n")
	}()

	// Handle signals
	signalChan := make(chan os.Signal, 1)
	signal.Notify(signalChan, syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP)
	defer signal.Stop(signalChan)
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
		case err := <-serverErrors:
			_ = d.shutdown()
			return fmt.Errorf("health server stopped: %w", err)
		}
	}
}

// Stop stops the daemon gracefully.
func (d *Daemon) Stop() error {
	return d.shutdown()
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
	if err := os.MkdirAll(filepath.Dir(d.pidFile), 0o750); err != nil {
		return err
	}
	pid := os.Getpid()
	f, err := os.OpenFile(d.pidFile, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o640)
	if err != nil {
		return fmt.Errorf("create exclusive PID file: %w", err)
	}
	created := true
	defer func() {
		_ = f.Close()
		if created {
			_ = os.Remove(d.pidFile)
		}
	}()
	if _, err := f.WriteString(strconv.Itoa(pid)); err != nil {
		return fmt.Errorf("write PID file: %w", err)
	}
	if err := f.Sync(); err != nil {
		return fmt.Errorf("sync PID file: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close PID file: %w", err)
	}
	created = false
	return nil
}

func (d *Daemon) removePIDFile() {
	data, err := os.ReadFile(d.pidFile)
	if err != nil || strings.TrimSpace(string(data)) != strconv.Itoa(os.Getpid()) {
		return
	}
	_ = os.Remove(d.pidFile)
}

func (d *Daemon) shutdown() error {
	d.mu.Lock()
	if !d.running {
		d.mu.Unlock()
		return d.closeStore()
	}
	d.running = false
	stopCancel := d.stopCancel
	d.stopCancel = nil
	d.mu.Unlock() // release BEFORE server.Shutdown
	if stopCancel != nil {
		stopCancel()
	}

	// Stop config watcher
	d.muConfig.Lock()
	if d.configStop != nil {
		if err := d.configStop(); err != nil {
			fmt.Fprintf(os.Stderr, "[DAEMON] Config watcher stop error: %v\n", err)
		}
		d.configStop = nil
	}
	d.muConfig.Unlock()
	d.wg.Wait()

	// Close agent client (drain la queue du circuit breaker)
	d.closeAgentClient()

	// Shutdown HTTP server gracefully
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := d.server.Shutdown(ctx); err != nil {
		return fmt.Errorf("server shutdown error: %w", err)
	}

	// Close forensic store
	storeErr := d.closeStore()

	d.removePIDFile()
	return storeErr
}

func (d *Daemon) closeStore() error {
	d.storeCloseOnce.Do(func() {
		if d.store != nil {
			d.storeCloseErr = d.store.Close()
		}
	})
	return d.storeCloseErr
}

// onConfigChange is called when the config file changes.
func (d *Daemon) onConfigChange(cfg *config.Config) {
	newScanner := security.NewScanner(cfg.Security.RulesDir, &cfg.Yara)
	if err := newScanner.LoadRules(); err != nil {
		fmt.Fprintf(os.Stderr, "[DAEMON] Failed to reload security rules: %v\n", err)
		return
	}
	d.mu.Lock()
	d.config = cfg
	d.scanner = newScanner
	d.mu.Unlock()

	fmt.Fprintf(os.Stderr, "[DAEMON] Config reloaded from %s\n", d.configPath)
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

}

func (d *Daemon) collectLoop(ctx context.Context) {
	defer d.wg.Done()
	for {
		d.collectOnce(ctx)

		d.mu.RLock()
		interval := time.Second
		if d.config != nil && d.config.App.RefreshInterval > 0 {
			interval = d.config.App.RefreshInterval
		}
		d.mu.RUnlock()
		if interval < 5*time.Second {
			interval = 5 * time.Second
		}

		timer := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

func (d *Daemon) collectOnce(ctx context.Context) {
	d.mu.RLock()
	cfg := d.config
	scanner := d.scanner
	d.mu.RUnlock()
	if cfg == nil {
		return
	}

	stats, err := monitor.CollectWithOptions(cfg.Monitor.DiskPath, cfg.Monitor.TopProcesses)
	if err != nil {
		d.collectFails.Add(1)
	}
	if stats.MemTotal > 0 || stats.DiskTotal > 0 || len(stats.TopProcesses) > 0 {
		detail, marshalErr := json.Marshal(map[string]any{
			"cpu_percent":  stats.CPUPercent,
			"memory_used":  stats.MemUsed,
			"memory_total": stats.MemTotal,
			"disk_used":    stats.DiskUsed,
			"disk_total":   stats.DiskTotal,
		})
		if marshalErr != nil || d.recordEvent(ctx, forensic.Event{
			Timestamp: time.Now().UTC(), Type: "INFO", Source: "monitor",
			Severity: "info", Detail: string(detail),
		}) != nil {
			d.collectFails.Add(1)
		}
	}

	connections, networkErr := network.ListConnectionsWithOptions(false)
	if networkErr != nil {
		d.collectFails.Add(1)
	}
	for _, connection := range connections {
		if scanner == nil || connection.RemoteAddr == "" {
			continue
		}
		host, portText, err := net.SplitHostPort(connection.RemoteAddr)
		if err != nil {
			continue
		}
		port, err := strconv.Atoi(portText)
		if err != nil {
			continue
		}
		for _, alert := range scanner.ScanConnections(connection.ProcessName, host, port) {
			if err := d.recordSecurityAlert(ctx, alert); err != nil {
				d.collectFails.Add(1)
			}
		}
	}
}

func (d *Daemon) scanTargets(ctx context.Context, targets []string) {
	defer d.wg.Done()
	d.mu.RLock()
	scanner := d.scanner
	d.mu.RUnlock()
	if scanner == nil {
		return
	}

	fileCount := 0
	for _, target := range targets {
		_ = filepath.Walk(target, func(path string, info os.FileInfo, walkErr error) error {
			if ctx.Err() != nil || fileCount >= 10000 {
				return filepath.SkipAll
			}
			if walkErr != nil || info == nil || info.IsDir() || !info.Mode().IsRegular() {
				return nil
			}
			fileCount++
			found, err := scanner.ScanFile(path)
			if err != nil {
				d.collectFails.Add(1)
				return nil
			}
			for _, alert := range found {
				if err := d.recordSecurityAlert(ctx, alert); err != nil {
					d.collectFails.Add(1)
				}
			}
			return nil
		})
	}
}

func (d *Daemon) recordSecurityAlert(ctx context.Context, alert security.Alert) error {
	key := alert.RuleName + "|" + alert.Target + "|" + alert.Detail
	now := time.Now()
	d.mu.Lock()
	if last, ok := d.alertCooldown[key]; ok && now.Sub(last) < 30*time.Second {
		d.mu.Unlock()
		return nil
	}
	d.alertCooldown[key] = now
	if len(d.alertCooldown) > 2000 {
		for alertKey, timestamp := range d.alertCooldown {
			if now.Sub(timestamp) >= 30*time.Second {
				delete(d.alertCooldown, alertKey)
			}
		}
	}
	d.mu.Unlock()
	err := d.recordEvent(ctx, forensic.Event{
		Timestamp: alert.Timestamp,
		Type:      "ALERT",
		Source:    alert.Source,
		Severity:  alert.Severity,
		Detail:    fmt.Sprintf("[%s] %s: %s", alert.RuleName, alert.Target, alert.Detail),
	})
	d.forwardSecurityAlert(alert)
	return err
}

// forwardSecurityAlert remonte l'alerte vers l'agent IA (non-bloquant).
func (d *Daemon) forwardSecurityAlert(alert security.Alert) {
	d.mu.RLock()
	agent := d.agent
	d.mu.RUnlock()
	if agent == nil {
		return
	}
	agent.SendSecurityEvent(agentapi.SecurityEvent{
		Alerts: []agentapi.Alert{{
			Severity: alert.Severity,
			RuleName: alert.RuleName,
			Target:   alert.Target,
			Detail:   alert.Detail,
			Source:   alert.Source,
		}},
	})
}

func (d *Daemon) closeAgentClient() {
	d.agentCloseOnce.Do(func() {
		d.mu.RLock()
		agent := d.agent
		d.mu.RUnlock()
		if agent != nil {
			agent.Close()
		}
	})
}

func (d *Daemon) recordEvent(ctx context.Context, event forensic.Event) error {
	if d.store == nil {
		return fmt.Errorf("forensic store unavailable")
	}
	insertCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	if err := d.store.Insert(insertCtx, event); err != nil {
		return err
	}
	d.eventsStored.Add(1)
	return nil
}

// healthHandler returns the daemon health status.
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
	running := d.running
	d.mu.RUnlock()

	status := map[string]interface{}{
		"status":     "healthy",
		"uptime":     time.Since(d.startTime).String(),
		"version":    "0.1.0-alpha",
		"timestamp":  time.Now().Format(time.RFC3339),
		"go_version": runtime.Version(),
	}
	w.Header().Set("Content-Type", "application/json")
	if !running {
		status["status"] = "unhealthy"
		w.WriteHeader(http.StatusServiceUnavailable)
	}
	_ = json.NewEncoder(w).Encode(status)
}

func (d *Daemon) metricsHandler(w http.ResponseWriter, r *http.Request) {
	d.mu.RLock()
	defer d.mu.RUnlock()

	metrics := map[string]interface{}{
		"uptime_seconds":   time.Since(d.startTime).Seconds(),
		"running":          d.running,
		"pid":              os.Getpid(),
		"events_stored":    d.eventsStored.Load(),
		"collect_failures": d.collectFails.Load(),
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(metrics)
}
