package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Lemillion24/blast/internal/agentapi"
	"github.com/Lemillion24/blast/internal/alerts"
	"github.com/Lemillion24/blast/internal/config"
	"github.com/Lemillion24/blast/internal/daemon"
	"github.com/Lemillion24/blast/internal/forensic"
	"github.com/Lemillion24/blast/internal/security"
	"github.com/Lemillion24/blast/internal/tui/app"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/spf13/cobra"
)

var (
	daemonMode  bool
	configPath  string
	logLevel    string
	pidFilePath string
	jsonOutput  bool
	version     = "dev"
)

func main() {
	if err := rootCmd.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

var rootCmd = &cobra.Command{
	Use:   "blast",
	Short: "BLAST — Security monitoring, audit & forensic TUI",
	Long: `BLAST est un outil de monitoring système orienté sécurité.
Il combine surveillance temps réel, analyse YARA, capture réseau
et forensic dans une interface TUI (Terminal User Interface).`,
	RunE: func(cmd *cobra.Command, args []string) error {
		if daemonMode {
			return runDaemon()
		}
		return runTUI(cmd.Flags().Changed("log-level"))
	},
}

func init() {
	rootCmd.PersistentFlags().BoolVarP(&daemonMode, "daemon", "d", false, "Lancer BLAST en mode daemon (arrière-plan)")
	rootCmd.PersistentFlags().StringVarP(&configPath, "config", "c", "config/blast.yaml", "Chemin vers le fichier de configuration")
	rootCmd.PersistentFlags().StringVarP(&logLevel, "log-level", "l", "info", "Niveau de log (debug, info, warn, error)")

	// Daemon control flags
	rootCmd.PersistentFlags().StringVar(&pidFilePath, "pid-file", "", "Chemin vers le fichier PID (défaut: /var/run/blast.pid ou $XDG_RUNTIME_DIR/blast.pid)")
	rootCmd.PersistentFlags().BoolVar(&jsonOutput, "json", false, "Sortie JSON pour le scripting")

	rootCmd.AddCommand(versionCmd)
	rootCmd.AddCommand(scanCmd)
	rootCmd.AddCommand(startCmd)
	rootCmd.AddCommand(stopCmd)
	rootCmd.AddCommand(statusCmd)
	rootCmd.AddCommand(reloadCmd)
}

// runTUI lance l'interface TUI interactive.
func runTUI(logLevelOverridden bool) error {
	// Charger config initiale
	cfg, err := config.LoadConfig(configPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[CONFIG] %v; valeurs par défaut utilisées\n", err)
		cfg = config.DefaultConfig()
	}
	if logLevelOverridden {
		cfg.App.LogLevel = logLevel
	}

	// Initialiser les dépendances
	alertChan := make(chan alerts.Notification, 64)

	// Initialiser le gestionnaire d'alertes
	alertManager, err := alerts.NewManagerWithConfig(
		cfg.Alerts.LogFile,
		alertChan,
		cfg.Alerts.NotifySend,
		alerts.ParseLevel(cfg.Alerts.MinLevelNotify),
	)
	if err != nil {
		return fmt.Errorf("erreur initialisation alert manager: %w", err)
	}

	// Scanner pour la corrélation réseau
	scanner := security.NewScanner(cfg.Security.RulesDir, &cfg.Yara)
	_ = scanner.LoadRules()

	if err := os.MkdirAll(filepath.Dir(cfg.Forensic.DBPath), 0o750); err != nil {
		_ = alertManager.Close()
		return fmt.Errorf("création répertoire forensic: %w", err)
	}
	eventStore, err := forensic.NewEventStore(cfg.Forensic.DBPath)
	if err != nil {
		_ = alertManager.Close()
		return fmt.Errorf("initialisation base forensic: %w", err)
	}

	// Client IA Agent avec circuit breaker
	agentClient := agentapi.NewBreakerClient("", agentapi.BreakerConfig{})

	// Créer l'AppModel avec injection de dépendances
	deps := app.Dependencies{
		AlertManager: alertManager,
		AlertChan:    alertChan,
		Scanner:      scanner,
		AgentClient:  agentClient,
		EventStore:   eventStore,
		Config:       cfg,
		ConfigPath:   configPath,
	}

	model := app.NewAppModel(deps)

	p := tea.NewProgram(
		model,
		tea.WithAltScreen(),
		tea.WithMouseCellMotion(),
	)

	// Set program reference so config watcher can send messages to event loop
	model.SetProgram(p)
	model.StartConfigWatcher()

	// Wrap Run in recovery to catch panics with full context
	var runErr error
	func() {
		defer func() {
			if r := recover(); r != nil {
				buf := make([]byte, 4096)
				n := runtime.Stack(buf, false)
				fmt.Fprintf(os.Stderr, "\n=== PANIC in tea.Program.Run ===\n%s\n", buf[:n])
				runErr = fmt.Errorf("panic: %v", r)
			}
		}()
		_, runErr = p.Run()
	}()
	// Nettoyage
	if alertManager != nil {
		_ = alertManager.Close()
	}
	close(alertChan)
	if agentClient != nil {
		agentClient.Close()
	}
	_ = model.Close()
	_ = eventStore.Close()
	return runErr
}

// runDaemon lance BLAST en mode daemon (service arrière-plan).
func runDaemon() error {
	fmt.Println("Lancement de BLAST en mode daemon...")

	// Determine PID file path
	pidFile := pidFilePath
	if pidFile == "" {
		pidFile = daemon.DefaultPIDFile()
	}

	// Determine health address
	healthAddr := daemon.DefaultHealthAddr()

	// Create and start daemon
	d, err := daemon.NewDaemon(pidFile, healthAddr, configPath)
	if err != nil {
		return fmt.Errorf("failed to create daemon: %w", err)
	}

	if err := d.Start(); err != nil {
		return fmt.Errorf("failed to start daemon: %w", err)
	}
	return nil
}

// daemonControl reads PID from file and sends signal
func daemonControl(sig os.Signal) error {
	pidFile := pidFilePath
	if pidFile == "" {
		pidFile = daemon.DefaultPIDFile()
	}

	data, err := os.ReadFile(pidFile)
	if err != nil {
		if os.IsNotExist(err) {
			return fmt.Errorf("daemon not running (PID file not found: %s)", pidFile)
		}
		return fmt.Errorf("failed to read PID file: %w", err)
	}

	pidStr := strings.TrimSpace(string(data))
	pid, err := strconv.Atoi(pidStr)
	if err != nil {
		return fmt.Errorf("invalid PID in file: %w", err)
	}

	process, err := os.FindProcess(pid)
	if err != nil {
		return fmt.Errorf("process not found: %w", err)
	}
	if err := validateDaemonProcess(pid); err != nil {
		return err
	}

	err = process.Signal(sig)
	if err != nil {
		return fmt.Errorf("failed to send signal: %w", err)
	}

	return nil
}

func validateDaemonProcess(pid int) error {
	currentExecutable, err := os.Executable()
	if err != nil {
		return fmt.Errorf("resolve BLAST executable: %w", err)
	}
	currentInfo, err := os.Stat(currentExecutable)
	if err != nil {
		return fmt.Errorf("stat BLAST executable: %w", err)
	}
	runningInfo, err := os.Stat(fmt.Sprintf("/proc/%d/exe", pid))
	if err != nil {
		return fmt.Errorf("refuse daemon signal: inspect PID %d executable: %w", pid, err)
	}
	if !os.SameFile(currentInfo, runningInfo) {
		return fmt.Errorf("refuse daemon signal: PID %d is not this BLAST executable", pid)
	}
	cmdline, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
	if err != nil {
		return fmt.Errorf("refuse daemon signal: inspect PID %d command: %w", pid, err)
	}
	if !isDaemonCommandLine(cmdline) {
		return fmt.Errorf("refuse daemon signal: PID %d is not running in daemon mode", pid)
	}
	return nil
}

func isDaemonCommandLine(cmdline []byte) bool {
	for _, argument := range strings.Split(string(cmdline), "\x00") {
		if argument == "--daemon" || argument == "-d" {
			return true
		}
	}
	return false
}

// DaemonStatus represents the daemon status for JSON output
type DaemonStatus struct {
	Running   bool   `json:"running"`
	PID       int    `json:"pid,omitempty"`
	Uptime    string `json:"uptime,omitempty"`
	PIDFile   string `json:"pid_file"`
	HealthURL string `json:"health_url,omitempty"`
	Error     string `json:"error,omitempty"`
}

var versionCmd = &cobra.Command{
	Use:   "version",
	Short: "Affiche la version de BLAST",
	Run: func(cmd *cobra.Command, args []string) {
		fmt.Println("BLAST " + version)
	},
}

var scanCmd = &cobra.Command{
	Use:   "scan [chemin]",
	Short: "Lancer un scan de sécurité sur un fichier ou répertoire",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		target := args[0]
		fmt.Printf("Scan de : %s\n", target)

		// Load config for YARA settings
		cfg, err := config.LoadConfig(configPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[CONFIG] Erreur chargement: %v\n", err)
			cfg = config.DefaultConfig()
		}

		scanner := security.NewScanner(cfg.Security.RulesDir, &cfg.Yara)
		if err := scanner.LoadRules(); err != nil {
			fmt.Fprintf(os.Stderr, "Erreur chargement règles: %v\n", err)
		}

		var allAlerts []security.Alert
		info, err := os.Stat(target)
		if err != nil {
			return fmt.Errorf("cible introuvable: %w", err)
		}

		if info.IsDir() {
			var depth int
			err = filepath.Walk(target, func(path string, fi os.FileInfo, err error) error {
				if err != nil || fi.IsDir() || !fi.Mode().IsRegular() {
					return nil
				}
				depth++
				if depth > 10000 {
					return filepath.SkipAll
				}
				fileAlerts, scanErr := scanner.ScanFile(path)
				if scanErr != nil {
					return scanErr
				}
				allAlerts = append(allAlerts, fileAlerts...)
				return nil
			})
			if err != nil {
				return err
			}
		} else {
			fileAlerts, scanErr := scanner.ScanFile(target)
			if scanErr != nil {
				return fmt.Errorf("scan de %s: %w", target, scanErr)
			}
			allAlerts = append(allAlerts, fileAlerts...)
		}

		if len(allAlerts) == 0 {
			fmt.Println("\nAucune menace détectée.")
		} else {
			fmt.Printf("\n%d alerte(s) détectée(s) :\n", len(allAlerts))
			for _, a := range allAlerts {
				fmt.Printf("  [%s] %s — %s\n    → %s\n",
					a.Severity, a.RuleName, a.Target, a.Detail)
			}
		}
		return nil
	},
}

var startCmd = &cobra.Command{
	Use:   "start",
	Short: "Démarrer le daemon BLAST en arrière-plan",
	RunE: func(c *cobra.Command, args []string) error {
		// Check if already running
		pidFile := pidFilePath
		if pidFile == "" {
			pidFile = daemon.DefaultPIDFile()
		}

		if _, err := os.Stat(pidFile); err == nil {
			// Check if process is actually running
			data, _ := os.ReadFile(pidFile)
			pidStr := strings.TrimSpace(string(data))
			if pidStr != "" {
				pid, _ := strconv.Atoi(pidStr)
				if process, _ := os.FindProcess(pid); process != nil {
					// Try to signal to check if alive
					if err := process.Signal(syscall.Signal(0)); err == nil && validateDaemonProcess(pid) == nil {
						if jsonOutput {
							status := DaemonStatus{
								Running: true,
								PID:     pid,
								PIDFile: pidFile,
							}
							_ = json.NewEncoder(os.Stdout).Encode(status)
						} else {
							fmt.Printf("Daemon already running (PID: %d)\n", pid)
						}
						return nil
					}
				}
			}
			// PID file exists but process dead - stale PID file
			fmt.Println("Stale PID file found, removing...")
			if err := os.Remove(pidFile); err != nil && !os.IsNotExist(err) {
				fmt.Fprintf(os.Stderr, "Warning: could not remove stale PID file: %v\n", err)
			}
		}

		// Start daemon as a background process using exec
		// We use the same binary with --daemon flag
		exe, err := os.Executable()
		if err != nil {
			return fmt.Errorf("failed to get executable path: %w", err)
		}

		daemonArgs := []string{"--daemon"}
		if pidFilePath != "" {
			daemonArgs = append(daemonArgs, "--pid-file", pidFilePath)
		}
		if configPath != "config/blast.yaml" {
			daemonArgs = append(daemonArgs, "--config", configPath)
		}
		if logLevel != "info" {
			daemonArgs = append(daemonArgs, "--log-level", logLevel)
		}

		daemonCmd := exec.Command(exe, daemonArgs...)
		daemonCmd.Stdout = os.Stdout
		daemonCmd.Stderr = os.Stderr
		daemonCmd.Stdin = nil

		// Start the process detached
		if err := daemonCmd.Start(); err != nil {
			return fmt.Errorf("failed to start daemon process: %w", err)
		}

		// Release the process so it runs independently
		if err := daemonCmd.Process.Release(); err != nil {
			return fmt.Errorf("failed to release daemon process: %w", err)
		}

		// Give it a moment to start and write PID file
		time.Sleep(500 * time.Millisecond)

		// Check if daemon started successfully
		data, err := os.ReadFile(pidFile)
		if err != nil {
			if jsonOutput {
				status := DaemonStatus{
					Running: false,
					Error:   "PID file not created",
				}
				_ = json.NewEncoder(os.Stdout).Encode(status)
			}
			return fmt.Errorf("daemon may have failed to start: PID file not found")
		}

		pidStr := strings.TrimSpace(string(data))
		pid, _ := strconv.Atoi(pidStr)

		healthAddr := daemon.DefaultHealthAddr()
		fmt.Printf("Daemon started (PID: %d)\n", pid)
		fmt.Printf("PID file: %s\n", pidFile)
		fmt.Printf("Health endpoint: http://%s/health\n", healthAddr)

		if jsonOutput {
			status := DaemonStatus{
				Running:   true,
				PID:       pid,
				PIDFile:   pidFile,
				HealthURL: "http://" + healthAddr + "/health",
			}
			_ = json.NewEncoder(os.Stdout).Encode(status)
		}

		return nil
	},
}

var stopCmd = &cobra.Command{
	Use:   "stop",
	Short: "Arrêter le daemon BLAST en cours d'exécution",
	RunE: func(cmd *cobra.Command, args []string) error {
		err := daemonControl(syscall.SIGTERM)
		if err != nil {
			if jsonOutput {
				status := DaemonStatus{
					Running: false,
					Error:   err.Error(),
				}
				_ = json.NewEncoder(os.Stdout).Encode(status)
			}
			return err
		}

		if jsonOutput {
			status := DaemonStatus{
				Running: false,
			}
			_ = json.NewEncoder(os.Stdout).Encode(status)
		} else {
			fmt.Println("Daemon stop signal sent")
		}
		return nil
	},
}

var statusCmd = &cobra.Command{
	Use:   "status",
	Short: "Afficher le statut du daemon (running/stopped), PID, uptime",
	RunE: func(cmd *cobra.Command, args []string) error {
		pidFile := pidFilePath
		if pidFile == "" {
			pidFile = daemon.DefaultPIDFile()
		}

		status := DaemonStatus{
			PIDFile: pidFile,
			Running: false,
		}

		data, err := os.ReadFile(pidFile)
		if err != nil {
			if os.IsNotExist(err) {
				status.Error = "PID file not found"
			} else {
				status.Error = err.Error()
			}
			if jsonOutput {
				_ = json.NewEncoder(os.Stdout).Encode(status)
			} else {
				fmt.Println("Daemon: stopped")
				fmt.Printf("PID file: %s (not found)\n", pidFile)
			}
			return nil
		}

		pidStr := strings.TrimSpace(string(data))
		pid, err := strconv.Atoi(pidStr)
		if err != nil {
			status.Error = "Invalid PID in file"
			if jsonOutput {
				_ = json.NewEncoder(os.Stdout).Encode(status)
			} else {
				fmt.Printf("Daemon: error reading PID file\n")
			}
			return nil
		}

		process, err := os.FindProcess(pid)
		if err != nil {
			status.Error = "Process not found"
			if jsonOutput {
				_ = json.NewEncoder(os.Stdout).Encode(status)
			} else {
				fmt.Println("Daemon: stopped (stale PID file)")
			}
			return nil
		}

		// Check if process is alive by sending signal 0
		err = process.Signal(syscall.Signal(0))
		if err != nil {
			status.Error = "Process not running"
			if jsonOutput {
				_ = json.NewEncoder(os.Stdout).Encode(status)
			} else {
				fmt.Println("Daemon: stopped (process dead)")
			}
			return nil
		}
		if err := validateDaemonProcess(pid); err != nil {
			status.Error = err.Error()
			if jsonOutput {
				_ = json.NewEncoder(os.Stdout).Encode(status)
			} else {
				fmt.Printf("Daemon: stopped (%s)\n", status.Error)
			}
			return nil
		}

		// Process is running
		status.Running = true
		status.PID = pid
		healthBaseURL := "http://" + daemon.DefaultHealthAddr()
		status.HealthURL = healthBaseURL + "/health"

		// Try to get uptime from health endpoint
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		req, _ := http.NewRequestWithContext(ctx, "GET", healthBaseURL+"/healthz", nil)
		client := &http.Client{}
		resp, err := client.Do(req)
		if err == nil {
			defer func() { _ = resp.Body.Close() }()
			var health struct {
				Uptime string `json:"uptime"`
			}
			if json.NewDecoder(resp.Body).Decode(&health) == nil {
				status.Uptime = health.Uptime
			}
		}

		if jsonOutput {
			_ = json.NewEncoder(os.Stdout).Encode(status)
		} else {
			fmt.Println("Daemon: running")
			fmt.Printf("PID: %d\n", pid)
			fmt.Printf("PID file: %s\n", pidFile)
			if status.Uptime != "" {
				fmt.Printf("Uptime: %s\n", status.Uptime)
			}
			fmt.Printf("Health: %s\n", status.HealthURL)
		}
		return nil
	},
}

var reloadCmd = &cobra.Command{
	Use:   "reload",
	Short: "Recharger la configuration et les règles du daemon (envoie SIGHUP)",
	RunE: func(cmd *cobra.Command, args []string) error {
		err := daemonControl(syscall.SIGHUP)
		if err != nil {
			if jsonOutput {
				status := DaemonStatus{
					Running: false,
					Error:   err.Error(),
				}
				_ = json.NewEncoder(os.Stdout).Encode(status)
			}
			return err
		}

		if jsonOutput {
			status := DaemonStatus{
				Running: true,
			}
			_ = json.NewEncoder(os.Stdout).Encode(status)
		} else {
			fmt.Println("Reload signal (SIGHUP) sent to daemon")
		}
		return nil
	},
}
