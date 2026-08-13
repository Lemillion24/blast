package daemon

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Lemillion24/blast/internal/agentapi"
	"github.com/Lemillion24/blast/internal/security"
)

func TestNewDaemon(t *testing.T) {
	// Create temporary config file
	tmpDir := t.TempDir()
	configPath := filepath.Join(tmpDir, "blast.yaml")
	err := os.WriteFile(configPath, []byte(`
app:
  log_level: info
  log_file: logs/blast.log
  refresh_interval: 1s
monitor:
  top_processes: 15
  disk_path: /
network:
  capture_interface: any
  resolve_dns: true
  dns_cache_ttl: 60s
security:
  rules_dir: rules/
  scan_on_start: false
  quick_scan_targets: ["/tmp", "/dev/shm"]
yara:
  binary_path: ""
  rules_dir: "rules/yara"
  allowed_scan_roots: ["/tmp", "/dev/shm", "/home", "/opt"]
forensic:
  export_dir: exports/
  max_events: 500
alerts:
  notify_send: true
  log_file: logs/alerts.log
  min_level_notify: high
`), 0o644)
	require.NoError(t, err)

	pidFile := filepath.Join(tmpDir, "blast.pid")
	healthAddr := "127.0.0.1:0" // Use port 0 to get random available port
	t.Setenv("BLAST_FORENSIC_DB", filepath.Join(tmpDir, "forensic.db"))

	d, err := NewDaemon(pidFile, healthAddr, configPath)
	require.NoError(t, err)
	require.NotNil(t, d)
	require.Equal(t, pidFile, d.pidFile)
	require.Equal(t, healthAddr, d.healthAddr)
	require.Equal(t, configPath, d.configPath)
	require.NotNil(t, d.scanner)
	require.NotNil(t, d.server)
}

func TestDaemonStartStop(t *testing.T) {
	tmpDir := t.TempDir()
	configPath := filepath.Join(tmpDir, "blast.yaml")
	err := os.WriteFile(configPath, []byte(`
app:
  log_level: info
  log_file: logs/blast.log
  refresh_interval: 1s
monitor:
  top_processes: 15
  disk_path: /
network:
  capture_interface: any
  resolve_dns: true
  dns_cache_ttl: 60s
security:
  rules_dir: rules/
  scan_on_start: false
  quick_scan_targets: ["/tmp", "/dev/shm"]
yara:
  binary_path: ""
  rules_dir: "rules/yara"
  allowed_scan_roots: ["/tmp", "/dev/shm", "/home", "/opt"]
forensic:
  export_dir: exports/
  max_events: 500
alerts:
  notify_send: true
  log_file: logs/alerts.log
  min_level_notify: high
`), 0o644)
	require.NoError(t, err)

	pidFile := filepath.Join(tmpDir, "blast.pid")
	healthAddr := "127.0.0.1:0"
	t.Setenv("BLAST_FORENSIC_DB", filepath.Join(tmpDir, "forensic.db"))

	d, err := NewDaemon(pidFile, healthAddr, configPath)
	require.NoError(t, err)

	// Start daemon in background
	errCh := make(chan error, 1)
	go func() {
		errCh <- d.Start()
	}()

	// Give it time to start
	time.Sleep(200 * time.Millisecond)

	require.True(t, d.IsRunning())

	// Verify PID file exists
	assert.FileExists(t, pidFile)

	// Read PID file
	pidContent, err := os.ReadFile(pidFile)
	require.NoError(t, err)
	pid, _ := strconv.Atoi(string(pidContent))
	assert.Equal(t, d.GetPID(), pid)

	// Stop daemon
	err = d.Stop()
	require.NoError(t, err)
	require.False(t, d.IsRunning())

	// Verify PID file removed
	assert.NoFileExists(t, pidFile)

	// Wait for Start to return
	select {
	case err := <-errCh:
		// Start returns after shutdown, which is expected
		_ = err
	case <-time.After(2 * time.Second):
		t.Fatal("Start did not return after Stop")
	}
}

func TestDaemonHealthEndpoints(t *testing.T) {
	tmpDir := t.TempDir()
	configPath := filepath.Join(tmpDir, "blast.yaml")
	err := os.WriteFile(configPath, []byte(`
app:
  log_level: info
  log_file: logs/blast.log
  refresh_interval: 1s
monitor:
  top_processes: 15
  disk_path: /
network:
  capture_interface: any
  resolve_dns: true
  dns_cache_ttl: 60s
security:
  rules_dir: rules/
  scan_on_start: false
  quick_scan_targets: ["/tmp", "/dev/shm"]
yara:
  binary_path: ""
  rules_dir: "rules/yara"
  allowed_scan_roots: ["/tmp", "/dev/shm", "/home", "/opt"]
forensic:
  export_dir: exports/
  max_events: 500
alerts:
  notify_send: true
  log_file: logs/alerts.log
  min_level_notify: high
`), 0o644)
	require.NoError(t, err)

	pidFile := filepath.Join(tmpDir, "blast.pid")
	healthAddr := "127.0.0.1:0"
	t.Setenv("BLAST_FORENSIC_DB", filepath.Join(tmpDir, "forensic.db"))

	d, err := NewDaemon(pidFile, healthAddr, configPath)
	require.NoError(t, err)

	errCh := make(chan error, 1)
	go func() {
		errCh <- d.Start()
	}()

	// Wait for server to start
	time.Sleep(300 * time.Millisecond)
	defer func() { _ = d.Stop() }()

	// Get actual address from server
	addr := d.server.Addr
	if addr == "" {
		t.Skip("Server address not available yet")
	}

	// Test /health endpoint
	req := httptest.NewRequest(http.MethodGet, "http://"+addr+"/health", nil)
	w := httptest.NewRecorder()
	d.server.Handler.ServeHTTP(w, req)
	assert.Equal(t, http.StatusOK, w.Code)
	assert.Equal(t, "OK", w.Body.String())

	// Test /healthz endpoint
	req = httptest.NewRequest(http.MethodGet, "http://"+addr+"/healthz", nil)
	w = httptest.NewRecorder()
	d.server.Handler.ServeHTTP(w, req)
	assert.Equal(t, http.StatusOK, w.Code)

	var healthzResp map[string]interface{}
	err = json.Unmarshal(w.Body.Bytes(), &healthzResp)
	require.NoError(t, err)
	assert.Equal(t, "healthy", healthzResp["status"])
	assert.NotEmpty(t, healthzResp["uptime"])
	assert.Equal(t, "0.1.0-alpha", healthzResp["version"])
	assert.NotEmpty(t, healthzResp["go_version"])
	assert.NotEmpty(t, healthzResp["timestamp"])

	// Test /metrics endpoint
	req = httptest.NewRequest(http.MethodGet, "http://"+addr+"/metrics", nil)
	w = httptest.NewRecorder()
	d.server.Handler.ServeHTTP(w, req)
	assert.Equal(t, http.StatusOK, w.Code)

	var metricsResp map[string]interface{}
	err = json.Unmarshal(w.Body.Bytes(), &metricsResp)
	require.NoError(t, err)
	assert.NotEmpty(t, metricsResp["uptime_seconds"])
	assert.Equal(t, true, metricsResp["running"])
	assert.Equal(t, float64(os.Getpid()), metricsResp["pid"])

	// /config a été retiré : il exposait des chemins internes sans auth.
	req = httptest.NewRequest(http.MethodGet, "http://"+addr+"/config", nil)
	w = httptest.NewRecorder()
	d.server.Handler.ServeHTTP(w, req)
	assert.Equal(t, http.StatusNotFound, w.Code)
}

func TestDaemonReload(t *testing.T) {
	tmpDir := t.TempDir()
	configPath := filepath.Join(tmpDir, "blast.yaml")
	err := os.WriteFile(configPath, []byte(`
app:
  log_level: info
  log_file: logs/blast.log
  refresh_interval: 1s
monitor:
  top_processes: 15
  disk_path: /
network:
  capture_interface: any
  resolve_dns: true
  dns_cache_ttl: 60s
security:
  rules_dir: rules/
  scan_on_start: false
  quick_scan_targets: ["/tmp", "/dev/shm"]
yara:
  binary_path: ""
  rules_dir: "rules/yara"
  allowed_scan_roots: ["/tmp", "/dev/shm", "/home", "/opt"]
forensic:
  export_dir: exports/
  max_events: 500
alerts:
  notify_send: true
  log_file: logs/alerts.log
  min_level_notify: high
`), 0o644)
	require.NoError(t, err)

	pidFile := filepath.Join(tmpDir, "blast.pid")
	healthAddr := "127.0.0.1:0"
	t.Setenv("BLAST_FORENSIC_DB", filepath.Join(tmpDir, "forensic.db"))

	d, err := NewDaemon(pidFile, healthAddr, configPath)
	require.NoError(t, err)

	errCh := make(chan error, 1)
	go func() {
		errCh <- d.Start()
	}()

	time.Sleep(200 * time.Millisecond)
	defer func() { _ = d.Stop() }()

	// Test reload
	err = d.Reload()
	require.NoError(t, err)

	// Verify daemon still running
	assert.True(t, d.IsRunning())
}

func TestDaemonDefaultPIDFile(t *testing.T) {
	pidFile := DefaultPIDFile()
	require.NotEmpty(t, pidFile)

	// Should be in /var/run/ if root, else in XDG_RUNTIME_DIR or ~/.local/run
	if os.Geteuid() == 0 {
		assert.Equal(t, "/var/run/blast.pid", pidFile)
	} else {
		assert.Contains(t, pidFile, "blast.pid")
	}
}

func TestDaemonDefaultHealthAddr(t *testing.T) {
	t.Setenv("BLAST_DAEMON_HEALTH_ADDR", "")
	addr := DefaultHealthAddr()
	assert.Equal(t, "127.0.0.1:9090", addr)
}

func TestDaemonWriteRemovePIDFile(t *testing.T) {
	tmpDir := t.TempDir()
	pidFile := filepath.Join(tmpDir, "test.pid")

	d := &Daemon{
		pidFile: pidFile,
	}

	// Test write
	err := d.writePIDFile()
	require.NoError(t, err)
	assert.FileExists(t, pidFile)

	content, err := os.ReadFile(pidFile)
	require.NoError(t, err)
	assert.Equal(t, strconv.Itoa(os.Getpid()), string(content))

	// Test remove
	d.removePIDFile()
	require.NoError(t, err)
	assert.NoFileExists(t, pidFile)

	// Remove non-existent file should not error
	d.removePIDFile()
	require.NoError(t, err)
}

func TestDaemonWritePIDFileIsExclusive(t *testing.T) {
	pidFile := filepath.Join(t.TempDir(), "blast.pid")
	first := &Daemon{pidFile: pidFile}
	second := &Daemon{pidFile: pidFile}

	require.NoError(t, first.writePIDFile())
	t.Cleanup(first.removePIDFile)
	require.Error(t, second.writePIDFile())

	data, err := os.ReadFile(pidFile)
	require.NoError(t, err)
	assert.Equal(t, strconv.Itoa(os.Getpid()), string(data))
}

func TestDaemonSignals(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("BLAST_FORENSIC_DB", filepath.Join(tmpDir, "forensic.db"))
	configPath := filepath.Join(tmpDir, "blast.yaml")
	err := os.WriteFile(configPath, []byte(`
app:
  log_level: info
  log_file: logs/blast.log
  refresh_interval: 1s
monitor:
  top_processes: 15
  disk_path: /
network:
  capture_interface: any
  resolve_dns: true
  dns_cache_ttl: 60s
security:
  rules_dir: rules/
  scan_on_start: false
  quick_scan_targets: ["/tmp", "/dev/shm"]
yara:
  binary_path: ""
  rules_dir: "rules/yara"
  allowed_scan_roots: ["/tmp", "/dev/shm", "/home", "/opt"]
forensic:
  export_dir: exports/
  max_events: 500
alerts:
  notify_send: true
  log_file: logs/alerts.log
  min_level_notify: high
`), 0o644)
	require.NoError(t, err)

	pidFile := filepath.Join(tmpDir, "blast.pid")
	healthAddr := "127.0.0.1:0"

	d, err := NewDaemon(pidFile, healthAddr, configPath)
	require.NoError(t, err)

	errCh := make(chan error, 1)
	go func() {
		errCh <- d.Start()
	}()

	time.Sleep(200 * time.Millisecond)
	defer func() { _ = d.Stop() }()

	// Test that daemon is running
	assert.True(t, d.IsRunning())

	// Test SIGHUP reload (sending signal directly in test is tricky,
	// but we can test the Reload method directly)
	err = d.Reload()
	require.NoError(t, err)
}

func TestDaemonGracefulShutdown(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("BLAST_FORENSIC_DB", filepath.Join(tmpDir, "forensic.db"))
	configPath := filepath.Join(tmpDir, "blast.yaml")
	err := os.WriteFile(configPath, []byte(`
app:
  log_level: info
  log_file: logs/blast.log
  refresh_interval: 1s
monitor:
  top_processes: 15
  disk_path: /
network:
  capture_interface: any
  resolve_dns: true
  dns_cache_ttl: 60s
security:
  rules_dir: rules/
  scan_on_start: false
  quick_scan_targets: ["/tmp", "/dev/shm"]
yara:
  binary_path: ""
  rules_dir: "rules/yara"
  allowed_scan_roots: ["/tmp", "/dev/shm", "/home", "/opt"]
forensic:
  export_dir: exports/
  max_events: 500
alerts:
  notify_send: true
  log_file: logs/alerts.log
  min_level_notify: high
`), 0o644)
	require.NoError(t, err)

	pidFile := filepath.Join(tmpDir, "blast.pid")
	healthAddr := "127.0.0.1:0"

	d, err := NewDaemon(pidFile, healthAddr, configPath)
	require.NoError(t, err)

	errCh := make(chan error, 1)
	go func() {
		errCh <- d.Start()
	}()

	time.Sleep(200 * time.Millisecond)

	// Stop should complete within timeout
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	done := make(chan error, 1)
	go func() {
		done <- d.Stop()
	}()

	select {
	case err := <-done:
		require.NoError(t, err)
	case <-ctx.Done():
		t.Fatal("Stop timed out")
	}

	assert.False(t, d.IsRunning())
	assert.NoFileExists(t, pidFile)

	// Wait for Start to return
	select {
	case err := <-errCh:
		_ = err
	case <-time.After(2 * time.Second):
		t.Fatal("Start did not return after Stop")
	}
}

func TestDaemonForwardsSecurityAlertToAgent(t *testing.T) {
	received := make(chan agentapi.SecurityEvent, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var ev agentapi.SecurityEvent
		if err := json.NewDecoder(r.Body).Decode(&ev); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		received <- ev
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	d := &Daemon{
		alertCooldown: make(map[string]time.Time),
		agent:         agentapi.NewBreakerClientWithKey(server.URL, "", agentapi.BreakerConfig{}),
	}
	defer d.closeAgentClient()

	alert := security.Alert{
		Timestamp: time.Now(),
		Severity:  "high",
		RuleName:  "test_rule",
		Target:    "/tmp/sample",
		Detail:    "détection",
		Source:    "yara",
	}

	// Le store est volontairement nil ici : on vérifie uniquement le forwarding.
	_ = d.recordSecurityAlert(context.Background(), alert)

	select {
	case ev := <-received:
		require.Len(t, ev.Alerts, 1)
		assert.Equal(t, "test_rule", ev.Alerts[0].RuleName)
		assert.Equal(t, "high", ev.Alerts[0].Severity)
		assert.Equal(t, "yara", ev.Alerts[0].Source)
	case <-time.After(5 * time.Second):
		t.Fatal("alert not forwarded to agent")
	}
}

func TestDaemonDoesNotForwardWhenAgentDisabled(t *testing.T) {
	d := &Daemon{
		alertCooldown: make(map[string]time.Time),
		agent:         nil,
	}

	alert := security.Alert{
		Timestamp: time.Now(),
		Severity:  "low",
		RuleName:  "noop",
		Target:    "/tmp/x",
		Detail:    "rien",
		Source:    "yara",
	}
	_ = d.recordSecurityAlert(context.Background(), alert)
	// Aucun agent configuré : pas de panic, pas de blocking.
}
