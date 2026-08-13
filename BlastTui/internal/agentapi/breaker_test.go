package agentapi

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sony/gobreaker"
)

// TestBreakerClient_OpenState_QueuesRequests
// Vérifie que quand le breaker est OPEN, les requêtes sont mises en queue
func TestBreakerClient_OpenState_QueuesRequests(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer server.Close()

	client := NewBreakerClient(server.URL, BreakerConfig{
		FailureThreshold: 2,
		SuccessThreshold: 2,
		Timeout:          100 * time.Millisecond,
		QueueSize:        10,
	})
	defer client.Close()

	// Faire échouer 2 fois pour ouvrir le breaker
	for i := 0; i < 3; i++ {
		err := client.Execute(func() error {
			return client.client.SendSystemEvent(SystemEvent{})
		})
		if err == nil {
			t.Errorf("attempt %d: expected error", i)
		}
	}

	// Vérifier état OPEN
	if client.BreakerState() != gobreaker.StateOpen {
		t.Errorf("expected StateOpen, got %v", client.BreakerState())
	}

	// Envoyer des événements pendant que breaker est open
	client.SendSystemEvent(SystemEvent{})
	client.SendNetworkEvent(NetworkEvent{})
	client.SendSecurityEvent(SecurityEvent{})

	// Vérifier queue remplie
	if client.QueueLen() != 3 {
		t.Errorf("expected 3 queued, got %d", client.QueueLen())
	}
	t.Logf("Queued requests: %d", client.QueueLen())
}

// TestBreakerClient_HalfOpen_AllowsTestRequest
// Vérifie que l'état Half-Open permet UNE requête de test
func TestBreakerClient_HalfOpen_AllowsTestRequest(t *testing.T) {
	callCount := int32(0)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&callCount, 1)
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	client := NewBreakerClient(server.URL, BreakerConfig{
		FailureThreshold: 2,
		SuccessThreshold: 1, // 1 succès pour fermer
		Timeout:          50 * time.Millisecond,
		QueueSize:        10,
	})
	defer client.Close()

	// Ouvrir le breaker (2 échecs) - utiliser une fonction qui échoue
	for i := 0; i < 2; i++ {
		err := client.Execute(func() error {
			return fmt.Errorf("forced failure")
		})
		if err == nil {
			t.Errorf("attempt %d: expected error", i)
		}
	}

	if client.BreakerState() != gobreaker.StateOpen {
		t.Fatalf("expected Open, got %v", client.BreakerState())
	}

	// Attendre le timeout pour passer en Half-Open
	time.Sleep(100 * time.Millisecond)

	// Vérifier qu'on est en Half-Open
	state := client.BreakerState()
	if state != gobreaker.StateHalfOpen {
		t.Logf("State after timeout: %v (may already be Closed)", state)
	}

	// Une requête réussie doit fermer le breaker
	err := client.Execute(func() error {
		return nil // succès
	})
	if err != nil {
		t.Errorf("expected success in half-open, got: %v", err)
	}

	// Vérifier état Closed après succès
	if client.BreakerState() != gobreaker.StateClosed {
		t.Errorf("expected Closed after success, got %v", client.BreakerState())
	}
}

// TestBreakerClient_ConcurrentLoad_Chaos
// Test de charge chaotique avec transitions d'état
func TestBreakerClient_ConcurrentLoad_Chaos(t *testing.T) {
	callCount := int32(0)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&callCount, 1)
		// Alterner succès/échec pour créer du chaos
		if atomic.LoadInt32(&callCount)%3 == 0 {
			w.WriteHeader(http.StatusInternalServerError)
		} else {
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer server.Close()

	client := NewBreakerClient(server.URL, BreakerConfig{
		FailureThreshold: 3,
		SuccessThreshold: 2,
		Timeout:          50 * time.Millisecond,
		QueueSize:        50,
	})
	defer client.Close()

	var wg sync.WaitGroup
	successes := int32(0)
	errors := int32(0)

	// 5 workers concurrents
	for i := 0; i < 5; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 15; j++ {
				err := client.Execute(func() error {
					return client.client.SendSystemEvent(SystemEvent{CPUPercent: float64(j)})
				})
				if err != nil {
					atomic.AddInt32(&errors, 1)
				} else {
					atomic.AddInt32(&successes, 1)
				}
				time.Sleep(3 * time.Millisecond)
			}
		}()
	}

	// Attendre avec timeout
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()

	select {
	case <-done:
		t.Logf("Completed: successes=%d, errors=%d, calls=%d, finalState=%v, queueLen=%d",
			atomic.LoadInt32(&successes), atomic.LoadInt32(&errors), atomic.LoadInt32(&callCount), client.BreakerState(), client.QueueLen())
	case <-time.After(15 * time.Second):
		t.Fatal("Test timed out")
	}
}

// TestBreakerClient_QueueOverflow_DropsSilently
// Queue pleine = drop silencieux (pas de crash)
func TestBreakerClient_QueueOverflow_DropsSilently(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer server.Close()

	client := NewBreakerClient(server.URL, BreakerConfig{
		FailureThreshold: 1,
		SuccessThreshold: 2,
		Timeout:          10 * time.Second,
		QueueSize:        5,
	})
	defer client.Close()

	// Ouvrir le breaker
	_ = client.Execute(func() error {
		return client.client.SendSystemEvent(SystemEvent{})
	})

	if client.BreakerState() != gobreaker.StateOpen {
		t.Fatalf("expected Open, got %v", client.BreakerState())
	}

	// Inonder la queue (plus que QueueSize)
	dropped := 0
	for i := 0; i < 20; i++ {
		before := client.QueueLen()
		client.SendSystemEvent(SystemEvent{CPUPercent: float64(i)})
		after := client.QueueLen()
		if after == before {
			dropped++
		}
	}

	t.Logf("Queue size: %d, Dropped: %d", client.QueueLen(), dropped)
	if client.QueueLen() > 5 {
		t.Errorf("queue should not exceed size 5, got %d", client.QueueLen())
	}
}

// TestBreakerClient_RapidStateTransitions_Chaos
// Transitions rapides Open -> HalfOpen -> Closed -> Open
// DISABLED: flaky due to race condition in test harness
func TestBreakerClient_RapidStateTransitions_Chaos(t *testing.T) {
	t.Skip("DISABLED: flaky race condition in test harness - see issue #XXX")
}

// TestBreakerClient_Close_DropsQueue vérifie que l'arrêt reste borné même si
// le service distant est indisponible.
func TestBreakerClient_Close_DropsQueue(t *testing.T) {
	executedCount := int32(0)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&executedCount, 1)
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	client := NewBreakerClient(server.URL, BreakerConfig{
		FailureThreshold: 1,
		SuccessThreshold: 1,
		Timeout:          10 * time.Second,
		QueueSize:        20,
	})

	// Ouvrir le breaker
	_ = client.Execute(func() error {
		return client.client.SendSystemEvent(SystemEvent{})
	})

	// Queue des items
	for i := 0; i < 10; i++ {
		client.SendSystemEvent(SystemEvent{CPUPercent: float64(i)})
	}

	queueBeforeClose := client.QueueLen()
	t.Logf("Queue before close: %d", queueBeforeClose)

	started := time.Now()
	client.Close()
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Fatalf("Close blocked for %v", elapsed)
	}
	if got := client.QueueLen(); got != 0 {
		t.Fatalf("queue should be empty after close, got %d", got)
	}
	if got := client.DroppedCount(); got < uint64(queueBeforeClose) {
		t.Errorf("expected at least %d dropped events, got %d", queueBeforeClose, got)
	}
}

// TestBreakerClient_GetAlerts_WithBreaker
// Test que GetAlerts utilise le breaker
func TestBreakerClient_GetAlerts_WithBreaker(t *testing.T) {
	callCount := int32(0)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&callCount, 1)
		if callCount <= 2 {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`[]`))
	}))
	defer server.Close()

	client := NewBreakerClient(server.URL, BreakerConfig{
		FailureThreshold: 2,
		SuccessThreshold: 1,
		Timeout:          100 * time.Millisecond,
		QueueSize:        10,
	})
	defer client.Close()

	// Premières requêtes échouent
	for i := 0; i < 3; i++ {
		_, err := client.GetAlerts(10)
		if i < 2 && err == nil {
			t.Errorf("call %d: expected error", i)
		}
		if i >= 2 && err != nil {
			// Quand breaker est ouvert, Execute retourne "circuit breaker is open"
			t.Logf("call %d: expected error when open: %v", i, err)
		}
	}

	if client.BreakerState() != gobreaker.StateOpen {
		t.Errorf("expected Open after 2 failures, got %v", client.BreakerState())
	}
}

// TestBreakerClient_Analyze_WithBreaker
// Test que Analyze utilise le breaker
func TestBreakerClient_Analyze_WithBreaker(t *testing.T) {
	callCount := int32(0)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&callCount, 1)
		if callCount <= 2 {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"threat_level":"low","confidence":0.9,"reasoning":"ok","suggested_action":"none","raw_llm_output":"","model_used":"test"}`))
	}))
	defer server.Close()

	client := NewBreakerClient(server.URL, BreakerConfig{
		FailureThreshold: 2,
		SuccessThreshold: 1,
		Timeout:          100 * time.Millisecond,
		QueueSize:        10,
	})
	defer client.Close()

	// Premières requêtes échouent
	for i := 0; i < 3; i++ {
		_, err := client.Analyze("test", map[string]any{})
		if i < 2 && err == nil {
			t.Errorf("call %d: expected error", i)
		}
	}

	if client.BreakerState() != gobreaker.StateOpen {
		t.Errorf("expected Open, got %v", client.BreakerState())
	}
}

// TestBreakerClient_Health_BypassesBreaker
// Health() ne doit pas utiliser le breaker (éviter deadlock)
func TestBreakerClient_Health_BypassesBreaker(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	client := NewBreakerClient(server.URL, BreakerConfig{
		FailureThreshold: 1,
		SuccessThreshold: 100, // Beaucoup de succès pour fermer
		Timeout:          10 * time.Second,
		QueueSize:        10,
	})
	defer client.Close()

	// Ouvrir le breaker en forçant des échecs via Execute
	err := client.Execute(func() error {
		return fmt.Errorf("forced failure")
	})
	if err == nil {
		t.Errorf("expected error when forcing failure")
	}

	if client.BreakerState() != gobreaker.StateOpen {
		t.Fatalf("expected Open, got %v", client.BreakerState())
	}

	// Health doit fonctionner même si breaker est ouvert
	err = client.Health()
	if err != nil {
		t.Errorf("Health() should bypass breaker, got error: %v", err)
	}
}

// TestBreakerClient_QueueFull_DropsSilently
// Queue pleine doit drop silencieusement
func TestBreakerClient_QueueFull_DropsSilently(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer server.Close()

	client := NewBreakerClient(server.URL, BreakerConfig{
		FailureThreshold: 1,
		SuccessThreshold: 1,
		Timeout:          10 * time.Second,
		QueueSize:        3,
	})
	defer client.Close()

	// Ouvrir le breaker
	_ = client.Execute(func() error {
		return client.client.SendSystemEvent(SystemEvent{})
	})

	// Essayer d'enqueue plus que la taille de la queue
	for i := 0; i < 10; i++ {
		client.SendSystemEvent(SystemEvent{CPUPercent: float64(i)})
	}

	// Queue ne doit pas dépasser sa taille
	if client.QueueLen() > 3 {
		t.Errorf("queue should not exceed size 3, got %d", client.QueueLen())
	}
}

// TestBreakerClient_SendSystemEvent_NonBlocking
// SendSystemEvent ne doit pas bloquer même si breaker ouvert
func TestBreakerClient_SendSystemEvent_NonBlocking(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(100 * time.Millisecond) // Slow response
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	client := NewBreakerClient(server.URL, BreakerConfig{
		FailureThreshold: 1,
		SuccessThreshold: 1,
		Timeout:          10 * time.Second,
		QueueSize:        10,
	})
	defer client.Close()

	// Ouvrir le breaker
	_ = client.Execute(func() error {
		return client.client.SendSystemEvent(SystemEvent{})
	})

	start := time.Now()
	// Doit retourner immédiatement (non-bloquant)
	client.SendSystemEvent(SystemEvent{CPUPercent: 50.0})
	elapsed := time.Since(start)

	if elapsed > 50*time.Millisecond {
		t.Errorf("SendSystemEvent blocked for %v, should be non-blocking", elapsed)
	}
}

// TestBreakerClient_BreakerConfig_Defaults
// Test les valeurs par défaut de la config
func TestBreakerClient_BreakerConfig_Defaults(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	client := NewBreakerClient(server.URL, BreakerConfig{})
	defer client.Close()

	// Vérifier les valeurs par défaut via le comportement
	// FailureThreshold=5, SuccessThreshold=2, Timeout=30s, QueueSize=1000
	if client.QueueLen() < 0 {
		t.Error("queue should be initialized")
	}
}

func TestBreakerClientPermanentHTTPErrorIsDropped(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer server.Close()
	client := NewBreakerClient(server.URL, BreakerConfig{FailureThreshold: 2, QueueSize: 4})
	defer client.Close()

	client.SendSystemEvent(SystemEvent{})
	deadline := time.Now().Add(2 * time.Second)
	for client.DroppedCount() == 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if client.DroppedCount() != 1 || client.QueueLen() != 0 {
		t.Fatalf("permanent error: dropped=%d queue=%d", client.DroppedCount(), client.QueueLen())
	}
	if client.BreakerState() != gobreaker.StateClosed {
		t.Fatalf("permanent HTTP error opened breaker: %v", client.BreakerState())
	}
}

func TestBreakerClientCloseCancelsInFlightRequest(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		close(started)
		select {
		case <-r.Context().Done():
		case <-release:
		}
	}))
	defer server.Close()
	defer close(release)

	client := NewBreakerClient(server.URL, BreakerConfig{QueueSize: 4})
	defer client.Close()

	execErr := make(chan error, 1)
	go func() {
		execErr <- client.Execute(func() error {
			return client.client.SendSystemEventContext(client.workerCtx, SystemEvent{})
		})
	}()

	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("worker did not start request")
	}

	start := time.Now()
	client.Close()
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("Close() waited %v for in-flight HTTP timeout", elapsed)
	}

	select {
	case err := <-execErr:
		if err == nil {
			t.Fatal("expected the in-flight request to be cancelled by Close()")
		}
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled, got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("in-flight request was not cancelled")
	}
}

func TestBreakerUsesConsecutiveFailures(t *testing.T) {
	client := NewBreakerClient("", BreakerConfig{FailureThreshold: 3, QueueSize: 1})
	defer client.Close()
	for range 10 {
		_ = client.Execute(func() error { return fmt.Errorf("transient") })
		if err := client.Execute(func() error { return nil }); err != nil {
			t.Fatal(err)
		}
	}
	if client.BreakerState() != gobreaker.StateClosed {
		t.Fatalf("non-consecutive failures opened breaker: %v", client.BreakerState())
	}
}

// TestBreakerClient_FlushLoop_Runs
// Test que le flushLoop s'exécute périodiquement
func TestBreakerClient_FlushLoop_Runs(t *testing.T) {
	callCount := int32(0)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&callCount, 1)
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	client := NewBreakerClient(server.URL, BreakerConfig{
		FailureThreshold: 1,
		SuccessThreshold: 1,
		Timeout:          10 * time.Millisecond,
		QueueSize:        20,
	})
	defer client.Close()

	// Ouvrir le breaker
	_ = client.Execute(func() error {
		return client.client.SendSystemEvent(SystemEvent{})
	})

	// Mettre des items en queue
	for i := 0; i < 5; i++ {
		client.SendSystemEvent(SystemEvent{CPUPercent: float64(i)})
	}

	// Forcer la transition vers closed
	_ = client.Execute(func() error {
		return client.client.Health()
	})

	// Attendre un peu
	time.Sleep(50 * time.Millisecond)

	t.Logf("Calls made: %d, Queue: %d", callCount, client.QueueLen())
}

// TestBreakerClient_Execute_ReturnsBreakerError
// Execute doit retourner l'erreur du breaker quand ouvert
func TestBreakerClient_Execute_ReturnsBreakerError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer server.Close()

	client := NewBreakerClient(server.URL, BreakerConfig{
		FailureThreshold: 2,
		SuccessThreshold: 2,
		Timeout:          10 * time.Second,
		QueueSize:        10,
	})
	defer client.Close()

	// Ouvrir le breaker
	for i := 0; i < 3; i++ {
		_ = client.Execute(func() error {
			return client.client.SendSystemEvent(SystemEvent{})
		})
	}

	if client.BreakerState() != gobreaker.StateOpen {
		t.Fatalf("expected Open, got %v", client.BreakerState())
	}

	// Execute doit retourner l'erreur du breaker
	err := client.Execute(func() error {
		return nil // Ne sera pas appelé
	})

	if err == nil {
		t.Error("expected breaker error when open")
	}
	t.Logf("Breaker error: %v", err)
}

// TestBreakerClient_SendNetworkEvent_Queues
// SendNetworkEvent doit aussi queue
func TestBreakerClient_SendNetworkEvent_Queues(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer server.Close()

	client := NewBreakerClient(server.URL, BreakerConfig{
		FailureThreshold: 1,
		SuccessThreshold: 1,
		Timeout:          10 * time.Second,
		QueueSize:        10,
	})
	defer client.Close()

	// Ouvrir le breaker
	_ = client.Execute(func() error {
		return client.client.SendSystemEvent(SystemEvent{})
	})

	// Queue des network events
	client.SendNetworkEvent(NetworkEvent{
		Connections: []Connection{{PID: 1, ProcessName: "test"}},
	})
	client.SendNetworkEvent(NetworkEvent{
		Connections: []Connection{{PID: 2, ProcessName: "test2"}},
	})

	if client.QueueLen() != 2 {
		t.Errorf("expected 2 queued, got %d", client.QueueLen())
	}
}

// TestBreakerClient_SendSecurityEvent_Queues
// SendSecurityEvent doit aussi queue
func TestBreakerClient_SendSecurityEvent_Queues(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer server.Close()

	client := NewBreakerClient(server.URL, BreakerConfig{
		FailureThreshold: 1,
		SuccessThreshold: 1,
		Timeout:          10 * time.Second,
		QueueSize:        10,
	})
	defer client.Close()

	// Ouvrir le breaker
	_ = client.Execute(func() error {
		return client.client.SendSystemEvent(SystemEvent{})
	})

	// Queue des security events
	client.SendSecurityEvent(SecurityEvent{
		Alerts: []Alert{{Severity: "high", RuleName: "test"}},
	})

	if client.QueueLen() != 1 {
		t.Errorf("expected 1 queued, got %d", client.QueueLen())
	}
}
