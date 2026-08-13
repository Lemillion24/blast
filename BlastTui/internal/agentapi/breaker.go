package agentapi

import (
	"context"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sony/gobreaker"
)

// BreakerClient wrapper agentapi.Client avec circuit breaker.
type BreakerClient struct {
	client    *Client
	breaker   *gobreaker.CircuitBreaker
	queue     chan func() error // queue locale pour stockage pendant open
	queueMu   sync.RWMutex
	stopChan  chan struct{}
	workerCtx context.Context
	cancel    context.CancelFunc
	closeOnce sync.Once
	wg        sync.WaitGroup
	closed    atomic.Bool
	dropped   atomic.Uint64
}

// BreakerConfig configuration du circuit breaker.
type BreakerConfig struct {
	FailureThreshold uint32        // nombre d'échecs avant open (défaut: 5)
	SuccessThreshold uint32        // succès avant close (défaut: 2)
	Timeout          time.Duration // temps avant half-open (défaut: 30s)
	QueueSize        int           // taille queue locale (défaut: 1000)
}

// NewBreakerClient crée un client avec circuit breaker.
func NewBreakerClient(baseURL string, cfg BreakerConfig) *BreakerClient {
	return NewBreakerClientWithKey(baseURL, os.Getenv("BLAST_API_KEY"), cfg)
}

// NewBreakerClientWithKey crée un client breaker avec une clé API explicite.
func NewBreakerClientWithKey(baseURL, apiKey string, cfg BreakerConfig) *BreakerClient {
	if cfg.FailureThreshold == 0 {
		cfg.FailureThreshold = 5
	}
	if cfg.SuccessThreshold == 0 {
		cfg.SuccessThreshold = 2
	}
	if cfg.Timeout == 0 {
		cfg.Timeout = 30 * time.Second
	}
	if cfg.QueueSize == 0 {
		cfg.QueueSize = 1000
	}

	st := gobreaker.Settings{
		Name:        "blast-agent",
		ReadyToTrip: func(counts gobreaker.Counts) bool { return counts.ConsecutiveFailures >= cfg.FailureThreshold },
		MaxRequests: cfg.SuccessThreshold,
		OnStateChange: func(name string, from, to gobreaker.State) {
			// Silencieux pendant le TUI (alt-screen). Les changements d'état
			// sont visibles via la health check du panneau Agent.
		},
		Timeout: cfg.Timeout,
	}

	workerCtx, cancel := context.WithCancel(context.Background())
	bc := &BreakerClient{
		client:    NewClientWithKey(baseURL, apiKey),
		breaker:   gobreaker.NewCircuitBreaker(st),
		queue:     make(chan func() error, cfg.QueueSize),
		stopChan:  make(chan struct{}),
		workerCtx: workerCtx,
		cancel:    cancel,
	}

	// Goroutine flush queue quand breaker ferme
	bc.wg.Add(1)
	go bc.flushLoop()

	return bc
}

// Execute exécute une fonction avec protection circuit breaker.
func (b *BreakerClient) Execute(fn func() error) error {
	var permanentErr error
	_, err := b.breaker.Execute(func() (interface{}, error) {
		callErr := fn()
		if callErr != nil && !IsRetryableError(callErr) {
			permanentErr = callErr
			return nil, nil
		}
		return nil, callErr
	})
	if permanentErr != nil {
		return permanentErr
	}
	return err
}

// Health vérifie la santé (sans breaker pour éviter deadlock).
func (b *BreakerClient) Health() error {
	return b.client.Health()
}

// HealthContext vérifie la santé avec une échéance fournie par l'appelant.
func (b *BreakerClient) HealthContext(ctx context.Context) error {
	return b.client.HealthContext(ctx)
}

// SendSystemEvent envoie métriques système (non-bloquant, queue si breaker open).
func (b *BreakerClient) SendSystemEvent(ev SystemEvent) {
	b.queueOrExecute(func() error {
		return b.client.SendSystemEventContext(b.workerCtx, ev)
	})
}

// SendNetworkEvent envoie connexions réseau (non-bloquant).
func (b *BreakerClient) SendNetworkEvent(ev NetworkEvent) {
	b.queueOrExecute(func() error {
		return b.client.SendNetworkEventContext(b.workerCtx, ev)
	})
}

// SendSecurityEvent envoie alertes sécurité (non-bloquant).
func (b *BreakerClient) SendSecurityEvent(ev SecurityEvent) {
	b.queueOrExecute(func() error {
		return b.client.SendSecurityEventContext(b.workerCtx, ev)
	})
}

// GetAlerts récupère alertes enrichies (avec breaker).
func (b *BreakerClient) GetAlerts(limit int) ([]EnrichedAlert, error) {
	var result []EnrichedAlert
	err := b.Execute(func() error {
		var err error
		result, err = b.client.GetAlerts(limit)
		return err
	})
	return result, err
}

// Analyze envoie question au LLM (avec breaker).
func (b *BreakerClient) Analyze(instruction string, data map[string]any) (*AnalysisResponse, error) {
	return b.AnalyzeContext(context.Background(), instruction, data)
}

// AnalyzeContext exécute une analyse protégée et annulable.
func (b *BreakerClient) AnalyzeContext(ctx context.Context, instruction string, data map[string]any) (*AnalysisResponse, error) {
	var resp *AnalysisResponse
	err := b.Execute(func() error {
		var err error
		resp, err = b.client.AnalyzeContext(ctx, instruction, data)
		return err
	})
	return resp, err
}

// queueOrExecute place toujours le travail dans une file bornée. Un worker
// unique garantit qu'une panne réseau ne crée pas une goroutine par événement.
func (b *BreakerClient) queueOrExecute(fn func() error) {
	b.queueMu.RLock()
	defer b.queueMu.RUnlock()
	if b.closed.Load() {
		b.dropped.Add(1)
		return
	}
	select {
	case b.queue <- fn:
	default:
		b.dropped.Add(1)
	}
}

// flushLoop vide la queue quand breaker revient à closed.
func (b *BreakerClient) flushLoop() {
	defer b.wg.Done()
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()

	for {
		select {
		case <-b.stopChan:
			return
		case <-ticker.C:
			b.processNext()
		}
	}
}

func (b *BreakerClient) processNext() {
	if b.breaker.State() == gobreaker.StateOpen {
		return
	}
	select {
	case fn := <-b.queue:
		if err := b.Execute(fn); err != nil {
			if !IsRetryableError(err) {
				b.dropped.Add(1)
				return
			}
			b.queueOrExecute(fn)
		}
	default:
	}
}

// Close arrête le client breaker.
func (b *BreakerClient) Close() {
	b.closeOnce.Do(func() {
		b.queueMu.Lock()
		b.closed.Store(true)
		close(b.stopChan)
		b.cancel()
		b.queueMu.Unlock()
		b.wg.Wait()
		b.queueMu.Lock()
		defer b.queueMu.Unlock()
		for {
			select {
			case <-b.queue:
				b.dropped.Add(1)
			default:
				return
			}
		}
	})
}

// BreakerState retourne l'état actuel du breaker.
func (b *BreakerClient) BreakerState() gobreaker.State {
	return b.breaker.State()
}

// ConfigErr retourne l'erreur de configuration (URL agent invalide), le cas échéant.
func (b *BreakerClient) ConfigErr() error {
	return b.client.ConfigErr()
}

// QueueLen retourne le nombre d'éléments en attente.
func (b *BreakerClient) QueueLen() int {
	return len(b.queue)
}

// DroppedCount retourne le nombre d'événements rejetés par backpressure/arrêt.
func (b *BreakerClient) DroppedCount() uint64 {
	return b.dropped.Load()
}
