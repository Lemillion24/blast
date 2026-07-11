package agentapi

import (
	"fmt"
	"time"

	"github.com/sony/gobreaker"
)

// BreakerClient wrapper agentapi.Client avec circuit breaker.
type BreakerClient struct {
	client   *Client
	breaker  *gobreaker.CircuitBreaker
	queue    chan func() error // queue locale pour stockage pendant open
	stopChan chan struct{}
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
		ReadyToTrip: func(counts gobreaker.Counts) bool { return counts.TotalFailures >= cfg.FailureThreshold },
		OnStateChange: func(name string, from, to gobreaker.State) {
			fmt.Printf("[BREAKER] %s: %s -> %s\n", name, from, to)
		},
		Timeout:                  cfg.Timeout,
	}

	bc := &BreakerClient{
		client:   NewClient(baseURL),
		breaker:  gobreaker.NewCircuitBreaker(st),
		queue:    make(chan func() error, cfg.QueueSize),
		stopChan: make(chan struct{}),
	}

	// Goroutine flush queue quand breaker ferme
	go bc.flushLoop()

	return bc
}

// Execute exécute une fonction avec protection circuit breaker.
func (b *BreakerClient) Execute(fn func() error) error {
	_, err := b.breaker.Execute(func() (interface{}, error) {
		return nil, fn()
	})
	return err
}

// Health vérifie la santé (sans breaker pour éviter deadlock).
func (b *BreakerClient) Health() error {
	return b.client.Health()
}

// SendSystemEvent envoie métriques système (non-bloquant, queue si breaker open).
func (b *BreakerClient) SendSystemEvent(ev SystemEvent) {
	b.queueOrExecute(func() error {
		return b.client.SendSystemEvent(ev)
	})
}

// SendNetworkEvent envoie connexions réseau (non-bloquant).
func (b *BreakerClient) SendNetworkEvent(ev NetworkEvent) {
	b.queueOrExecute(func() error {
		return b.client.SendNetworkEvent(ev)
	})
}

// SendSecurityEvent envoie alertes sécurité (non-bloquant).
func (b *BreakerClient) SendSecurityEvent(ev SecurityEvent) {
	b.queueOrExecute(func() error {
		return b.client.SendSecurityEvent(ev)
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
	var resp *AnalysisResponse
	err := b.Execute(func() error {
		var err error
		resp, err = b.client.Analyze(instruction, data)
		return err
	})
	return resp, err
}

// queueOrExecute tente d'exécuter, sinon queue pour plus tard.
func (b *BreakerClient) queueOrExecute(fn func() error) {
	select {
	case b.queue <- fn:
		// queued
	default:
		// Queue pleine : drop silencieux (métriques plus tard)
	}
}

// flushLoop vide la queue quand breaker revient à closed.
func (b *BreakerClient) flushLoop() {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-b.stopChan:
			return
		case <-ticker.C:
			if b.breaker.State() == gobreaker.StateClosed {
				b.drainQueue()
			}
		}
	}
}

// drainQueue exécute toutes les fonctions en attente.
func (b *BreakerClient) drainQueue() {
	for {
		select {
		case fn := <-b.queue:
			_ = b.Execute(fn)
		default:
			return
		}
	}
}

// Close arrête le client breaker.
func (b *BreakerClient) Close() {
	close(b.stopChan)
	// Drainer la queue au close, peu importe l'état du breaker
	b.drainQueue()
}

// BreakerState retourne l'état actuel du breaker.
func (b *BreakerClient) BreakerState() gobreaker.State {
	return b.breaker.State()
}

// QueueLen retourne le nombre d'éléments en attente.
func (b *BreakerClient) QueueLen() int {
	return len(b.queue)
}