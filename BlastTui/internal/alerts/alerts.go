// Package alerts centralise l'envoi de notifications multi-canaux :
// panneau TUI, notify-send (bureau), et fichier log persistant.
package alerts

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gen2brain/beeep"
	"github.com/rs/zerolog"
)

// Level représente la criticité d'une alerte.
type Level int

const (
	LevelInfo Level = iota
	LevelWarning
	LevelHigh
	LevelCritical
)

func (l Level) String() string {
	switch l {
	case LevelWarning:
		return "WARN"
	case LevelHigh:
		return "HIGH"
	case LevelCritical:
		return "CRITICAL"
	default:
		return "INFO"
	}
}

// Manager orchestre l'envoi d'alertes vers tous les canaux configurés.
type Manager struct {
	mu          sync.RWMutex
	logger      zerolog.Logger
	logFile     *os.File
	tuiChannel  chan<- Notification // channel vers le TUI
	notifySend  bool
	minNotify   Level
	notifyQueue chan Notification
	notifyStop  chan struct{}
	notifyWG    sync.WaitGroup
	closed      atomic.Bool
}

// Notification est envoyée au TUI via channel.
type Notification struct {
	Level     Level
	Title     string
	Message   string
	Timestamp time.Time
}

// NewManager crée un Manager d'alertes avec fichier log et channel TUI.
func NewManager(logPath string, tuiChan chan<- Notification) (*Manager, error) {
	return NewManagerWithConfig(logPath, tuiChan, true, LevelHigh)
}

// NewManagerWithConfig crée un gestionnaire respectant la configuration d'alerte.
func NewManagerWithConfig(
	logPath string,
	tuiChan chan<- Notification,
	notifySend bool,
	minNotify Level,
) (*Manager, error) {
	if err := os.MkdirAll(filepath.Dir(logPath), 0o750); err != nil {
		return nil, fmt.Errorf("création répertoire logs alertes: %w", err)
	}
	f, err := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, fmt.Errorf("ouverture log alertes: %w", err)
	}

	logger := zerolog.New(f).With().Timestamp().Logger()

	manager := &Manager{
		logger:     logger,
		logFile:    f,
		tuiChannel: tuiChan,
		notifySend: notifySend,
		minNotify:  minNotify,
	}
	if notifySend {
		manager.notifyQueue = make(chan Notification, 32)
		manager.notifyStop = make(chan struct{})
		manager.notifyWG.Add(1)
		go manager.notificationWorker()
	}
	return manager, nil
}

// ParseLevel convertit une valeur de configuration en niveau d'alerte.
func ParseLevel(value string) Level {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "critical":
		return LevelCritical
	case "high":
		return LevelHigh
	case "warn", "warning", "medium":
		return LevelWarning
	default:
		return LevelInfo
	}
}

// Send envoie une alerte sur tous les canaux actifs.
func (m *Manager) Send(level Level, title, message string) {
	if m == nil {
		return
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.closed.Load() {
		return
	}
	notif := Notification{
		Level:     level,
		Title:     title,
		Message:   message,
		Timestamp: time.Now().UTC(),
	}

	// 1. Log fichier (toujours)
	logEvent := m.logger.With().
		Str("level", level.String()).
		Str("title", title).
		Logger()

	switch level {
	case LevelCritical:
		logEvent.Error().Msg(message)
	case LevelHigh:
		logEvent.Warn().Msg(message)
	default:
		logEvent.Info().Msg(message)
	}

	// 2. Notification bureau (notify-send via beeep)
	if m.notifySend && level >= m.minNotify {
		select {
		case m.notifyQueue <- notif:
		default:
			m.logger.Warn().Str("title", title).Msg("File notifications bureau pleine")
		}
	}

	// 3. Canal TUI (non-bloquant pour éviter de bloquer les goroutines)
	if m.tuiChannel != nil {
		select {
		case m.tuiChannel <- notif:
		default:
			m.logger.Warn().
				Str("title", title).
				Msg("Canal TUI plein, notification ignorée")
		}
	}
}

// Close libère les ressources du Manager.
func (m *Manager) Close() error {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.closed.CompareAndSwap(false, true) {
		return nil
	}
	if m.logFile != nil {
		if m.notifyStop != nil {
			close(m.notifyStop)
			m.notifyWG.Wait()
		}
		return m.logFile.Close()
	}
	return nil
}

func (m *Manager) notificationWorker() {
	defer m.notifyWG.Done()
	for {
		select {
		case <-m.notifyStop:
			return
		case notification := <-m.notifyQueue:
			icon := "dialog-warning"
			if notification.Level == LevelCritical {
				icon = "dialog-error"
			}
			_ = beeep.Notify(
				"BLAST — "+notification.Title,
				notification.Message,
				icon,
			)
		}
	}
}
