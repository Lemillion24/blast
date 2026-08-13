package app

import (
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/Lemillion24/blast/internal/config"
	"github.com/Lemillion24/blast/internal/tui/msg"
)

// SetProgram sets the tea.Program reference for sending messages from background goroutines.
func (m *AppModel) SetProgram(p *tea.Program) {
	m.program = p
}

// StartConfigWatcher starts the config file watcher.
// Must be called after SetProgram so that config changes can be sent via the program.
func (m *AppModel) StartConfigWatcher() {
	if m.configPath == "" {
		return
	}
	stop, err := config.WatchConfig(m.configPath, m.onConfigChange)
	if err != nil {
		m.logger.Error().Err(err).Str("path", m.configPath).Msg("config watcher error")
	} else {
		m.configStop = stop
		m.logger.Info().Str("path", m.configPath).Msg("config watcher started")
	}
}

// Close arrête les ressources appartenant au modèle.
func (m *AppModel) Close() error {
	if m.configStop != nil {
		_ = m.configStop()
		m.configStop = nil
	}
	if m.logFile != nil {
		err := m.logFile.Close()
		m.logFile = nil
		return err
	}
	return nil
}

// onConfigChange est appelé quand le fichier de config change (hot-reload).
// This runs in a background goroutine - use program.Send() to safely communicate with Bubble Tea event loop.
func (m *AppModel) onConfigChange(cfg *config.Config) {
	if m.program == nil {
		m.logger.Warn().Msg("config changed but program not set, skipping")
		return
	}

	refreshInterval := time.Second
	if cfg.App.RefreshInterval > 0 {
		refreshInterval = cfg.App.RefreshInterval
	}

	// IMPORTANT : program.Send() est BLOQUANT tant que la boucle d'événements
	// (p.Run) n'est pas démarrée, car le canal p.msgs de bubbletea est non
	// bufferisé. Le watcher est démarré AVANT p.Run(), donc un Send synchrone
	// ici provoquerait un deadlock (le TUI ne démarrerait jamais). On poste donc
	// le message dans une goroutine : il sera consommé dès que p.Run() lit le canal.
	go func() {
		m.program.Send(msg.ConfigChangedMsg{
			Config:          cfg,
			RefreshInterval: refreshInterval,
		})
	}()
	m.logger.Info().Msg("config reloaded and sent to event loop")
}
