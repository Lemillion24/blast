package app

import (
	"path/filepath"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/Lemillion24/blast/internal/agentapi"
	"github.com/Lemillion24/blast/internal/alerts"
	"github.com/Lemillion24/blast/internal/config"
	"github.com/Lemillion24/blast/internal/security"
	"github.com/Lemillion24/blast/internal/tui/msg"
)

func mustManager(t *testing.T) *alerts.Manager {
	t.Helper()
	mgr, err := alerts.NewManager(t.TempDir()+"/blast_smoke.log", nil)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	return mgr
}

func TestSmoke_RendersPanels(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.App.ConsentFile = filepath.Join(t.TempDir(), "consent.json")
	manager := mustManager(t)
	agentClient := agentapi.NewBreakerClient("", agentapi.BreakerConfig{})
	deps := Dependencies{
		AlertManager: manager,
		AlertChan:    make(chan alerts.Notification, 64),
		Scanner:      security.NewScanner("rules", &cfg.Yara),
		AgentClient:  agentClient,
		Config:       cfg,
		ConfigPath:   "config/blast.yaml",
	}
	m := NewAppModel(deps)
	t.Cleanup(func() {
		agentClient.Close()
		_ = manager.Close()
		_ = m.Close()
	})

	// Init ne doit pas paniquer
	if cmd := m.Init(); cmd != nil {
		_ = cmd
	}

	// Simuler le redimensionnement (débloque m.ready + initialize les panneaux)
	_, _ = m.Update(tea.WindowSizeMsg{Width: 140, Height: 40})

	// Premier lancement : accepter le consentement télémétrie (brique sécurité
	// utilisateur) pour atteindre l'écran principal.
	if !m.consentPending {
		t.Fatalf("le consentement est attendu sur le premier lancement")
	}
	_, _ = m.Update(tea.KeyMsg{Type: tea.KeyEnter})

	// Injecter des données réelles dans chaque panneau via le router
	_, _ = m.Update(msg.StatsMsg{})
	_, _ = m.Update(msg.ConnectionsMsg{})
	_, _ = m.Update(msg.RulesLoadedMsg{})
	_, _ = m.Update(msg.LogLineMsg("ligne de test"))

	// Vérifier que le panneau actif (Monitoring) rend du contenu
	view := m.View()
	if !strings.Contains(view, "Monitoring") {
		t.Fatalf("le rendu ne contient pas 'Monitoring':\n%s", view)
	}
	if strings.Contains(view, "Initialisation") {
		t.Fatalf("le TUI est resté bloqué sur l'écran d'initialisation")
	}

	// Parcourir tous les onglets et vérifier qu'aucun ne plante
	for i := 1; i <= 6; i++ {
		_, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{rune('1' + i - 1)}})
		v := m.View()
		if v == "" {
			t.Fatalf("rendu vide pour l'onglet %d", i)
		}
	}
}
