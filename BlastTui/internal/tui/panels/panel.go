package panels

import (
	tea "github.com/charmbracelet/bubbletea"
	"github.com/Lemillion24/blast/internal/tui/msg"
)

// PanelModel définit l'interface que tout panel doit implémenter.
type PanelModel interface {
	tea.Model
	// MessageType retourne le type de messages gérés par ce panel.
	MessageType() msg.MessageType
	// SetSize appelé sur WindowSizeMsg pour adapter le layout.
	SetSize(width, height int)
}

// PanelBase fournit des implémentations par défaut communes.
type PanelBase struct {
	width  int
	height int
}

func (p *PanelBase) SetSize(width, height int) {
	p.width = width
	p.height = height
}

func (p *PanelBase) Width() int  { return p.width }
func (p *PanelBase) Height() int { return p.height }

// Init par défaut : aucune commande.
func (p *PanelBase) Init() tea.Cmd { return nil }

// Update par défaut : ignore les messages.
func (p *PanelBase) Update(msg tea.Msg) (tea.Model, tea.Cmd) { return p, nil }

// View par défaut : vide.
func (p *PanelBase) View() string { return "" }