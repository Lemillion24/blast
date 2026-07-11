package panels

import (
	"strings"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/bubbles/viewport"
	"github.com/charmbracelet/lipgloss"

	"github.com/Lemillion24/blast/internal/tui/msg"
	"github.com/Lemillion24/blast/internal/tui/styles"
)

// LogsPanel affiche les logs structurés en temps réel avec scroll.
type LogsPanel struct {
	PanelBase
	viewport viewport.Model
	lines    []string
	ready    bool
}

func NewLogsPanel() LogsPanel {
	return LogsPanel{}
}

// Init implémente PanelModel.Init
func (l LogsPanel) Init() tea.Cmd {
	return nil
}

// Update implémente PanelModel.Update
func (l LogsPanel) Update(teaMsg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := teaMsg.(type) {
	case msg.WindowSizeMsg:
		vpWidth := max(1, msg.Width-4)
		vpHeight := max(1, msg.Height-8)
		if !l.ready {
			l.viewport = viewport.New(vpWidth, vpHeight)
			l.viewport.SetContent("")
			l.ready = true
		} else {
			l.viewport.Width = vpWidth
			l.viewport.Height = vpHeight
		}

	case msg.LogLineMsg:
		l.lines = append(l.lines, colorizeLog(string(msg)))
		if len(l.lines) > 1000 {
			l.lines = l.lines[len(l.lines)-1000:]
		}
		if l.ready && l.viewport.Height > 0 {
			l.viewport.SetContent(strings.Join(l.lines, "\n"))
			l.viewport.GotoBottom()
		}
	}

	if l.ready {
		var cmd tea.Cmd
		l.viewport, cmd = l.viewport.Update(teaMsg)
		return l, cmd
	}
	return l, nil
}

// View implémente PanelModel.View
func (l LogsPanel) View() string {
	title := styles.PanelTitle.Render("Logs Temps Réel")
	hint := styles.TextMuted.Render("[↑↓ PgUp PgDn] Scroll  [g] Début  [G] Fin")

	var content string
	if l.ready {
		content = l.viewport.View()
	} else {
		content = styles.TextMuted.Render("  En attente de logs...")
	}

	return styles.PanelBorder.Render(
		lipgloss.JoinVertical(lipgloss.Left,
			title, "",
			content,
			"",
			hint,
		),
	)
}

// SetSize implémente PanelModel.SetSize
func (l LogsPanel) SetSize(width, height int) {
	if l.ready {
		l.viewport.Width = max(1, width-4)
		l.viewport.Height = max(1, height-8)
	}
}

// MessageType implémente PanelModel.MessageType
func (l LogsPanel) MessageType() msg.MessageType {
	return msg.MsgTypeLogs
}

// colorizeLog applique une couleur selon le niveau de log.
func colorizeLog(line string) string {
	switch {
	case strings.Contains(line, "CRITICAL") || strings.Contains(line, "ERROR"):
		return styles.AlertCritical.Render(line)
	case strings.Contains(line, "WARN"):
		return styles.AlertWarning.Render(line)
	case strings.Contains(line, "DEBUG"):
		return styles.TextMuted.Render(line)
	default:
		return line
	}
}