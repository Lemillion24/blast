package components

import (
	"fmt"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"github.com/Lemillion24/blast/internal/agentapi"
	"github.com/Lemillion24/blast/internal/tui/styles"
)

// ─── Questions prédéfinies ───

var quickActions = []struct {
	Trigger     string
	Label       string
	Instruction string
}{
	{"1", "Résumé", "Résume ce qui se passe actuellement sur le système en te basant sur les événements reçus."},
	{"2", "Rapport", "Fait un rapport détaillé sur l'état actuel du système (CPU, RAM, Disk, processus, connexions réseau)."},
	{"3", "Critiques", "Énumère et analyse les 10 derniers points critiques détectés sur le système."},
	{"4", "Logs", "Analyse les logs système récents et résume les événements importants détectés."},
}

// AgentPanel est une interface de chat simple avec l'agent IA.
type AgentPanel struct {
	connected    bool
	agentVersion string
	healthErr    string

	messages []chatMessage
	inputBuf string

	width  int
	height int
}

type chatMessage struct {
	Role    string // "user", "assistant"
	Content string
	Meta    string
	Time    string
}

func NewAgentPanel() AgentPanel {
	return AgentPanel{
		messages: []chatMessage{
			{
				Role:    "assistant",
				Content: "Agent IA prêt.\n\nChoisis une option ou pose ta propre question :\n\n" + renderQuickActions(),
				Time:    time.Now().Format("15:04:05"),
			},
		},
	}
}

func renderQuickActions() string {
	var items []string
	for _, a := range quickActions {
		items = append(items, fmt.Sprintf("  %s → %s", a.Trigger, a.Label))
	}
	return strings.Join(items, "\n")
}

func (a AgentPanel) Init() tea.Cmd { return nil }

// ─── Messages ───

type AgentEventMsg struct {
	Type   string
	Detail string
}

type AgentAlertsMsg []agentapi.EnrichedAlert

type AgentStatusMsg struct {
	Connected bool
	Version   string
	Error     string
}

type AgentAnalyzeResultMsg struct {
	Query    string
	Response *agentapi.AnalysisResponse
}

type AgentQueryMsg struct {
	Instruction string
}

func (a AgentPanel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case AgentStatusMsg:
		a.connected = msg.Connected
		a.agentVersion = msg.Version
		a.healthErr = msg.Error
		return a, nil

	case AgentEventMsg:
		// Les événements système n'apparaissent plus dans le chat
		return a, nil

	case AgentAlertsMsg:
		// Les alertes enrichies n'apparaissent plus dans le chat
		return a, nil

	case AgentAnalyzeResultMsg:
		r := msg.Response
		meta := ""
		if r != nil {
			meta = fmt.Sprintf("menace: %s | conf: %.2f", r.ThreatLevel, r.Confidence)
			if r.ModelUsed != "" {
				meta += " | " + r.ModelUsed
			}
			content := r.Reasoning
			if r.SuggestedAction != "" {
				content += "\n\n→ " + r.SuggestedAction
			}
			a.addMsg("assistant", content, meta)
		}
		return a, nil

	case tea.WindowSizeMsg:
		a.width = msg.Width
		a.height = msg.Height
		return a, nil

	case tea.KeyMsg:
		switch msg.String() {
		case "enter":
			if a.inputBuf != "" {
				query := a.inputBuf
				instruction := matchQuickAction(query)
				if instruction == "" {
					instruction = query
				}
				a.addMsg("user", query, "")
				a.inputBuf = ""
				return a, func() tea.Msg {
					return AgentQueryMsg{Instruction: instruction}
				}
			}
		case "esc":
			a.inputBuf = ""
		case "backspace":
			if len(a.inputBuf) > 0 {
				a.inputBuf = a.inputBuf[:len(a.inputBuf)-1]
			}
		default:
			if len(msg.String()) == 1 {
				a.inputBuf += msg.String()
			}
		}
	}

	return a, nil
}

func (a *AgentPanel) addMsg(role, content, meta string) {
	a.messages = append(a.messages, chatMessage{
		Role:    role,
		Content: content,
		Meta:    meta,
		Time:    time.Now().Format("15:04:05"),
	})
	if len(a.messages) > 30 {
		a.messages = a.messages[len(a.messages)-30:]
	}
}

// InputEmpty retourne true si le buffer d'entrée est vide.
func (a AgentPanel) InputEmpty() bool {
	return a.inputBuf == ""
}

func matchQuickAction(input string) string {
	lower := strings.ToLower(strings.TrimSpace(input))
	for _, a := range quickActions {
		if lower == a.Trigger || lower == strings.ToLower(a.Label) {
			return a.Instruction
		}
	}
	return ""
}

func (a AgentPanel) View() string {
	// Hauteur dispo
	h := a.height
	if h < 5 {
		h = 5
	}
	// header + status + padding
	top := 2
	// input bar
	bottom := 1
	chatH := h - top - bottom
	if chatH < 3 {
		chatH = 3
	}

	statusBar := a.renderStatus()
	chat := a.renderChat(chatH)
	input := a.renderInput()

	inner := lipgloss.JoinVertical(lipgloss.Left,
		statusBar,
		"",
		chat,
		input,
	)

	// PanelBorder ajoute 2 de padding (1 gauche + 1 droite) + 2 de bordure = 4
	// On limite la largeur pour que ça tienne dans a.width
	return styles.PanelBorder.Width(a.width).Render(inner)
}

func (a AgentPanel) renderStatus() string {
	dot := styles.ColorDanger
	text := "Déconnecté"
	if a.connected {
		dot = styles.ColorPrimary
		text = "Connecté"
	}
	dotStyle := lipgloss.NewStyle().Foreground(dot).Render("●")
	version := ""
	if a.agentVersion != "" {
		version = " " + styles.TextMuted.Render("v"+a.agentVersion)
	}
	return fmt.Sprintf("%s %s%s", dotStyle, text, version)
}

func (a AgentPanel) renderChat(maxHeight int) string {
	if len(a.messages) == 0 {
		return ""
	}

	// Largeur utile à l'intérieur du border : a.width - 4 (padding 2 + border 2)
	innerW := a.width - 4
	if innerW < 10 {
		innerW = 10
	}
	// Marge de chaque côté du message
	msgW := innerW - 2
	if msgW < 8 {
		msgW = 8
	}

	var lines []string
	start := 0
	if len(a.messages) > 10 {
		start = len(a.messages) - 10
	}
	for _, m := range a.messages[start:] {
		lines = append(lines, a.formatMsg(m, msgW))
	}

	if len(lines) > maxHeight {
		lines = lines[len(lines)-maxHeight:]
	}
	for len(lines) < maxHeight {
		lines = append(lines, "")
	}

	return strings.Join(lines, "\n")
}

func (a AgentPanel) formatMsg(m chatMessage, maxW int) string {
	switch m.Role {
	case "user":
		prefix := lipgloss.NewStyle().Foreground(styles.ColorPrimary).Bold(true).Render("Vous")
		content := wrapText(m.Content, maxW-2)
		return prefix + "\n " + content

	case "assistant":
		prefix := lipgloss.NewStyle().Foreground(styles.ColorWarning).Bold(true).Render("Agent")
		content := wrapText(m.Content, maxW-2)
		meta := ""
		if m.Meta != "" {
			meta = "\n" + styles.TextMuted.Render(" "+m.Meta)
		}
		return prefix + "\n " + content + meta

	default:
		return ""
	}
}

func (a AgentPanel) renderInput() string {
	prompt := lipgloss.NewStyle().Foreground(styles.ColorPrimary).Render("▸ ")
	if a.inputBuf == "" {
		return prompt + styles.TextMuted.Render("Ex: 1, résumé, rapport, critiques, logs...")
	}
	return prompt + a.inputBuf + lipgloss.NewStyle().Foreground(styles.ColorPrimary).Render("█")
}

func wrapText(s string, width int) string {
	if width < 1 {
		width = 1
	}
	var lines []string
	for _, line := range strings.Split(s, "\n") {
		for len(line) > width {
			lines = append(lines, line[:width])
			line = line[width:]
		}
		lines = append(lines, line)
	}
	return strings.Join(lines, "\n")
}
