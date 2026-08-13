package panels

import (
	"fmt"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"github.com/Lemillion24/blast/internal/tui/msg"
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
	PanelBase
	connected    bool
	agentVersion string
	healthErr    string

	messages []chatMessage
	inputBuf string
	seenIDs  map[string]bool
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
		seenIDs: make(map[string]bool),
	}
}

func renderQuickActions() string {
	var items []string
	for _, a := range quickActions {
		items = append(items, fmt.Sprintf("  %s → %s", a.Trigger, a.Label))
	}
	return strings.Join(items, "\n")
}

// Init implémente PanelModel.Init
func (a AgentPanel) Init() tea.Cmd { return nil }

// Update implémente PanelModel.Update
func (a AgentPanel) Update(m tea.Msg) (tea.Model, tea.Cmd) {
	switch m := m.(type) {
	case msg.AgentStatusMsg:
		a.connected = m.Connected
		a.agentVersion = m.Version
		a.healthErr = m.Error
		return a, nil

	case msg.AgentEventMsg:
		// Les événements système n'apparaissent plus dans le chat
		return a, nil

	case msg.AgentAlertsMsg:
		if len(a.seenIDs) > 5000 {
			a.seenIDs = make(map[string]bool)
		}
		for _, alert := range m {
			if a.seenIDs[alert.ID] {
				continue
			}
			a.seenIDs[alert.ID] = true
			content := alert.Detail
			if alert.Reasoning != "" {
				content += "\n" + alert.Reasoning
			}
			if alert.SuggestedAction != "" {
				content += "\n\n→ " + alert.SuggestedAction
			}
			meta := fmt.Sprintf("alerte %s | %s | conf %.2f",
				alert.Severity, alert.Title, alert.Confidence)
			a.addMsg("assistant", content, meta)
		}
		return a, nil

	case msg.AgentAnalyzeResultMsg:
		if m.Error != "" {
			a.addMsg("assistant", "Analyse indisponible : "+m.Error, "erreur agent")
			return a, nil
		}
		r := m.Response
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

	case msg.WindowSizeMsg:
		a.width = m.Width
		a.height = m.Height
		return a, nil

	case msg.KeyMsg:
		switch m.String() {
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
					return msg.AgentQueryMsg{Instruction: instruction}
				}
			}
		case "esc":
			a.inputBuf = ""
		case "backspace":
			if len(a.inputBuf) > 0 {
				a.inputBuf = a.inputBuf[:len(a.inputBuf)-1]
			}
		default:
			if len(m.String()) == 1 {
				a.inputBuf += m.String()
			}
		}
	}

	return a, nil
}

// View implémente PanelModel.View
func (a AgentPanel) View() string {
	h := a.height
	if h < 5 {
		h = 5
	}
	top := 2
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

	return styles.PanelBorder.Width(a.width).Render(inner)
}

// MessageType implémente PanelModel.MessageType
func (a AgentPanel) MessageType() msg.MessageType {
	return msg.MsgTypeAgent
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

	innerW := a.width - 4
	if innerW < 10 {
		innerW = 10
	}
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
