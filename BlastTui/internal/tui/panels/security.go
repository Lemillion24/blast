package panels

import (
	"fmt"
	"strings"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"github.com/Lemillion24/blast/internal/security"
	"github.com/Lemillion24/blast/internal/tui/msg"
	"github.com/Lemillion24/blast/internal/tui/styles"
)

// SecurityPanel affiche les alertes YARA, règles actives et processus suspects.
type SecurityPanel struct {
	PanelBase
	alerts           []security.Alert
	rules            []security.Rule
	scanState        string // "idle" | "scanning" | "done"
	scanner          *security.Scanner
	quickScanTargets []string
	lastError        string
}

func NewSecurityPanel(scanner *security.Scanner, quickScanTargets []string) SecurityPanel {
	return SecurityPanel{
		scanState:        "idle",
		scanner:          scanner,
		quickScanTargets: append([]string(nil), quickScanTargets...),
	}
}

// Init implémente PanelModel.Init
func (s SecurityPanel) Init() tea.Cmd {
	return security.LoadRulesForScannerCmd(s.scanner)
}

// Update implémente PanelModel.Update
func (s SecurityPanel) Update(teaMsg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := teaMsg.(type) {
	case msg.RulesLoadedMsg:
		s.rules = []security.Rule(msg)
	case msg.ScanResultMsg:
		s.scanState = "done"
		s.lastError = ""
		for _, a := range msg {
			s.alerts = append([]security.Alert{a}, s.alerts...)
		}
		if len(s.alerts) > 100 {
			s.alerts = s.alerts[:100]
		}
	case msg.SecurityErrorMsg:
		s.scanState = "error"
		s.lastError = msg.Operation + ": " + msg.Error
	case msg.ConfigChangedMsg:
		if msg.Config != nil {
			s.scanner = security.NewScanner(msg.Config.Security.RulesDir, &msg.Config.Yara)
			s.quickScanTargets = append(
				[]string(nil), msg.Config.Security.QuickScanTargets...,
			)
			return s, security.LoadRulesForScannerCmd(s.scanner)
		}
	case msg.KeyMsg:
		switch msg.String() {
		case "s":
			s.scanState = "scanning"
			return s, security.QuickScanTargetsCmd(s.scanner, s.quickScanTargets)
		case "r":
			return s, security.LoadRulesForScannerCmd(s.scanner)
		}
	}
	return s, nil
}

// View implémente PanelModel.View
func (s SecurityPanel) View() string {
	title := styles.PanelTitle.Render("Sécurité & YARA")

	// Bloc règles actives
	rulesTitle := styles.TextMuted.Render(fmt.Sprintf("Règles chargées : %d", len(s.rules)))
	var rulesList []string
	for i, r := range s.rules {
		if i >= 5 {
			rulesList = append(rulesList, styles.TextMuted.Render(fmt.Sprintf("  ... et %d autre(s)", len(s.rules)-5)))
			break
		}
		rulesList = append(rulesList, fmt.Sprintf("  ✓ %s [%s]", r.Name, r.Source))
	}

	// Bloc alertes
	alertsTitle := styles.AlertCritical.Render(fmt.Sprintf("Alertes (%d)", len(s.alerts)))
	var alertRows []string
	for i, a := range s.alerts {
		if i >= 10 {
			break
		}
		severity := severityBadge(a.Severity)
		alertRows = append(alertRows, fmt.Sprintf("  %s %s → %s", severity, a.RuleName, truncate(a.Target, 40)))
	}
	if len(s.alerts) == 0 {
		alertRows = append(alertRows, styles.TextMuted.Render("  Aucune alerte"))
	}

	hint := styles.TextMuted.Render("[s] Scan rapide  [r] Recharger règles")
	status := ""
	if s.lastError != "" {
		status = styles.AlertCritical.Render("Erreur : " + truncate(s.lastError, 100))
	}

	return styles.PanelBorder.Render(
		lipgloss.JoinVertical(lipgloss.Left,
			title, "",
			rulesTitle,
			strings.Join(rulesList, "\n"),
			"",
			alertsTitle,
			strings.Join(alertRows, "\n"),
			"",
			status,
			hint,
		),
	)
}

// SetSize implémente PanelModel.SetSize
// MessageType implémente PanelModel.MessageType
func (s SecurityPanel) MessageType() msg.MessageType {
	return msg.MsgTypeSecurity
}

func severityBadge(level string) string {
	switch strings.ToLower(level) {
	case "critical":
		return styles.BadgeDanger.Render("CRIT")
	case "high":
		return lipgloss.NewStyle().
			Background(styles.ColorWarning).
			Foreground(lipgloss.Color("#000000")).
			Padding(0, 1).Render("HIGH")
	default:
		return lipgloss.NewStyle().
			Background(styles.ColorMuted).
			Foreground(lipgloss.Color("#FFFFFF")).
			Padding(0, 1).Render("INFO")
	}
}
