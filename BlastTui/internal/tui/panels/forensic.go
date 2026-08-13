package panels

import (
	"context"
	"fmt"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"github.com/Lemillion24/blast/internal/forensic"
	"github.com/Lemillion24/blast/internal/tui/msg"
	"github.com/Lemillion24/blast/internal/tui/styles"
)

// ForensicPanel affiche la timeline des événements et permet l'export.
type ForensicPanel struct {
	PanelBase
	events     []forensic.Event
	exporting  bool
	lastExport string
	exportDir  string
	maxEvents  int
	store      *forensic.EventStore
	lastError  string
}

func NewForensicPanel(
	exportDir string,
	maxEvents int,
	store *forensic.EventStore,
) ForensicPanel {
	if maxEvents <= 0 {
		maxEvents = 500
	}
	return ForensicPanel{exportDir: exportDir, maxEvents: maxEvents, store: store}
}

// Init implémente PanelModel.Init
func (f ForensicPanel) Init() tea.Cmd {
	if f.store == nil {
		return nil
	}
	store := f.store
	limit := f.maxEvents
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		events, err := store.Query(ctx, forensic.QueryOptions{Limit: limit})
		if err != nil {
			return msg.ForensicPersistResultMsg{Error: err.Error()}
		}
		return msg.ForensicEventsLoadedMsg(events)
	}
}

// Update implémente PanelModel.Update
func (f ForensicPanel) Update(teaMsg tea.Msg) (tea.Model, tea.Cmd) {
	switch message := teaMsg.(type) {
	case msg.EventMsg:
		event := forensic.Event(message)
		f.events = append([]forensic.Event{event}, f.events...)
		if len(f.events) > f.maxEvents {
			f.events = f.events[:f.maxEvents]
		}
		return f, persistEventCmd(f.store, event)
	case msg.ForensicEventsLoadedMsg:
		f.events = append([]forensic.Event(nil), message...)
	case msg.ForensicPersistResultMsg:
		f.lastError = message.Error
	case msg.ConfigChangedMsg:
		if message.Config != nil {
			if message.Config.Forensic.ExportDir != "" {
				f.exportDir = message.Config.Forensic.ExportDir
			}
			if message.Config.Forensic.MaxEvents > 0 {
				f.maxEvents = message.Config.Forensic.MaxEvents
				if len(f.events) > f.maxEvents {
					f.events = f.events[:f.maxEvents]
				}
			}
		}
	case msg.KeyMsg:
		switch message.String() {
		case "e":
			f.exporting = true
			return f, forensic.ExportJSONCmd(f.events, f.exportDir)
		case "E":
			f.exporting = true
			return f, forensic.ExportCSVCmd(f.events, f.exportDir)
		case "h":
			f.exporting = true
			return f, forensic.ExportHTMLCmd(f.events, f.exportDir)
		case "x":
			f.exporting = true
			return f, forensic.ExportSTIXCmd(f.events, f.exportDir)
		case "c":
			f.events = nil
		}
	case msg.ExportDoneMsg:
		f.exporting = false
		f.lastExport = string(message)
	}
	return f, nil
}

// View implémente PanelModel.View
func (f ForensicPanel) View() string {
	title := styles.PanelTitle.Render("Forensic & Timeline")

	var rows []string
	header := fmt.Sprintf("%-20s %-12s %-15s %s", "HORODATAGE", "TYPE", "SOURCE", "DÉTAIL")
	rows = append(rows, styles.TextMuted.Render(header))
	rows = append(rows, strings.Repeat("─", 90))

	for i, e := range f.events {
		if i >= 20 {
			rows = append(rows, styles.TextMuted.Render(fmt.Sprintf("  ... %d événement(s) plus anciens", len(f.events)-20)))
			break
		}
		ts := e.Timestamp.Format(time.RFC3339)
		row := fmt.Sprintf("%-20s %-12s %-15s %s",
			ts,
			eventTypeBadge(e.Type),
			truncate(e.Source, 15),
			truncate(e.Detail, 50),
		)
		rows = append(rows, row)
	}

	if len(f.events) == 0 {
		rows = append(rows, styles.TextMuted.Render("  Aucun événement enregistré"))
	}

	exportStatus := ""
	if f.exporting {
		exportStatus = styles.AlertWarning.Render("  Export en cours...")
	} else if f.lastExport != "" {
		exportStatus = styles.TextMuted.Render("  Exporté : " + f.lastExport)
	}

	hint := styles.TextMuted.Render(
		"[e] JSON  [E] CSV  [h] HTML  [x] STIX  [c] Effacer la vue",
	)
	if f.lastError != "" {
		exportStatus = styles.AlertCritical.Render("  SQLite : " + f.lastError)
	}

	return styles.PanelBorder.Render(
		lipgloss.JoinVertical(lipgloss.Left,
			title, "",
			strings.Join(rows, "\n"),
			"",
			exportStatus,
			hint,
		),
	)
}

func persistEventCmd(store *forensic.EventStore, event forensic.Event) tea.Cmd {
	if store == nil {
		return nil
	}
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := store.Insert(ctx, event); err != nil {
			return msg.ForensicPersistResultMsg{Error: err.Error()}
		}
		return msg.ForensicPersistResultMsg{}
	}
}

// SetSize implémente PanelModel.SetSize
// MessageType implémente PanelModel.MessageType
func (f ForensicPanel) MessageType() msg.MessageType {
	return msg.MsgTypeForensic
}

func eventTypeBadge(t string) string {
	switch t {
	case "ALERT":
		return styles.BadgeDanger.Render("ALERT")
	case "SCAN":
		return lipgloss.NewStyle().
			Background(lipgloss.Color("#1A6B4A")).
			Foreground(lipgloss.Color("#FFFFFF")).
			Padding(0, 1).Render("SCAN ")
	case "NET":
		return lipgloss.NewStyle().
			Background(lipgloss.Color("#1A3A6B")).
			Foreground(lipgloss.Color("#FFFFFF")).
			Padding(0, 1).Render("NET  ")
	default:
		return styles.TextMuted.Render("INFO ")
	}
}
