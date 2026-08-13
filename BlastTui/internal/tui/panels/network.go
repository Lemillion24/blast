package panels

import (
	"fmt"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"github.com/Lemillion24/blast/internal/network"
	"github.com/Lemillion24/blast/internal/tui/msg"
	"github.com/Lemillion24/blast/internal/tui/styles"
)

// NetworkPanel affiche les connexions actives avec PID ↔ socket ↔ DNS.
type NetworkPanel struct {
	PanelBase
	connections []network.Connection
	filter      string
	filtering   bool
	resolveDNS  bool
	dnsCacheTTL time.Duration
}

func NewNetworkPanel(resolveDNS bool, dnsCacheTTL time.Duration) NetworkPanel {
	if dnsCacheTTL <= 0 {
		dnsCacheTTL = 5 * time.Minute
	}
	network.SetDNSCacheTTL(dnsCacheTTL)
	return NetworkPanel{resolveDNS: resolveDNS, dnsCacheTTL: dnsCacheTTL}
}

// Init implémente PanelModel.Init
func (n NetworkPanel) Init() tea.Cmd {
	return fetchConnectionsCmd(n.resolveDNS)
}

// Update implémente PanelModel.Update
func (n NetworkPanel) Update(teaMsg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := teaMsg.(type) {
	case msg.ConnectionsMsg:
		n.connections = []network.Connection(msg)
		return n, nil
	case msg.RefreshMsg, msg.TickMsg:
		return n, fetchConnectionsCmd(n.resolveDNS)
	case msg.ConfigChangedMsg:
		if msg.Config != nil {
			n.resolveDNS = msg.Config.Network.ResolveDNS
			if msg.Config.Network.DNSCacheTTL > 0 {
				n.dnsCacheTTL = msg.Config.Network.DNSCacheTTL
				network.SetDNSCacheTTL(n.dnsCacheTTL)
			}
		}
	case msg.KeyMsg:
		if n.filtering {
			switch msg.String() {
			case "enter", "esc":
				n.filtering = false
				if msg.String() == "esc" {
					n.filter = ""
				}
			case "backspace":
				if len(n.filter) > 0 {
					n.filter = n.filter[:len(n.filter)-1]
				}
			default:
				if len(msg.String()) == 1 {
					n.filter += msg.String()
				}
			}
			return n, nil
		}
		switch msg.String() {
		case "/":
			n.filtering = true
			n.filter = ""
		case "c":
			n.filter = ""
		}
	}
	return n, nil
}

// View implémente PanelModel.View
func (n NetworkPanel) View() string {
	title := styles.PanelTitle.Render("Surveillance Réseau")
	subtitle := styles.TextMuted.Render("PID ↔ Socket ↔ Destination DNS")

	// Barre de filtre
	filterBar := ""
	if n.filtering {
		filterBar = styles.AlertWarning.Render("Filtre: ") + n.filter + "█"
	} else if n.filter != "" {
		filterBar = styles.TextMuted.Render("Filtre: "+n.filter+" ") +
			styles.TextMuted.Render("[c] effacer  [/] modifier")
	}

	header := fmt.Sprintf("%-8s %-20s %-22s %-22s %-10s %-30s",
		"PID", "PROCESSUS", "LOCAL", "DISTANT", "ÉTAT", "HOSTNAME")
	header = styles.TextMuted.Render(header)

	filtered := n.filteredConnections()

	var rows []string
	rows = append(rows, header)
	rows = append(rows, strings.Repeat("─", 120))

	for _, c := range filtered {
		state := c.State
		stateStyle := lipgloss.NewStyle()
		switch state {
		case "ESTABLISHED":
			stateStyle = lipgloss.NewStyle().Foreground(styles.ColorPrimary)
		case "TIME_WAIT", "CLOSE_WAIT":
			stateStyle = lipgloss.NewStyle().Foreground(styles.ColorWarning)
		case "SYN_SENT":
			stateStyle = lipgloss.NewStyle().Foreground(styles.ColorDanger)
		}

		row := fmt.Sprintf("%-8d %-20s %-22s %-22s %-10s %-30s",
			c.PID,
			truncate(c.ProcessName, 20),
			c.LocalAddr,
			c.RemoteAddr,
			stateStyle.Render(truncate(state, 10)),
			truncate(c.Hostname, 30),
		)
		rows = append(rows, row)
	}

	if len(filtered) == 0 && n.filter != "" {
		rows = append(rows, styles.TextMuted.Render("  Aucune connexion correspondant au filtre"))
	} else if len(filtered) == 0 {
		rows = append(rows, styles.TextMuted.Render("  Aucune connexion active..."))
	}

	footer := styles.TextMuted.Render(
		fmt.Sprintf("\n  %d/%d connexion(s)  [/] Filtrer", len(filtered), len(n.connections)),
	)

	parts := []string{title, subtitle, ""}
	if filterBar != "" {
		parts = append(parts, filterBar, "")
	}
	parts = append(parts, strings.Join(rows, "\n"), footer)

	return styles.PanelBorder.Render(
		lipgloss.JoinVertical(lipgloss.Left, parts...),
	)
}

// SetSize implémente PanelModel.SetSize
// MessageType implémente PanelModel.MessageType
func (n NetworkPanel) MessageType() msg.MessageType {
	return msg.MsgTypeNetwork
}

// filteredConnections retourne les connexions qui matchent le filtre.
func (n NetworkPanel) filteredConnections() []network.Connection {
	if n.filter == "" {
		return n.connections
	}
	f := strings.ToLower(n.filter)
	var result []network.Connection
	for _, c := range n.connections {
		line := strings.ToLower(fmt.Sprintf("%d %s %s %s %s %s",
			c.PID, c.ProcessName, c.LocalAddr, c.RemoteAddr, c.State, c.Hostname))
		if strings.Contains(line, f) {
			result = append(result, c)
		}
	}
	return result
}

// ─── Commandes ───

func fetchConnectionsCmd(resolveDNS bool) tea.Cmd {
	return func() tea.Msg {
		conns, err := network.ListConnectionsWithOptions(resolveDNS)
		if err != nil {
			return nil
		}
		return msg.ConnectionsMsg(conns)
	}
}
