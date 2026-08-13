package network

import (
	"os"
	"path/filepath"
	"testing"
)

func TestTCPState(t *testing.T) {
	tests := []struct {
		hex  string
		want string
	}{
		{"01", "ESTABLISHED"},
		{"02", "SYN_SENT"},
		{"03", "SYN_RECV"},
		{"04", "FIN_WAIT1"},
		{"05", "FIN_WAIT2"},
		{"06", "TIME_WAIT"},
		{"07", "CLOSE"},
		{"08", "CLOSE_WAIT"},
		{"09", "LAST_ACK"},
		{"0A", "LISTEN"},
		{"0B", "CLOSING"},
		{"FF", "UNKNOWN"},
		{"", "UNKNOWN"},
	}

	for _, tt := range tests {
		t.Run(tt.hex, func(t *testing.T) {
			got := tcpState(tt.hex)
			if got != tt.want {
				t.Errorf("tcpState(%q) = %q, want %q", tt.hex, got, tt.want)
			}
		})
	}
}

func TestHexToAddr_IPv4(t *testing.T) {
	tests := []struct {
		hex  string
		want string
	}{
		{"0F02000A:1F90", "10.0.2.15:8080"},
		{"0100007F:0016", "127.0.0.1:22"},
		{"00000000:0000", "0.0.0.0:0"},
		{"0A000001:0050", "1.0.0.10:80"},
	}

	for _, tt := range tests {
		t.Run(tt.hex, func(t *testing.T) {
			got := hexToAddr(tt.hex)
			if got != tt.want {
				t.Errorf("hexToAddr(%q) = %q, want %q", tt.hex, got, tt.want)
			}
		})
	}
}

func TestHexToAddr_IPv6(t *testing.T) {
	tests := []struct {
		name string
		hex  string
		want string
	}{
		{"IPv4 mapped", "0000000000000000FFFF00000100007F:1F90", "[127.0.0.1]:8080"},
		{"unspecified", "00000000000000000000000000000000:0000", "[::]:0"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := hexToAddr(tt.hex)
			if got != tt.want {
				t.Errorf("hexToAddr(%q) = %q, want %q", tt.hex, got, tt.want)
			}
		})
	}
}

func TestHexToAddr_Malformed(t *testing.T) {
	tests := []struct {
		hex    string
		prefix string // expected prefix (exact behavior depends on implementation)
	}{
		{"nothex:port", ""},
		{"", ""},
		{"toomany:parts:here", "toomany:parts:here"},
	}

	for _, tt := range tests {
		t.Run(tt.hex, func(t *testing.T) {
			got := hexToAddr(tt.hex)
			// For malformed input, just ensure no panic and consistent output
			if got == "" && tt.hex != "" {
				t.Errorf("hexToAddr(%q) returned empty for non-empty input", tt.hex)
			}
		})
	}
}

func TestParseProcNetTCP(t *testing.T) {
	tcpData := `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 12345 1 0000000000000000 100 0 0 10 0
   1: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 23456 1 0000000000000000 100 0 0 10 0
   2: 0F02000A:1F90 0100007F:0BCD 01 00000000:00000000 00:00000000 00000000  1000        0 34567 1 0000000000000000 100 0 0 10 0
`

	tmpDir := t.TempDir()
	tmpFile := filepath.Join(tmpDir, "tcp")
	if err := os.WriteFile(tmpFile, []byte(tcpData), 0644); err != nil {
		t.Fatalf("failed to write test file: %v", err)
	}

	conns, err := parseProcNetTCP(tmpFile)
	if err != nil {
		t.Fatalf("parseProcNetTCP() error = %v", err)
	}

	if len(conns) != 3 {
		t.Fatalf("parseProcNetTCP() returned %d connections, want 3", len(conns))
	}

	tests := []struct {
		index      int
		localAddr  string
		remoteAddr string
		state      string
		inode      string
	}{
		{0, "0.0.0.0:22", "0.0.0.0:0", "LISTEN", "12345"},
		{1, "127.0.0.1:8080", "0.0.0.0:0", "LISTEN", "23456"},
		{2, "10.0.2.15:8080", "127.0.0.1:3021", "ESTABLISHED", "34567"},
	}

	for _, tt := range tests {
		c := conns[tt.index]
		if c.LocalAddr != tt.localAddr {
			t.Errorf("conns[%d].LocalAddr = %q, want %q", tt.index, c.LocalAddr, tt.localAddr)
		}
		if c.RemoteAddr != tt.remoteAddr {
			t.Errorf("conns[%d].RemoteAddr = %q, want %q", tt.index, c.RemoteAddr, tt.remoteAddr)
		}
		if c.State != tt.state {
			t.Errorf("conns[%d].State = %q, want %q", tt.index, c.State, tt.state)
		}
		if c.Inode != tt.inode {
			t.Errorf("conns[%d].Inode = %q, want %q", tt.index, c.Inode, tt.inode)
		}
	}
}

func TestParseProcNetTCP_Empty(t *testing.T) {
	// A file containing only the header
	tcpData := `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
`

	tmpDir := t.TempDir()
	tmpFile := filepath.Join(tmpDir, "tcp_empty")
	if err := os.WriteFile(tmpFile, []byte(tcpData), 0644); err != nil {
		t.Fatalf("failed to write test file: %v", err)
	}

	conns, err := parseProcNetTCP(tmpFile)
	if err != nil {
		t.Fatalf("parseProcNetTCP(empty) error = %v", err)
	}
	if len(conns) != 0 {
		t.Errorf("parseProcNetTCP(empty) = %d conns, want 0", len(conns))
	}
}

func TestExtractInode(t *testing.T) {
	tests := []struct {
		inode string
		want  string
		ok    bool
	}{
		{"12345", "12345", true},
		{"0", "", false},
		{"", "", false},
	}

	for _, tt := range tests {
		c := Connection{Inode: tt.inode}
		got, ok := extractInode(c)
		if ok != tt.ok {
			t.Errorf("extractInode(inode=%q) ok = %v, want %v", tt.inode, ok, tt.ok)
		}
		if got != tt.want {
			t.Errorf("extractInode(inode=%q) = %q, want %q", tt.inode, got, tt.want)
		}
	}
}
