package agentapi

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestNewClientRejectsRemoteHostByDefault(t *testing.T) {
	t.Setenv("BLAST_AGENT_ALLOWED_HOSTS", "")
	client := NewClient("http://169.254.169.254")

	err := client.Health()
	if !errors.Is(err, ErrAgentHostNotAllowed) {
		t.Fatalf("Health() error = %v, want ErrAgentHostNotAllowed", err)
	}
}

func TestNewClientAllowsExplicitHost(t *testing.T) {
	t.Setenv("BLAST_AGENT_ALLOWED_HOSTS", "agent.internal")
	client := NewClient("https://agent.internal:8443")

	if client.configErr != nil {
		t.Fatalf("explicitly allowed host rejected: %v", client.configErr)
	}
	if client.baseURL != "https://agent.internal:8443" {
		t.Fatalf("baseURL = %q", client.baseURL)
	}
}

func TestNewClientRequiresHTTPSForExplicitRemoteHost(t *testing.T) {
	t.Setenv("BLAST_AGENT_ALLOWED_HOSTS", "agent.internal")
	client := NewClient("http://agent.internal:8080")
	if client.configErr == nil {
		t.Fatal("remote HTTP endpoint accepted")
	}
}

func TestNewClientRejectsCredentialsAndPaths(t *testing.T) {
	t.Setenv("BLAST_AGENT_ALLOWED_HOSTS", "")
	for _, rawURL := range []string{
		"file:///tmp/agent.sock",
		"http://user:pass@127.0.0.1:8080",
		"http://127.0.0.1:8080/prefix",
	} {
		t.Run(rawURL, func(t *testing.T) {
			if client := NewClient(rawURL); client.configErr == nil {
				t.Fatalf("NewClient(%q) accepted an unsafe URL", rawURL)
			}
		})
	}
}

func TestClientDoesNotFollowRedirects(t *testing.T) {
	var redirectedRequests atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		redirectedRequests.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()

	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusTemporaryRedirect)
	}))
	defer redirector.Close()

	client := NewClient(redirector.URL)
	if err := client.Health(); err == nil {
		t.Fatal("Health() succeeded on a redirect")
	}
	if got := redirectedRequests.Load(); got != 0 {
		t.Fatalf("redirect target received %d request(s), want 0", got)
	}
}

func TestPostRejectsRedirectStatus(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Location", "http://127.0.0.1:1")
		w.WriteHeader(http.StatusTemporaryRedirect)
	}))
	defer server.Close()

	client := NewClient(server.URL)
	if err := client.SendSystemEvent(SystemEvent{}); err == nil {
		t.Fatal("SendSystemEvent() succeeded on a redirect response")
	}
}
