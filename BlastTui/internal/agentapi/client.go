package agentapi

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

const (
	defaultBaseURL = "http://127.0.0.1:8080"
	httpTimeout    = 10 * time.Second
)

// Client communique avec l'API de l'agent IA BLAST.
type Client struct {
	baseURL   string
	http      *http.Client
	apiKey    string
	configErr error
}

var ErrAgentHostNotAllowed = errors.New("agent host is not allowed")

// HTTPStatusError permet au circuit breaker de distinguer une erreur
// permanente (4xx) d'une panne transitoire (429/5xx).
type HTTPStatusError struct {
	Operation  string
	StatusCode int
}

func (e *HTTPStatusError) Error() string {
	return fmt.Sprintf("%s: status %d", e.Operation, e.StatusCode)
}

func IsRetryableError(err error) bool {
	var statusErr *HTTPStatusError
	if errors.As(err, &statusErr) {
		return statusErr.StatusCode == http.StatusTooManyRequests || statusErr.StatusCode >= 500
	}
	return true
}

// NewClient crée un client pour l'agent API.
// BLAST_API_KEY est lue depuis l'environnement pour l'authentification Bearer.
func NewClient(baseURL string) *Client {
	return NewClientWithKey(baseURL, os.Getenv("BLAST_API_KEY"))
}

// NewClientWithKey crée un client avec une clé API explicite (au lieu de l'environnement).
func NewClientWithKey(baseURL string, apiKey string) *Client {
	if baseURL == "" {
		baseURL = os.Getenv("BLAST_AGENT_URL")
		if baseURL == "" {
			baseURL = defaultBaseURL
		}
	}
	normalizedURL, configErr := validateBaseURL(baseURL)

	tr := &http.Transport{
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
		},
	}

	return &Client{
		baseURL: normalizedURL,
		http: &http.Client{
			Timeout:   httpTimeout,
			Transport: tr,
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		apiKey:    apiKey,
		configErr: configErr,
	}
}

// ConfigErr retourne l'erreur de configuration (URL agent invalide), le cas échéant.
func (c *Client) ConfigErr() error {
	return c.configErr
}

func validateBaseURL(rawURL string) (string, error) {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return "", fmt.Errorf("invalid BLAST_AGENT_URL: %w", err)
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return "", fmt.Errorf("invalid BLAST_AGENT_URL scheme %q", parsed.Scheme)
	}
	if parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", fmt.Errorf("invalid BLAST_AGENT_URL: expected an origin without credentials, query or fragment")
	}
	if parsed.Path != "" && parsed.Path != "/" {
		return "", fmt.Errorf("invalid BLAST_AGENT_URL: path must be empty")
	}

	host := strings.ToLower(strings.TrimSuffix(parsed.Hostname(), "."))
	if !isAllowedAgentHost(host) {
		return "", fmt.Errorf("%w: %s", ErrAgentHostNotAllowed, host)
	}
	if !isLoopbackAgentHost(host) && parsed.Scheme != "https" {
		return "", fmt.Errorf("invalid BLAST_AGENT_URL: remote agents require HTTPS")
	}
	parsed.Path = ""
	return strings.TrimRight(parsed.String(), "/"), nil
}

func isAllowedAgentHost(host string) bool {
	if isLoopbackAgentHost(host) {
		return true
	}
	for _, allowed := range strings.Split(os.Getenv("BLAST_AGENT_ALLOWED_HOSTS"), ",") {
		if strings.EqualFold(strings.TrimSuffix(strings.TrimSpace(allowed), "."), host) {
			return true
		}
	}
	return false
}

func isLoopbackAgentHost(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func (c *Client) endpoint(path string) (string, error) {
	if c.configErr != nil {
		return "", c.configErr
	}
	if !strings.HasPrefix(path, "/") {
		return "", fmt.Errorf("invalid agent API path %q", path)
	}
	return c.baseURL + path, nil
}

// authHeader ajoute le Bearer token si disponible.
func (c *Client) authHeader() http.Header {
	h := http.Header{}
	if c.apiKey != "" {
		h.Set("Authorization", "Bearer "+c.apiKey)
	}
	return h
}

// Health vérifie que l'agent est joignable.
func (c *Client) Health() error {
	return c.HealthContext(context.Background())
}

// HealthContext vérifie la santé de l'agent avec annulation explicite.
func (c *Client) HealthContext(ctx context.Context) error {
	endpoint, err := c.endpoint("/api/v1/health")
	if err != nil {
		return fmt.Errorf("health request: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return fmt.Errorf("health request: %w", err)
	}
	for k, v := range c.authHeader() {
		req.Header[k] = v
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("agent health: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return &HTTPStatusError{Operation: "agent health", StatusCode: resp.StatusCode}
	}
	return nil
}

// SystemEvent représente les métriques système envoyées à l'agent.
type SystemEvent struct {
	CPUPercent     float64        `json:"cpu_percent"`
	MemUsedBytes   int64          `json:"mem_used_bytes"`
	MemTotalBytes  int64          `json:"mem_total_bytes"`
	MemPercent     float64        `json:"mem_percent"`
	DiskUsedBytes  int64          `json:"disk_used_bytes"`
	DiskTotalBytes int64          `json:"disk_total_bytes"`
	DiskPercent    float64        `json:"disk_percent"`
	TopProcesses   []ProcessBrief `json:"top_processes"`
}

type ProcessBrief struct {
	PID         int32   `json:"pid"`
	Name        string  `json:"name"`
	CPUPercent  float64 `json:"cpu_percent"`
	MemRSSBytes int64   `json:"mem_rss_bytes"`
	Username    string  `json:"username"`
	Status      string  `json:"status"`
}

// SendSystemEvent envoie les métriques système à l'agent.
func (c *Client) SendSystemEvent(ev SystemEvent) error {
	return c.SendSystemEventContext(context.Background(), ev)
}

func (c *Client) SendSystemEventContext(ctx context.Context, ev SystemEvent) error {
	return c.postContext(ctx, "/api/v1/events/system", ev)
}

// Connection représente une connexion réseau pour l'agent.
type Connection struct {
	PID         int    `json:"pid"`
	ProcessName string `json:"process_name"`
	LocalAddr   string `json:"local_addr"`
	RemoteAddr  string `json:"remote_addr"`
	State       string `json:"state"`
	Hostname    string `json:"hostname"`
	Protocol    string `json:"protocol"`
}

// NetworkEvent regroupe les connexions réseau.
type NetworkEvent struct {
	Connections []Connection `json:"connections"`
}

// SendNetworkEvent envoie les connexions réseau à l'agent.
func (c *Client) SendNetworkEvent(ev NetworkEvent) error {
	return c.SendNetworkEventContext(context.Background(), ev)
}

func (c *Client) SendNetworkEventContext(ctx context.Context, ev NetworkEvent) error {
	return c.postContext(ctx, "/api/v1/events/network", ev)
}

// Alert représente une alerte de sécurité pour l'agent.
type Alert struct {
	Severity string `json:"severity"`
	RuleName string `json:"rule_name"`
	Target   string `json:"target"`
	Detail   string `json:"detail"`
	Source   string `json:"source"`
}

// SecurityEvent regroupe les alertes.
type SecurityEvent struct {
	Alerts []Alert `json:"alerts"`
}

// SendSecurityEvent envoie des alertes de sécurité à l'agent.
func (c *Client) SendSecurityEvent(ev SecurityEvent) error {
	return c.SendSecurityEventContext(context.Background(), ev)
}

func (c *Client) SendSecurityEventContext(ctx context.Context, ev SecurityEvent) error {
	return c.postContext(ctx, "/api/v1/events/security", ev)
}

// ─── Fetch enrichies ───

// EnrichedAlert représente une alerte enrichie par l'agent IA.
type EnrichedAlert struct {
	ID              string  `json:"id"`
	Timestamp       string  `json:"timestamp"`
	Severity        string  `json:"severity"`
	Title           string  `json:"title"`
	Detail          string  `json:"detail"`
	Confidence      float64 `json:"confidence"`
	Reasoning       string  `json:"reasoning"`
	SuggestedAction string  `json:"suggested_action"`
	LLMModel        string  `json:"llm_model"`
}

// GetAlerts récupère les alertes enrichies depuis l'agent.
func (c *Client) GetAlerts(limit int) ([]EnrichedAlert, error) {
	endpoint, err := c.endpoint(fmt.Sprintf("/api/v1/alerts?limit=%d", limit))
	if err != nil {
		return nil, fmt.Errorf("get alerts request: %w", err)
	}
	req, err := http.NewRequest(http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("get alerts request: %w", err)
	}
	for k, v := range c.authHeader() {
		req.Header[k] = v
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("get alerts: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, &HTTPStatusError{Operation: "get alerts", StatusCode: resp.StatusCode}
	}
	var alerts []EnrichedAlert
	if err := json.NewDecoder(resp.Body).Decode(&alerts); err != nil {
		return nil, fmt.Errorf("decode alerts: %w", err)
	}
	return alerts, nil
}

// AnalysisResponse est la réponse de l'API /analyze.
type AnalysisResponse struct {
	ThreatLevel     string  `json:"threat_level"`
	Confidence      float64 `json:"confidence"`
	Reasoning       string  `json:"reasoning"`
	SuggestedAction string  `json:"suggested_action"`
	RawLLMOutput    string  `json:"raw_llm_output"`
	ModelUsed       string  `json:"model_used"`
}

// Analyze envoie une instruction à l'agent pour analyse LLM.
func (c *Client) Analyze(instruction string, data map[string]any) (*AnalysisResponse, error) {
	return c.AnalyzeContext(context.Background(), instruction, data)
}

// AnalyzeContext envoie une instruction avec un contexte annulable.
func (c *Client) AnalyzeContext(ctx context.Context, instruction string, data map[string]any) (*AnalysisResponse, error) {
	body := map[string]any{
		"context":     "tui",
		"instruction": instruction,
		"data":        data,
	}
	var buf bytes.Buffer
	if err := json.NewEncoder(&buf).Encode(body); err != nil {
		return nil, fmt.Errorf("encode analyze: %w", err)
	}
	endpoint, err := c.endpoint("/api/v1/analyze")
	if err != nil {
		return nil, fmt.Errorf("analyze request: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, &buf)
	if err != nil {
		return nil, fmt.Errorf("analyze request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range c.authHeader() {
		req.Header[k] = v
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("post analyze: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, &HTTPStatusError{Operation: "post analyze", StatusCode: resp.StatusCode}
	}
	var result AnalysisResponse
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, fmt.Errorf("decode analyze: %w", err)
	}
	return &result, nil
}

func (c *Client) postContext(ctx context.Context, path string, body any) error {
	data, err := json.Marshal(body)
	if err != nil {
		return fmt.Errorf("marshal: %w", err)
	}
	endpoint, err := c.endpoint(path)
	if err != nil {
		return fmt.Errorf("post %s: %w", path, err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(data))
	if err != nil {
		return fmt.Errorf("new request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range c.authHeader() {
		req.Header[k] = v
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("post %s: %w", path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return &HTTPStatusError{Operation: "post " + path, StatusCode: resp.StatusCode}
	}
	return nil
}
