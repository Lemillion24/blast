package agentapi

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"time"
)

const (
	defaultBaseURL = "http://127.0.0.1:8080"
	httpTimeout    = 10 * time.Second
)

// Client communique avec l'API de l'agent IA BLAST.
type Client struct {
	baseURL string
	http    *http.Client
	apiKey  string
}

// NewClient crée un client pour l'agent API.
// BLAST_API_KEY est lue depuis l'environnement pour l'authentification Bearer.
func NewClient(baseURL string) *Client {
	if baseURL == "" {
		baseURL = defaultBaseURL
	}

	tr := &http.Transport{
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
		},
	}

	return &Client{
		baseURL: baseURL,
		http:    &http.Client{Timeout: httpTimeout, Transport: tr},
		apiKey:  os.Getenv("BLAST_API_KEY"),
	}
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
	req, err := http.NewRequest(http.MethodGet, c.baseURL+"/api/v1/health", nil)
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
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("agent health: status %d", resp.StatusCode)
	}
	return nil
}

// SystemEvent représente les métriques système envoyées à l'agent.
type SystemEvent struct {
	CPUPercent    float64 `json:"cpu_percent"`
	MemUsedBytes  int64   `json:"mem_used_bytes"`
	MemTotalBytes int64   `json:"mem_total_bytes"`
	MemPercent    float64 `json:"mem_percent"`
	DiskUsedBytes int64   `json:"disk_used_bytes"`
	DiskTotalBytes int64  `json:"disk_total_bytes"`
	DiskPercent   float64 `json:"disk_percent"`
}

// SendSystemEvent envoie les métriques système à l'agent.
func (c *Client) SendSystemEvent(ev SystemEvent) error {
	return c.post("/api/v1/events/system", ev)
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
	return c.post("/api/v1/events/network", ev)
}

// Alert représente une alerte de sécurité pour l'agent.
type Alert struct {
	Severity  string `json:"severity"`
	RuleName  string `json:"rule_name"`
	Target    string `json:"target"`
	Detail    string `json:"detail"`
	Source    string `json:"source"`
}

// SecurityEvent regroupe les alertes.
type SecurityEvent struct {
	Alerts []Alert `json:"alerts"`
}

// SendSecurityEvent envoie des alertes de sécurité à l'agent.
func (c *Client) SendSecurityEvent(ev SecurityEvent) error {
	return c.post("/api/v1/events/security", ev)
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
	url := fmt.Sprintf("%s/api/v1/alerts?limit=%d", c.baseURL, limit)
	req, err := http.NewRequest(http.MethodGet, url, nil)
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
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("get alerts: status %d", resp.StatusCode)
	}
	var alerts []EnrichedAlert
	if err := json.NewDecoder(resp.Body).Decode(&alerts); err != nil {
		return nil, fmt.Errorf("decode alerts: %w", err)
	}
	return alerts, nil
}

// AnalysisResponse est la réponse de l'API /analyze.
type AnalysisResponse struct {
	ThreatLevel    string  `json:"threat_level"`
	Confidence     float64 `json:"confidence"`
	Reasoning      string  `json:"reasoning"`
	SuggestedAction string `json:"suggested_action"`
	RawLLMOutput   string  `json:"raw_llm_output"`
	ModelUsed      string  `json:"model_used"`
}

// Analyze envoie une instruction à l'agent pour analyse LLM.
func (c *Client) Analyze(instruction string, data map[string]any) (*AnalysisResponse, error) {
	body := map[string]any{
		"context":     "tui",
		"instruction": instruction,
		"data":        data,
	}
	var buf bytes.Buffer
	if err := json.NewEncoder(&buf).Encode(body); err != nil {
		return nil, fmt.Errorf("encode analyze: %w", err)
	}
	req, err := http.NewRequest(http.MethodPost, c.baseURL+"/api/v1/analyze", &buf)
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
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("post analyze: status %d", resp.StatusCode)
	}
	var result AnalysisResponse
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, fmt.Errorf("decode analyze: %w", err)
	}
	return &result, nil
}

func (c *Client) post(path string, body any) error {
	data, err := json.Marshal(body)
	if err != nil {
		return fmt.Errorf("marshal: %w", err)
	}
	req, err := http.NewRequest(http.MethodPost, c.baseURL+path, bytes.NewReader(data))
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
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return fmt.Errorf("post %s: status %d", path, resp.StatusCode)
	}
	return nil
}
