package client

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/hutchins79/lux/agent/internal/collector"
	"github.com/hutchins79/lux/agent/internal/config"
	"github.com/hutchins79/lux/agent/internal/executor"
)

type Client struct {
	cfg  *config.AgentConfig
	http *http.Client
}

func New(cfg *config.AgentConfig) *Client {
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: cfg.InsecureSkipVerify},
	}
	return &Client{
		cfg:  cfg,
		http: &http.Client{Transport: tr, Timeout: 60 * time.Second},
	}
}

type EnrollResponse struct {
	HostID     string `json:"host_id"`
	AgentToken string `json:"agent_token"`
}

func Enroll(serverURL, enrollmentToken, serviceName, displayName string, insecure bool) (*config.AgentConfig, error) {
	hostname, _ := os.Hostname()
	osFam := "linux"
	if runtime.GOOS == "windows" {
		osFam = "windows"
	}
	body, _ := json.Marshal(map[string]any{
		"enrollment_token": enrollmentToken,
		"hostname":         strings.Split(hostname, ".")[0],
		"os_family":        osFam,
		"agent_version":    config.Version,
	})
	tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: insecure}}
	hc := &http.Client{Transport: tr, Timeout: 30 * time.Second}
	url := strings.TrimRight(serverURL, "/") + "/api/v1/agent/enroll"
	resp, err := hc.Post(url, "application/json", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		msg, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("enrollment failed (%d): %s", resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	var er EnrollResponse
	if err := json.NewDecoder(resp.Body).Decode(&er); err != nil {
		return nil, err
	}
	return &config.AgentConfig{
		ServerURL:            strings.TrimRight(serverURL, "/"),
		HostID:               er.HostID,
		AgentToken:           er.AgentToken,
		ServiceName:          serviceName,
		DisplayName:          displayName,
		CheckinIntervalSec:   60,
		InventoryIntervalSec: 3600,
		InsecureSkipVerify:   insecure,
	}, nil
}

func (c *Client) authHeader() string {
	return "Bearer " + c.cfg.AgentToken
}

func (c *Client) PushCheckin(ctx context.Context, includeInventory bool) error {
	payload := map[string]any{
		"agent_version": config.Version,
		"timestamp":     time.Now().UTC().Format(time.RFC3339),
	}
	if includeInventory {
		if inv, err := collector.Collect(ctx); err == nil {
			payload["inventory"] = inv
		}
	}
	raw, _ := json.Marshal(payload)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.cfg.ServerURL+"/api/v1/agent/checkin", bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", c.authHeader())
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("checkin HTTP %d", resp.StatusCode)
	}
	return nil
}

func (c *Client) postLog(resultID, stream, chunk string) {
	raw, _ := json.Marshal(map[string]string{"stream": stream, "chunk": chunk})
	req, err := http.NewRequest(http.MethodPost, c.cfg.ServerURL+"/api/v1/agent/jobs/"+resultID+"/log", bytes.NewReader(raw))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", c.authHeader())
	resp, err := c.http.Do(req)
	if err == nil {
		resp.Body.Close()
	}
}

func (c *Client) postComplete(resultID string, exitCode int, rebooted bool) {
	raw, _ := json.Marshal(map[string]any{"exit_code": exitCode, "rebooted": rebooted})
	req, err := http.NewRequest(http.MethodPost, c.cfg.ServerURL+"/api/v1/agent/jobs/"+resultID+"/complete", bytes.NewReader(raw))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", c.authHeader())
	resp, err := c.http.Do(req)
	if err == nil {
		resp.Body.Close()
	}
}

func (c *Client) handleJob(ctx context.Context, job map[string]any) {
	resultID, _ := job["result_id"].(string)
	jobType, _ := job["job_type"].(string)
	if resultID == "" {
		return
	}

	if jobType == "inventory" {
		if err := c.PushCheckin(ctx, true); err != nil {
			c.postLog(resultID, "stderr", fmt.Sprintf("inventory error: %v\n", err))
			c.postComplete(resultID, 1, false)
			return
		}
		c.postLog(resultID, "stdout", "[agent] Inventory collected and pushed.\n")
		c.postComplete(resultID, 0, false)
		return
	}

	script, _ := job["script"].(string)
	shell, _ := job["shell"].(string)
	if script == "" {
		c.postLog(resultID, "stderr", "No executable script provided for job.\n")
		c.postComplete(resultID, 1, false)
		return
	}

	exitCode, rebooted := executor.RunScript(ctx, shell, script, func(stream, line string) {
		c.postLog(resultID, stream, line)
	})
	c.postComplete(resultID, exitCode, rebooted)
	// Push fresh inventory right after mutating jobs
	_ = c.PushCheckin(ctx, true)
}

// RunLoop maintains both scheduled push check-ins and an outbound HTTPS SSE pull stream.
func (c *Client) RunLoop(ctx context.Context) {
	// Immediate startup push with full inventory
	if err := c.PushCheckin(ctx, true); err != nil {
		log.Printf("initial checkin failed: %v", err)
	}

	// Background push ticker
	go func() {
		hbTicker := time.NewTicker(time.Duration(c.cfg.CheckinIntervalSec) * time.Second)
		invTicker := time.NewTicker(time.Duration(c.cfg.InventoryIntervalSec) * time.Second)
		defer hbTicker.Stop()
		defer invTicker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-hbTicker.C:
				_ = c.PushCheckin(ctx, false)
			case <-invTicker.C:
				_ = c.PushCheckin(ctx, true)
			}
		}
	}()

	// Persistent outbound SSE command stream with exponential reconnect backoff
	backoff := 3 * time.Second
	streamClient := &http.Client{
		Transport: c.http.Transport,
		Timeout:   0, // Streaming connection
	}
	for {
		if ctx.Err() != nil {
			return
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.cfg.ServerURL+"/api/v1/agent/stream", nil)
		if err != nil {
			time.Sleep(backoff)
			continue
		}
		req.Header.Set("Authorization", c.authHeader())
		req.Header.Set("Accept", "text/event-stream")

		resp, err := streamClient.Do(req)
		if err != nil || resp.StatusCode != http.StatusOK {
			if resp != nil {
				resp.Body.Close()
			}
			log.Printf("SSE stream disconnected (retrying in %v): %v", backoff, err)
			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff):
			}
			if backoff < 60*time.Second {
				backoff *= 2
			}
			continue
		}

		backoff = 3 * time.Second
		scanner := bufio.NewScanner(resp.Body)
		scanner.Buffer(make([]byte, 64*1024), 2*1024*1024)
		for scanner.Scan() {
			line := scanner.Text()
			if strings.HasPrefix(line, "data: ") {
				raw := strings.TrimPrefix(line, "data: ")
				var msg map[string]any
				if json.Unmarshal([]byte(raw), &msg) == nil {
					if msg["event"] == "job" {
						go c.handleJob(ctx, msg)
					}
				}
			}
		}
		resp.Body.Close()
	}
}
