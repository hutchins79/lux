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
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/hutchins79/lux/agent/internal/collector"
	"github.com/hutchins79/lux/agent/internal/config"
	"github.com/hutchins79/lux/agent/internal/executor"
)

type Client struct {
	cfg  *config.AgentConfig
	http *http.Client
	wg   sync.WaitGroup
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
	defer func() {
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}()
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

func drainAndClose(resp *http.Response) {
	if resp == nil || resp.Body == nil {
		return
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
}

func (c *Client) PushCheckin(ctx context.Context, includeInventory bool) error {
	payload := map[string]any{
		"agent_version": config.Version,
		"timestamp":     time.Now().UTC().Format(time.RFC3339),
	}
	if includeInventory {
		inv, err := collector.Collect(ctx)
		if err != nil {
			log.Printf("inventory collection skipped due to error: %v", err)
		} else {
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
	defer drainAndClose(resp)
	if resp.StatusCode >= 300 {
		return fmt.Errorf("checkin HTTP %d", resp.StatusCode)
	}
	return nil
}

func (c *Client) downloadArtifact(ctx context.Context, artifactID, destPath, expectedSHA256 string) error {
	if err := os.MkdirAll(filepath.Dir(destPath), 0o700); err != nil {
		return err
	}
	dlClient := &http.Client{Transport: c.http.Transport, Timeout: 10 * time.Minute}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.cfg.ServerURL+"/api/v1/agent/artifacts/"+artifactID, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", c.authHeader())
	resp, err := dlClient.Do(req)
	if err != nil {
		return err
	}
	defer drainAndClose(resp)
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("artifact download failed: HTTP %d", resp.StatusCode)
	}
	out, err := os.OpenFile(destPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(out, resp.Body)
	closeErr := out.Close()
	if copyErr != nil {
		_ = os.Remove(destPath)
		return copyErr
	}
	if closeErr != nil {
		_ = os.Remove(destPath)
		return closeErr
	}
	if expectedSHA256 != "" {
		if err := executor.VerifyFileSHA256(destPath, expectedSHA256); err != nil {
			_ = os.Remove(destPath)
			return err
		}
	}
	return nil
}

func (c *Client) postLog(resultID, stream, chunk string) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	raw, _ := json.Marshal(map[string]string{"stream": stream, "chunk": chunk})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.cfg.ServerURL+"/api/v1/agent/jobs/"+resultID+"/log", bytes.NewReader(raw))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", c.authHeader())
	resp, err := c.http.Do(req)
	if err == nil {
		drainAndClose(resp)
	}
}

func (c *Client) postComplete(resultID string, exitCode int, rebooted bool) {
	raw, _ := json.Marshal(map[string]any{"exit_code": exitCode, "rebooted": rebooted})
	for attempt := 0; attempt < 3; attempt++ {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.cfg.ServerURL+"/api/v1/agent/jobs/"+resultID+"/complete", bytes.NewReader(raw))
		if err != nil {
			cancel()
			return
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", c.authHeader())
		resp, err := c.http.Do(req)
		cancel()
		if err == nil {
			code := resp.StatusCode
			drainAndClose(resp)
			if code < 300 {
				return
			}
			log.Printf("postComplete(%s) HTTP %d (attempt %d)", resultID, code, attempt+1)
		} else {
			log.Printf("postComplete(%s) error (attempt %d): %v", resultID, attempt+1, err)
		}
		time.Sleep(time.Duration(attempt+1) * 2 * time.Second)
	}
}

func (c *Client) handleJob(ctx context.Context, job map[string]any) {
	defer c.wg.Done()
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

	if jobType == "patch_chain" {
		c.handlePatchChain(ctx, resultID, job)
		return
	}

	if jobType == "self_update" {
		c.handleSelfUpdate(ctx, resultID)
		return
	}

	// Stage artifact over HTTPS with SHA-256 verification when supplied (package jobs)
	if art, ok := job["artifact"].(map[string]any); ok {
		artID, _ := art["id"].(string)
		remotePath, _ := art["remote_path"].(string)
		sha, _ := art["sha256"].(string)
		if artID != "" && remotePath != "" {
			c.postLog(resultID, "stdout", fmt.Sprintf("[agent] Downloading artifact %s over HTTPS + SHA-256 verify...\n", artID))
			if err := c.downloadArtifact(ctx, artID, remotePath, sha); err != nil {
				c.postLog(resultID, "stderr", fmt.Sprintf("artifact staging failed: %v\n", err))
				c.postComplete(resultID, 1, false)
				return
			}
		}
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
	_ = c.PushCheckin(ctx, true)
}

func (c *Client) handlePatchChain(ctx context.Context, resultID string, job map[string]any) {
	chain, ok := job["chain"].(map[string]any)
	if !ok {
		c.postLog(resultID, "stderr", "Missing patch_chain payload.\n")
		c.postComplete(resultID, 1, false)
		return
	}
	shell, _ := chain["shell"].(string)
	preScript, _ := chain["pre_script"].(string)
	postScript, _ := chain["post_script"].(string)
	steps, _ := chain["steps"].([]any)

	if preScript != "" {
		c.postLog(resultID, "stdout", "[agent] Running patch chain pre-hook...\n")
		code, _ := executor.RunScript(ctx, shell, preScript, func(stream, line string) {
			c.postLog(resultID, stream, line)
		})
		if code != 0 {
			c.postComplete(resultID, code, false)
			return
		}
	}

	defer func() {
		if postScript != "" {
			c.postLog(resultID, "stdout", "[agent] Running patch chain post-hook...\n")
			executor.RunScript(ctx, shell, postScript, func(stream, line string) {
				c.postLog(resultID, stream, line)
			})
		}
	}()

	anyReboot := false
	for _, rawStep := range steps {
		step, ok := rawStep.(map[string]any)
		if !ok {
			continue
		}
		ver, _ := step["target_version"].(string)
		if art, ok := step["artifact"].(map[string]any); ok {
			artID, _ := art["id"].(string)
			remotePath, _ := art["remote_path"].(string)
			sha, _ := art["sha256"].(string)
			c.postLog(resultID, "stdout", fmt.Sprintf("[agent] Chain step %s: downloading artifact %s...\n", ver, artID))
			if err := c.downloadArtifact(ctx, artID, remotePath, sha); err != nil {
				c.postLog(resultID, "stderr", fmt.Sprintf("step %s download failed: %v\n", ver, err))
				c.postComplete(resultID, 1, anyReboot)
				return
			}
		}
		stepScript, _ := step["script"].(string)
		code, reb := executor.RunScript(ctx, shell, stepScript, func(stream, line string) {
			c.postLog(resultID, stream, line)
		})
		if reb {
			anyReboot = true
		}
		if code != 0 {
			c.postLog(resultID, "stderr", fmt.Sprintf("[agent] Chain aborted at step %s (exit=%d)\n", ver, code))
			c.postComplete(resultID, code, anyReboot)
			return
		}
	}

	c.postComplete(resultID, 0, anyReboot)
	_ = c.PushCheckin(ctx, true)
}

func (c *Client) handleSelfUpdate(ctx context.Context, resultID string) {
	url := fmt.Sprintf("%s/api/v1/agent/version?os_name=%s&arch=%s", c.cfg.ServerURL, runtime.GOOS, runtime.GOARCH)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		c.postLog(resultID, "stderr", fmt.Sprintf("self-update request error: %v\n", err))
		c.postComplete(resultID, 1, false)
		return
	}
	req.Header.Set("Authorization", c.authHeader())
	resp, err := c.http.Do(req)
	if err != nil {
		c.postLog(resultID, "stderr", fmt.Sprintf("self-update version check failed: %v\n", err))
		c.postComplete(resultID, 1, false)
		return
	}
	var info struct {
		Version      string `json:"version"`
		DownloadPath string `json:"download_path"`
		SHA256       string `json:"sha256"`
		Available    bool   `json:"available"`
	}
	decErr := json.NewDecoder(resp.Body).Decode(&info)
	drainAndClose(resp)
	if decErr != nil || !info.Available || info.DownloadPath == "" || info.SHA256 == "" {
		c.postLog(resultID, "stderr", "No matching agent binary available on server for self-update.\n")
		c.postComplete(resultID, 1, false)
		return
	}
	if info.Version == config.Version {
		c.postLog(resultID, "stdout", fmt.Sprintf("[agent] Already running latest version %s.\n", config.Version))
		c.postComplete(resultID, 0, false)
		return
	}

	exePath, err := os.Executable()
	if err != nil {
		c.postLog(resultID, "stderr", fmt.Sprintf("cannot resolve executable path: %v\n", err))
		c.postComplete(resultID, 1, false)
		return
	}
	tmpPath := exePath + ".new"
	c.postLog(resultID, "stdout", fmt.Sprintf("[agent] Downloading v%s (%s)...\n", info.Version, info.DownloadPath))

	dlClient := &http.Client{Transport: c.http.Transport, Timeout: 5 * time.Minute}
	dlReq, err := http.NewRequestWithContext(ctx, http.MethodGet, c.cfg.ServerURL+info.DownloadPath, nil)
	if err != nil {
		c.postLog(resultID, "stderr", fmt.Sprintf("download build error: %v\n", err))
		c.postComplete(resultID, 1, false)
		return
	}
	dlResp, err := dlClient.Do(dlReq)
	if err != nil || dlResp.StatusCode != http.StatusOK {
		if dlResp != nil {
			drainAndClose(dlResp)
		}
		c.postLog(resultID, "stderr", fmt.Sprintf("binary download failed: %v\n", err))
		c.postComplete(resultID, 1, false)
		return
	}
	out, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		drainAndClose(dlResp)
		c.postLog(resultID, "stderr", fmt.Sprintf("write temp binary failed: %v\n", err))
		c.postComplete(resultID, 1, false)
		return
	}
	_, copyErr := io.Copy(out, dlResp.Body)
	closeErr := out.Close()
	drainAndClose(dlResp)
	if copyErr != nil || closeErr != nil {
		_ = os.Remove(tmpPath)
		c.postLog(resultID, "stderr", fmt.Sprintf("binary write error: %v %v\n", copyErr, closeErr))
		c.postComplete(resultID, 1, false)
		return
	}
	if err := executor.VerifyFileSHA256(tmpPath, info.SHA256); err != nil {
		_ = os.Remove(tmpPath)
		c.postLog(resultID, "stderr", fmt.Sprintf("SHA-256 verification failed: %v\n", err))
		c.postComplete(resultID, 1, false)
		return
	}

	backupPath := exePath + ".old"
	_ = os.Remove(backupPath)
	if err := os.Rename(exePath, backupPath); err != nil {
		_ = os.Remove(tmpPath)
		c.postLog(resultID, "stderr", fmt.Sprintf("swap backup failed: %v\n", err))
		c.postComplete(resultID, 1, false)
		return
	}
	if err := os.Rename(tmpPath, exePath); err != nil {
		_ = os.Rename(backupPath, exePath)
		c.postLog(resultID, "stderr", fmt.Sprintf("swap activate failed: %v\n", err))
		c.postComplete(resultID, 1, false)
		return
	}
	c.postLog(resultID, "stdout", fmt.Sprintf("[agent] Upgraded to v%s (SHA-256 verified). Restarting service...\n", info.Version))
	c.postComplete(resultID, 0, false)
	go func() {
		time.Sleep(1500 * time.Millisecond)
		os.Exit(0)
	}()
}

func sleepWithContext(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

// RunLoop maintains scheduled push check-ins and an outbound HTTPS SSE pull stream.
func (c *Client) RunLoop(ctx context.Context) {
	if err := c.PushCheckin(ctx, true); err != nil {
		log.Printf("initial checkin failed: %v", err)
	}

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

	backoff := 3 * time.Second
	streamClient := &http.Client{
		Transport: c.http.Transport,
		Timeout:   0,
	}
	for {
		if ctx.Err() != nil {
			break
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.cfg.ServerURL+"/api/v1/agent/stream", nil)
		if err != nil {
			if !sleepWithContext(ctx, backoff) {
				break
			}
			continue
		}
		req.Header.Set("Authorization", c.authHeader())
		req.Header.Set("Accept", "text/event-stream")

		resp, err := streamClient.Do(req)
		if err != nil || resp.StatusCode != http.StatusOK {
			status := 0
			if resp != nil {
				status = resp.StatusCode
				drainAndClose(resp)
			}
			log.Printf("SSE stream disconnected (status=%d err=%v, retrying in %v)", status, err, backoff)
			if !sleepWithContext(ctx, backoff) {
				break
			}
			if backoff < 60*time.Second {
				backoff *= 2
			}
			continue
		}

		backoff = 3 * time.Second
		scanner := bufio.NewScanner(resp.Body)
		scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)
		for scanner.Scan() {
			line := scanner.Text()
			if strings.HasPrefix(line, "data:") {
				raw := strings.TrimPrefix(strings.TrimPrefix(line, "data:"), " ")
				var msg map[string]any
				if json.Unmarshal([]byte(raw), &msg) == nil && msg["event"] == "job" {
					c.wg.Add(1)
					go c.handleJob(ctx, msg)
				}
			}
		}
		if scanErr := scanner.Err(); scanErr != nil && ctx.Err() == nil {
			log.Printf("SSE stream read error: %v", scanErr)
		}
		resp.Body.Close()

		// Prevent tight reconnect spin-loop on clean server EOF / proxy timeout
		if !sleepWithContext(ctx, 3*time.Second) {
			break
		}
	}

	// Wait gracefully for any in-flight jobs before exiting
	c.wg.Wait()
}
