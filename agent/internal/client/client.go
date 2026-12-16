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
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hutchins79/lux/agent/internal/collector"
	"github.com/hutchins79/lux/agent/internal/config"
	"github.com/hutchins79/lux/agent/internal/executor"
)

const sseIdleTimeout = 95 * time.Second

type Client struct {
	cfg                  *config.AgentConfig
	http                 *http.Client
	wg                   sync.WaitGroup
	updating             atomic.Bool
	restartAfterShutdown atomic.Bool
	shutdownMu           sync.Mutex
	shutdownFn           context.CancelFunc
	activeMu             sync.Mutex
	activeJobs           map[string]context.CancelFunc
}

func (c *Client) RestartRequested() bool {
	return c.restartAfterShutdown.Load()
}

func New(cfg *config.AgentConfig) *Client {
	dialer := &net.Dialer{
		Timeout:   30 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	tr := &http.Transport{
		DialContext:     dialer.DialContext,
		TLSClientConfig: &tls.Config{InsecureSkipVerify: cfg.InsecureSkipVerify},
	}
	return &Client{
		cfg:        cfg,
		http:       &http.Client{Transport: tr, Timeout: 60 * time.Second},
		activeJobs: make(map[string]context.CancelFunc),
	}
}

func (c *Client) registerJobCancel(resultID string, cancel context.CancelFunc) {
	c.activeMu.Lock()
	if c.activeJobs == nil {
		c.activeJobs = make(map[string]context.CancelFunc)
	}
	c.activeJobs[resultID] = cancel
	c.activeMu.Unlock()
}

func (c *Client) unregisterJobCancel(resultID string) {
	c.activeMu.Lock()
	delete(c.activeJobs, resultID)
	c.activeMu.Unlock()
}

func (c *Client) cancelActiveJob(resultID string) {
	if resultID == "" {
		return
	}
	c.activeMu.Lock()
	fn := c.activeJobs[resultID]
	c.activeMu.Unlock()
	if fn != nil {
		log.Printf("Cancelling active job %s on server request", resultID)
		fn()
	}
}

func (c *Client) setShutdown(fn context.CancelFunc) {
	c.shutdownMu.Lock()
	c.shutdownFn = fn
	c.shutdownMu.Unlock()
}

func (c *Client) triggerShutdown() {
	c.shutdownMu.Lock()
	fn := c.shutdownFn
	c.shutdownMu.Unlock()
	if fn != nil {
		fn()
	}
}

type EnrollResponse struct {
	HostID     string `json:"host_id"`
	AgentToken string `json:"agent_token"`
}

func Enroll(serverURL, enrollmentToken, serviceName, displayName string, insecure, allowInsecureHTTP bool) (*config.AgentConfig, error) {
	trimmed := strings.TrimRight(strings.TrimSpace(serverURL), "/")
	lower := strings.ToLower(trimmed)
	if strings.HasPrefix(lower, "http://") && !allowInsecureHTTP {
		return nil, fmt.Errorf("refusing plain http:// server URL without --allow-insecure-http (use https:// in production)")
	}
	if !strings.HasPrefix(lower, "https://") && !strings.HasPrefix(lower, "http://") {
		return nil, fmt.Errorf("server URL must start with https:// or http://")
	}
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
	enrollURL := trimmed + "/api/v1/agent/enroll"
	resp, err := hc.Post(enrollURL, "application/json", bytes.NewReader(body))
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
		ServerURL:            trimmed,
		HostID:               er.HostID,
		AgentToken:           er.AgentToken,
		ServiceName:          serviceName,
		DisplayName:          displayName,
		CheckinIntervalSec:   60,
		InventoryIntervalSec: 3600,
		InsecureSkipVerify:   insecure,
		AllowInsecureHTTP:    allowInsecureHTTP,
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

func (c *Client) postCheckinPayload(ctx context.Context, inv map[string]any) error {
	payload := map[string]any{
		"agent_version": config.Version,
		"timestamp":     time.Now().UTC().Format(time.RFC3339),
	}
	if inv != nil {
		payload["inventory"] = inv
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

func (c *Client) PushCheckin(ctx context.Context, includeInventory bool) error {
	var inv map[string]any
	if includeInventory {
		var err error
		inv, err = collector.Collect(ctx)
		if err != nil {
			log.Printf("inventory collection skipped due to error: %v", err)
			inv = nil
		}
	}
	return c.postCheckinPayload(ctx, inv)
}

func stageRootDir() string {
	if runtime.GOOS == "windows" {
		base := os.Getenv("ProgramFiles")
		if base == "" {
			base = `C:\Program Files`
		}
		return filepath.Join(base, "Lux", "stage")
	}
	return "/var/lib/lux-agent/stage"
}

// sanitizeStagePath confines artifact downloads strictly inside the OS staging directory.
func sanitizeStagePath(destPath string) (string, error) {
	cleanIn := strings.TrimSpace(destPath)
	if cleanIn == "" {
		return "", fmt.Errorf("empty staging path")
	}
	root := filepath.Clean(stageRootDir())
	var candidate string
	if filepath.IsAbs(cleanIn) {
		candidate = filepath.Clean(cleanIn)
	} else {
		candidate = filepath.Clean(filepath.Join(root, cleanIn))
	}
	rel, err := filepath.Rel(root, candidate)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) || filepath.IsAbs(rel) {
		return "", fmt.Errorf("staging path escapes allowed root %s: %s", root, destPath)
	}
	return candidate, nil
}

func (c *Client) downloadArtifact(ctx context.Context, artifactID, destPath, expectedSHA256 string) error {
	if strings.TrimSpace(artifactID) == "" {
		return fmt.Errorf("missing artifact id")
	}
	if strings.TrimSpace(expectedSHA256) == "" {
		return fmt.Errorf("missing required expected sha256 digest for artifact %s", artifactID)
	}
	safeDest, err := sanitizeStagePath(destPath)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(safeDest), 0o700); err != nil {
		return err
	}
	dlClient := &http.Client{Transport: c.http.Transport, Timeout: 10 * time.Minute}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.cfg.ServerURL+"/api/v1/agent/artifacts/"+url.PathEscape(artifactID), nil)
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
	out, err := os.OpenFile(safeDest, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(out, resp.Body)
	closeErr := out.Close()
	if copyErr != nil {
		_ = os.Remove(safeDest)
		return copyErr
	}
	if closeErr != nil {
		_ = os.Remove(safeDest)
		return closeErr
	}
	if err := executor.VerifyFileSHA256(safeDest, expectedSHA256); err != nil {
		_ = os.Remove(safeDest)
		return err
	}
	return nil
}

type logItem struct {
	stream string
	chunk  string
}

// logShipper batches log lines asynchronously so slow HTTP POSTs never block child stdout/stderr pipes.
type logShipper struct {
	client   *Client
	resultID string
	ch       chan logItem
	done     chan struct{}
	once     sync.Once
	dropped  atomic.Int64
}

func newLogShipper(c *Client, resultID string) *logShipper {
	s := &logShipper{
		client:   c,
		resultID: resultID,
		ch:       make(chan logItem, 256),
		done:     make(chan struct{}),
	}
	go s.run()
	return s
}

func (s *logShipper) Send(stream, chunk string) {
	if chunk == "" {
		return
	}
	select {
	case s.ch <- logItem{stream: stream, chunk: chunk}:
	default:
		// Never block child pipe readers; count dropped chunks so we emit a visible marker (B4).
		s.dropped.Add(1)
	}
}

func (s *logShipper) Close() {
	s.once.Do(func() {
		close(s.ch)
		<-s.done
	})
}

func (s *logShipper) run() {
	defer close(s.done)
	const maxBatchBytes = 16 * 1024
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()

	var curStream string
	var buf strings.Builder
	flush := func() {
		if n := s.dropped.Swap(0); n > 0 {
			if curStream == "" {
				curStream = "stderr"
			}
			buf.WriteString(fmt.Sprintf("\n[...%d log chunk(s) dropped due to backpressure...]\n", n))
		}
		if buf.Len() == 0 {
			return
		}
		s.client.postLog(s.resultID, curStream, buf.String())
		buf.Reset()
	}

	for {
		select {
		case item, ok := <-s.ch:
			if !ok {
				flush()
				return
			}
			if curStream != "" && curStream != item.stream {
				flush()
			}
			curStream = item.stream
			if n := s.dropped.Swap(0); n > 0 {
				buf.WriteString(fmt.Sprintf("\n[...%d log chunk(s) dropped due to backpressure...]\n", n))
			}
			buf.WriteString(item.chunk)
			if buf.Len() >= maxBatchBytes {
				flush()
			}
		case <-ticker.C:
			flush()
		}
	}
}

func (c *Client) postLog(resultID, stream, chunk string) {
	raw, _ := json.Marshal(map[string]string{"stream": stream, "chunk": chunk})
	for attempt := 0; attempt < 2; attempt++ {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.cfg.ServerURL+"/api/v1/agent/jobs/"+url.PathEscape(resultID)+"/log", bytes.NewReader(raw))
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
			if code < 500 {
				return
			}
		}
		if attempt == 0 {
			time.Sleep(500 * time.Millisecond)
		}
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

func (c *Client) handleJob(parentCtx context.Context, job map[string]any) {
	defer c.wg.Done()
	resultID, _ := job["result_id"].(string)
	jobType, _ := job["job_type"].(string)
	if resultID == "" {
		return
	}

	// Enforce per-job timeout and allow immediate server-initiated cancellation via SSE (B5).
	timeoutSec := 1800
	if rawTimeout, ok := job["timeout_s"].(float64); ok && rawTimeout >= 30 {
		if int(rawTimeout) > 7200 {
			timeoutSec = 7200
		} else {
			timeoutSec = int(rawTimeout)
		}
	}
	ctx, cancel := context.WithTimeout(parentCtx, time.Duration(timeoutSec)*time.Second)
	c.registerJobCancel(resultID, cancel)
	defer func() {
		c.unregisterJobCancel(resultID)
		cancel()
	}()

	if jobType == "inventory" {
		inv, err := collector.Collect(ctx)
		if err != nil {
			c.postLog(resultID, "stderr", fmt.Sprintf("inventory collection failed: %v\n", err))
			c.postComplete(resultID, 1, false)
			return
		}
		if err := c.postCheckinPayload(ctx, inv); err != nil {
			c.postLog(resultID, "stderr", fmt.Sprintf("inventory upload failed: %v\n", err))
			c.postComplete(resultID, 1, false)
			return
		}
		osSummary, _ := inv["os_version_summary"].(string)
		swCount := 0
		if sw, ok := inv["installed_software"].([]any); ok {
			swCount = len(sw)
		}
		updCount := 0
		if upd, ok := inv["pending_updates"].([]any); ok {
			updCount = len(upd)
		}
		c.postLog(resultID, "stdout", fmt.Sprintf("[agent] Inventory collected and pushed (OS=%s, software=%d, pending_updates=%d).\n", osSummary, swCount, updCount))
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

	shipper := newLogShipper(c, resultID)
	exitCode, rebooted := executor.RunScript(ctx, shell, script, func(stream, line string) {
		shipper.Send(stream, line)
	})
	if ctx.Err() == context.DeadlineExceeded {
		shipper.Send("stderr", fmt.Sprintf("\n[agent] Job timed out after %ds and was terminated.\n", timeoutSec))
		exitCode = 124
	} else if ctx.Err() == context.Canceled && parentCtx.Err() == nil {
		shipper.Send("stderr", "\n[agent] Job cancelled by server.\n")
		exitCode = 130
	}
	shipper.Close()
	c.postComplete(resultID, exitCode, rebooted)
	if jobType != "offboard" && jobType != "reboot" && !rebooted && exitCode == 0 {
		_ = c.PushCheckin(parentCtx, true)
	}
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

	shipper := newLogShipper(c, resultID)
	finalExit := 0
	anyReboot := false
	ranPre := false

	if preScript != "" {
		shipper.Send("stdout", "[agent] Running patch chain pre-hook...\n")
		code, _ := executor.RunScript(ctx, shell, preScript, shipper.Send)
		if code != 0 {
			shipper.Close()
			c.postComplete(resultID, code, false)
			return
		}
		ranPre = true
	}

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
			if artID == "" || remotePath == "" {
				shipper.Send("stderr", fmt.Sprintf("step %s has incomplete artifact metadata\n", ver))
				finalExit = 1
				break
			}
			shipper.Send("stdout", fmt.Sprintf("[agent] Chain step %s: downloading artifact %s...\n", ver, artID))
			if err := c.downloadArtifact(ctx, artID, remotePath, sha); err != nil {
				shipper.Send("stderr", fmt.Sprintf("step %s download failed: %v\n", ver, err))
				finalExit = 1
				break
			}
		}
		stepScript, _ := step["script"].(string)
		if strings.TrimSpace(stepScript) == "" {
			shipper.Send("stderr", fmt.Sprintf("step %s missing executable script\n", ver))
			finalExit = 1
			break
		}
		code, reb := executor.RunScript(ctx, shell, stepScript, shipper.Send)
		if reb {
			anyReboot = true
		}
		if code != 0 {
			shipper.Send("stderr", fmt.Sprintf("[agent] Chain aborted at step %s (exit=%d)\n", ver, code))
			finalExit = code
			break
		}
	}

	// Always run postScript BEFORE postComplete and PushCheckin with a fresh bounded context so logs arrive
	// and stopped services are restarted before inventory check-in.
	if postScript != "" && (ranPre || len(steps) > 0) {
		shipper.Send("stdout", "[agent] Running patch chain post-hook...\n")
		postCtx, postCancel := context.WithTimeout(context.Background(), 2*time.Minute)
		executor.RunScript(postCtx, shell, postScript, shipper.Send)
		postCancel()
	}

	shipper.Close()
	c.postComplete(resultID, finalExit, anyReboot)
	_ = c.PushCheckin(ctx, true)
}

func (c *Client) handleSelfUpdate(ctx context.Context, resultID string) {
	if !c.updating.CompareAndSwap(false, true) {
		c.postLog(resultID, "stderr", "Self-update already in progress.\n")
		c.postComplete(resultID, 1, false)
		return
	}
	defer c.updating.Store(false)

	verURL := fmt.Sprintf("%s/api/v1/agent/version?os_name=%s&arch=%s", c.cfg.ServerURL, runtime.GOOS, runtime.GOARCH)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, verURL, nil)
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
	if resp.StatusCode != http.StatusOK {
		code := resp.StatusCode
		drainAndClose(resp)
		c.postLog(resultID, "stderr", fmt.Sprintf("self-update version check returned HTTP %d\n", code))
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
	if !strings.HasPrefix(info.DownloadPath, "/") || strings.HasPrefix(info.DownloadPath, "//") {
		c.postLog(resultID, "stderr", fmt.Sprintf("Invalid download path returned by server: %q\n", info.DownloadPath))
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
	if resolved, err := filepath.EvalSymlinks(exePath); err == nil {
		exePath = resolved
	}
	tmpPath := fmt.Sprintf("%s.new.%d", exePath, os.Getpid())
	c.postLog(resultID, "stdout", fmt.Sprintf("[agent] Downloading v%s (%s)...\n", info.Version, info.DownloadPath))

	dlClient := &http.Client{Transport: c.http.Transport, Timeout: 5 * time.Minute}
	dlReq, err := http.NewRequestWithContext(ctx, http.MethodGet, c.cfg.ServerURL+info.DownloadPath, nil)
	if err != nil {
		c.postLog(resultID, "stderr", fmt.Sprintf("download build error: %v\n", err))
		c.postComplete(resultID, 1, false)
		return
	}
	dlReq.Header.Set("Authorization", c.authHeader())
	dlResp, err := dlClient.Do(dlReq)
	if err != nil || dlResp.StatusCode != http.StatusOK {
		status := 0
		if dlResp != nil {
			status = dlResp.StatusCode
			drainAndClose(dlResp)
		}
		c.postLog(resultID, "stderr", fmt.Sprintf("binary download failed (HTTP %d): %v\n", status, err))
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

	backupPath := fmt.Sprintf("%s.old.%d.%d", exePath, os.Getpid(), time.Now().Unix())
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
	c.postLog(resultID, "stdout", fmt.Sprintf("[agent] Upgraded to v%s (SHA-256 verified). Initiating graceful service restart...\n", info.Version))
	c.postComplete(resultID, 0, false)
	c.restartAfterShutdown.Store(true)
	go func() {
		time.Sleep(500 * time.Millisecond)
		c.triggerShutdown()
	}()
}

func pruneStaleBackups() {
	exePath, err := os.Executable()
	if err != nil {
		return
	}
	if resolved, err := filepath.EvalSymlinks(exePath); err == nil {
		exePath = resolved
	}
	matches, _ := filepath.Glob(exePath + ".old*")
	for _, m := range matches {
		_ = os.Remove(m)
	}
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
func (c *Client) pollNextJob(ctx context.Context) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.cfg.ServerURL+"/api/v1/agent/jobs/next", nil)
	if err != nil {
		return
	}
	req.Header.Set("Authorization", c.authHeader())
	resp, err := c.http.Do(req)
	if err != nil {
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, resp.Body)
		return
	}
	var payload struct {
		Job map[string]any `json:"job"`
	}
	if json.NewDecoder(resp.Body).Decode(&payload) == nil && payload.Job != nil {
		c.wg.Add(1)
		go c.handleJob(ctx, payload.Job)
	}
}

func (c *Client) RunLoop(parentCtx context.Context) {
	pruneStaleBackups()

	ctx, cancel := context.WithCancel(parentCtx)
	defer cancel()
	c.setShutdown(cancel)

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
			c.pollNextJob(ctx)
			if !sleepWithContext(ctx, backoff) {
				break
			}
			if backoff < 60*time.Second {
				backoff *= 2
			}
			continue
		}

		backoff = 3 * time.Second
		// Idle read watchdog closes half-open NAT connections if keepalives stop arriving.
		var timedOut atomic.Bool
		watchdog := time.AfterFunc(sseIdleTimeout, func() {
			timedOut.Store(true)
			_ = resp.Body.Close()
		})
		scanner := bufio.NewScanner(resp.Body)
		scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)
		for scanner.Scan() {
			watchdog.Reset(sseIdleTimeout)
			line := scanner.Text()
			if strings.HasPrefix(line, "data:") {
				raw := strings.TrimPrefix(strings.TrimPrefix(line, "data:"), " ")
				var msg map[string]any
				if json.Unmarshal([]byte(raw), &msg) == nil {
					switch msg["event"] {
					case "job":
						c.wg.Add(1)
						go c.handleJob(ctx, msg)
					case "cancel":
						if rid, ok := msg["result_id"].(string); ok {
							c.cancelActiveJob(rid)
						}
					}
				}
			}
		}
		watchdog.Stop()
		if timedOut.Load() && ctx.Err() == nil {
			log.Printf("SSE stream idle timeout (%v without keepalive); reconnecting", sseIdleTimeout)
		} else if scanErr := scanner.Err(); scanErr != nil && ctx.Err() == nil {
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
