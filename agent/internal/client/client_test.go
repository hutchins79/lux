package client

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/hutchins79/lux/agent/internal/config"
)

func TestSanitizeStagePath(t *testing.T) {
	root := stageRootDir()
	valid := filepath.Join(root, "pkg-1.deb")
	got, err := sanitizeStagePath(valid)
	if err != nil {
		t.Fatalf("expected valid staging path, got error: %v", err)
	}
	if got != filepath.Clean(valid) {
		t.Fatalf("got %q, want %q", got, filepath.Clean(valid))
	}

	rel, err := sanitizeStagePath("pkg-2.msp")
	if err != nil {
		t.Fatalf("expected relative filename to resolve inside root, got error: %v", err)
	}
	if rel != filepath.Join(root, "pkg-2.msp") {
		t.Fatalf("got %q, want %q", rel, filepath.Join(root, "pkg-2.msp"))
	}

	badPaths := []string{
		"",
		"../escape.sh",
		filepath.Join(root, "..", "escape.sh"),
		"/etc/cron.d/evil",
	}
	for _, p := range badPaths {
		if _, err := sanitizeStagePath(p); err == nil {
			t.Errorf("expected error for escaping path %q, got nil", p)
		}
	}
}

func TestPatchChainPostScriptRunsBeforeComplete(t *testing.T) {
	var mu sync.Mutex
	var events []string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case strings.HasSuffix(r.URL.Path, "/log"):
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			events = append(events, "log:"+strings.TrimSpace(body["chunk"]))
		case strings.HasSuffix(r.URL.Path, "/complete"):
			events = append(events, "complete")
		case strings.HasSuffix(r.URL.Path, "/checkin"):
			events = append(events, "checkin")
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	c := New(&config.AgentConfig{
		ServerURL:  srv.URL,
		AgentToken: "test-tok",
	})
	job := map[string]any{
		"chain": map[string]any{
			"shell":       "sh",
			"pre_script":  "echo PRE_OK",
			"post_script": "echo POST_OK",
			"steps": []any{
				map[string]any{"target_version": "1.0", "script": "echo STEP_FAIL; exit 2"},
			},
		},
	}
	c.handlePatchChain(context.Background(), "res-1", job)

	mu.Lock()
	defer mu.Unlock()
	postIdx, completeIdx := -1, -1
	for i, ev := range events {
		if strings.Contains(ev, "POST_OK") {
			postIdx = i
		}
		if ev == "complete" {
			completeIdx = i
		}
	}
	if postIdx == -1 || completeIdx == -1 {
		t.Fatalf("expected both POST_OK and complete in events, got %v", events)
	}
	if postIdx >= completeIdx {
		t.Fatalf("expected post_script log before complete, got order %v", events)
	}
}

func TestEnrollRequiresAllowInsecureHTTPForPlainHTTP(t *testing.T) {
	if _, err := Enroll("http://127.0.0.1:8080", "tok", "lux-agent", "Lux Agent", false, false); err == nil {
		t.Fatal("expected Enroll to reject plain http:// when allowInsecureHTTP=false")
	}
}
