package executor

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync/atomic"
	"time"
)

type LogCallback func(stream string, line string)

// RunScript executes a PowerShell or POSIX shell script natively in the agent's service context
// and streams stdout/stderr lines safely without line-length deadlocks, quote stripping, or data races.
func RunScript(ctx context.Context, shell, script string, cb LogCallback) (int, bool) {
	var cmd *exec.Cmd
	if runtime.GOOS == "windows" || shell == "powershell" {
		tmpFile, err := os.CreateTemp("", "lux-job-*.ps1")
		if err != nil {
			cb("stderr", fmt.Sprintf("temp script create error: %v\n", err))
			return 1, false
		}
		tmpPath := tmpFile.Name()
		defer os.Remove(tmpPath)
		if _, err := tmpFile.Write(append([]byte{0xEF, 0xBB, 0xBF}, []byte(script)...)); err != nil {
			tmpFile.Close()
			cb("stderr", fmt.Sprintf("temp script write error: %v\n", err))
			return 1, false
		}
		if err := tmpFile.Close(); err != nil {
			cb("stderr", fmt.Sprintf("temp script close error: %v\n", err))
			return 1, false
		}
		cmd = exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", tmpPath)
	} else {
		cmd = exec.CommandContext(ctx, "/bin/sh", "-s")
		cmd.Stdin = strings.NewReader(script)
	}

	cmd.WaitDelay = 5 * time.Second
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		cb("stderr", fmt.Sprintf("stdout pipe error: %v\n", err))
		return 1, false
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		cb("stderr", fmt.Sprintf("stderr pipe error: %v\n", err))
		return 1, false
	}
	if err := cmd.Start(); err != nil {
		cb("stderr", fmt.Sprintf("process start error: %v\n", err))
		return 1, false
	}

	var rebooted atomic.Bool
	done := make(chan struct{}, 2)

	pump := func(r io.Reader, name string) {
		defer func() { done <- struct{}{} }()
		br := bufio.NewReaderSize(r, 64*1024)
		for {
			line, readErr := br.ReadString('\n')
			if len(line) > 0 {
				if strings.Contains(strings.ToLower(line), "lux_reboot_initiated=true") {
					rebooted.Store(true)
				}
				cb(name, line)
			}
			if readErr != nil {
				if !errors.Is(readErr, io.EOF) && !errors.Is(readErr, os.ErrClosed) {
					cb("stderr", fmt.Sprintf("stream read error (%s): %v\n", name, readErr))
				}
				return
			}
		}
	}

	go pump(stdout, "stdout")
	go pump(stderr, "stderr")

	// Wait for pipes to drain, bounding wait after ctx cancellation so orphaned grandchild FDs cannot hang shutdown.
	drained := 0
	for drained < 2 {
		select {
		case <-done:
			drained++
		case <-ctx.Done():
			_ = stdout.Close()
			_ = stderr.Close()
			drainTimer := time.NewTimer(3 * time.Second)
			for drained < 2 {
				select {
				case <-done:
					drained++
				case <-drainTimer.C:
					drained = 2
				}
			}
			drainTimer.Stop()
		}
	}

	if err := cmd.Wait(); err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			return exitErr.ExitCode(), rebooted.Load()
		}
		return 1, rebooted.Load()
	}
	return 0, rebooted.Load()
}

// VerifyFileSHA256 checks a downloaded artifact against its expected SHA-256 hex digest.
func VerifyFileSHA256(path, expectedHex string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return err
	}
	actual := hex.EncodeToString(h.Sum(nil))
	if !strings.EqualFold(actual, strings.TrimSpace(expectedHex)) {
		return fmt.Errorf("sha256 mismatch: expected %s, got %s", expectedHex, actual)
	}
	return nil
}
