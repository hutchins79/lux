package executor

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strings"
)

type LogCallback func(stream string, line string)

// RunScript executes a PowerShell or POSIX shell script natively in the agent's service context
// and streams stdout/stderr lines back to the Lux control plane.
func RunScript(ctx context.Context, shell, script string, cb LogCallback) (int, bool) {
	var cmd *exec.Cmd
	if runtime.GOOS == "windows" || shell == "powershell" {
		cmd = exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script)
	} else {
		cmd = exec.CommandContext(ctx, "/bin/sh", "-c", script)
	}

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

	rebooted := false
	done := make(chan struct{}, 2)

	pump := func(r io.Reader, name string) {
		scanner := bufio.NewScanner(r)
		scanner.Buffer(make([]byte, 64*1024), 1024*1024)
		for scanner.Scan() {
			line := scanner.Text()
			if strings.Contains(strings.ToLower(line), "lux_reboot_required=true") {
				rebooted = true
			}
			cb(name, line+"\n")
		}
		done <- struct{}{}
	}

	go pump(stdout, "stdout")
	go pump(stderr, "stderr")
	<-done
	<-done

	if err := cmd.Wait(); err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			return exitErr.ExitCode(), rebooted
		}
		return 1, rebooted
	}
	return 0, rebooted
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
