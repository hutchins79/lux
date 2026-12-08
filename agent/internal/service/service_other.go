//go:build !windows

package service

import (
	"context"
	"os"
	"os/signal"
	"syscall"
)

// Run executes runner in foreground / systemd simple service mode until SIGINT or SIGTERM.
func Run(_ string, runner func(context.Context)) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	runner(ctx)
	return nil
}
