package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/hutchins79/lux/agent/internal/client"
	"github.com/hutchins79/lux/agent/internal/config"
	"github.com/hutchins79/lux/agent/internal/service"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Printf("%s v%s\nUsage: %s <enroll|run|install|uninstall|version> [flags]\n",
			config.DefaultDisplayName, config.Version, os.Args[0])
		os.Exit(1)
	}

	subcmd := os.Args[1]
	switch subcmd {
	case "version":
		fmt.Printf("%s %s (%s/%s)\n", config.DefaultServiceName, config.Version, runtime.GOOS, runtime.GOARCH)

	case "enroll":
		fs := flag.NewFlagSet("enroll", flag.ExitOnError)
		server := fs.String("server", "", "Base URL of the Lux control plane")
		token := fs.String("token", "", "Enrollment token generated in the Lux UI")
		svcName := fs.String("service-name", config.DefaultServiceName, "Custom service identifier")
		dispName := fs.String("display-name", config.DefaultDisplayName, "Custom display name")
		insecure := fs.Bool("insecure", false, "Skip TLS verification (self-signed lab certs)")
		allowHTTP := fs.Bool("allow-insecure-http", false, "Explicitly permit plain http:// server URLs (LAN/lab only)")
		cfgPath := fs.String("config", "", "Custom config path")
		_ = fs.Parse(os.Args[2:])
		if *server == "" || *token == "" {
			log.Fatal("--server and --token are required")
		}
		cfg, err := client.Enroll(*server, *token, *svcName, *dispName, *insecure, *allowHTTP)
		if err != nil {
			log.Fatalf("enrollment failed: %v", err)
		}
		target := *cfgPath
		if target == "" {
			target = config.DefaultConfigPath(*svcName)
		}
		if err := config.Save(target, cfg); err != nil {
			log.Fatalf("failed to save config: %v", err)
		}
		fmt.Printf("Enrolled successfully (host_id=%s). Config written to %s\n", cfg.HostID, target)

	case "run":
		fs := flag.NewFlagSet("run", flag.ExitOnError)
		svcName := fs.String("service-name", config.DefaultServiceName, "Service identifier")
		cfgPath := fs.String("config", "", "Custom config path")
		_ = fs.Parse(os.Args[2:])
		target := *cfgPath
		if target == "" {
			target = config.DefaultConfigPath(*svcName)
		}
		cfg, err := config.Load(target)
		if err != nil {
			log.Fatalf("failed to load config %s: %v", target, err)
		}
		if strings.HasPrefix(strings.ToLower(cfg.ServerURL), "http://") {
			log.Printf("WARNING: connecting to Lux server over unencrypted http:// (%s). Use https:// in production.", cfg.ServerURL)
		}
		log.Printf("Starting %s v%s (server=%s host_id=%s)", cfg.DisplayName, config.Version, cfg.ServerURL, cfg.HostID)
		cli := client.New(cfg)
		if err := service.Run(cfg.ServiceName, func(ctx context.Context) {
			cli.RunLoop(ctx)
			if runtime.GOOS == "windows" && cli.RestartRequested() {
				// Exit non-zero before reporting SERVICE_STOPPED so Windows SCM failure recovery restarts the new binary.
				os.Exit(1)
			}
		}); err != nil {
			log.Fatalf("service exited with error: %v", err)
		}

	case "install":
		fs := flag.NewFlagSet("install", flag.ExitOnError)
		svcName := fs.String("service-name", config.DefaultServiceName, "Service identifier")
		dispName := fs.String("display-name", config.DefaultDisplayName, "Display name")
		_ = fs.Parse(os.Args[2:])
		if err := installService(*svcName, *dispName); err != nil {
			log.Fatalf("install failed: %v", err)
		}
		fmt.Printf("Service '%s' installed and started.\n", *svcName)

	case "uninstall":
		fs := flag.NewFlagSet("uninstall", flag.ExitOnError)
		svcName := fs.String("service-name", config.DefaultServiceName, "Service identifier")
		_ = fs.Parse(os.Args[2:])
		if err := uninstallService(*svcName); err != nil {
			log.Fatalf("uninstall failed: %v", err)
		}
		fmt.Printf("Service '%s' removed.\n", *svcName)

	default:
		log.Fatalf("unknown command: %s", subcmd)
	}
}

func waitWindowsServiceDeleted(svcName string) {
	for i := 0; i < 20; i++ {
		out, err := exec.Command("sc.exe", "query", svcName).CombinedOutput()
		if err != nil || strings.Contains(string(out), "1060") {
			return
		}
		time.Sleep(500 * time.Millisecond)
	}
}

func installService(svcName, dispName string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	exe, _ = filepath.Abs(exe)

	if runtime.GOOS == "windows" {
		binCmd := fmt.Sprintf("\"%s\" run --service-name \"%s\"", exe, svcName)
		_ = exec.Command("sc.exe", "stop", svcName).Run()
		_ = exec.Command("sc.exe", "delete", svcName).Run()
		waitWindowsServiceDeleted(svcName)
		if out, err := exec.Command("sc.exe", "create", svcName, "binPath=", binCmd, "start=", "auto", "DisplayName=", dispName).CombinedOutput(); err != nil {
			return fmt.Errorf("sc create failed: %v (%s)", err, string(out))
		}
		_ = exec.Command("sc.exe", "failure", svcName, "reset=", "86400", "actions=", "restart/5000/restart/15000/restart/30000").Run()
		_ = exec.Command("sc.exe", "failureflag", svcName, "1").Run()
		if out, err := exec.Command("sc.exe", "start", svcName).CombinedOutput(); err != nil {
			return fmt.Errorf("sc start failed: %v (%s)", err, string(out))
		}
		return nil
	}

	unit := fmt.Sprintf(`[Unit]
Description=%s
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart="%s" run --service-name "%s"
Restart=always
RestartSec=5
KillMode=process

[Install]
WantedBy=multi-user.target
`, dispName, exe, svcName)
	unitPath := filepath.Join("/etc/systemd/system", svcName+".service")
	if err := os.WriteFile(unitPath, []byte(unit), 0o644); err != nil {
		return err
	}
	if err := exec.Command("systemctl", "daemon-reload").Run(); err != nil {
		return err
	}
	return exec.Command("systemctl", "enable", "--now", svcName+".service").Run()
}

func uninstallService(svcName string) error {
	if runtime.GOOS == "windows" {
		_ = exec.Command("sc.exe", "stop", svcName).Run()
		err := exec.Command("sc.exe", "delete", svcName).Run()
		waitWindowsServiceDeleted(svcName)
		return err
	}
	_ = exec.Command("systemctl", "disable", "--now", svcName+".service").Run()
	_ = os.Remove(filepath.Join("/etc/systemd/system", svcName+".service"))
	return exec.Command("systemctl", "daemon-reload").Run()
}
