//go:build windows

package config

import (
	"log"
	"os/exec"
)

// hardenConfigDir restricts the Windows config directory ACL to SYSTEM and built-in Administrators only
// so non-admin local users cannot read agent.json or its agent_token.
func hardenConfigDir(dir string) {
	cmd := exec.Command(
		"icacls",
		dir,
		"/inheritance:r",
		"/grant:r", "*S-1-5-18:(OI)(CI)F",
		"/grant:r", "*S-1-5-32-544:(OI)(CI)F",
	)
	if out, err := cmd.CombinedOutput(); err != nil {
		log.Printf("warning: failed to harden config directory ACL (%s): %v (%s)", dir, err, string(out))
	}
}
