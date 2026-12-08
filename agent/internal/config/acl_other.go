//go:build !windows

package config

import "os"

func hardenConfigDir(dir string) {
	_ = os.Chmod(dir, 0o700)
}
