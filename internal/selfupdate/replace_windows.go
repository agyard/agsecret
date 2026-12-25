//go:build windows

package selfupdate

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// CleanupOld removes any leftover .old executable created by a prior Windows
// self-update.
func CleanupOld() {
	exe, err := os.Executable()
	if err != nil {
		return
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		exe = resolved
	}
	_ = os.Remove(exe + ".old")
}

func replaceBinary(exePath, stagedPath string, _ os.FileMode) error {
	oldPath := exePath + ".old"
	if err := os.Remove(oldPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove previous backup %s: %w", oldPath, err)
	}
	if err := os.Rename(exePath, oldPath); err != nil {
		return fmt.Errorf("move running binary %s aside: %w", exePath, err)
	}
	if err := os.Rename(stagedPath, exePath); err != nil {
		_ = os.Rename(oldPath, exePath)
		return fmt.Errorf("install updated binary to %s: %w", exePath, err)
	}
	// Best-effort removal; on Windows the running image usually stays locked
	// until exit, so CleanupOld removes it on the next invocation.
	_ = os.Remove(oldPath)
	return nil
}
