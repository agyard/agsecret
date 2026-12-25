//go:build !windows

package selfupdate

import (
	"fmt"
	"os"
)

// CleanupOld is a no-op on Unix where binaries are replaced atomically.
func CleanupOld() {}

func replaceBinary(exePath, stagedPath string, mode os.FileMode) error {
	if err := os.Chmod(stagedPath, mode); err != nil {
		return fmt.Errorf("chmod updated binary: %w", err)
	}
	if err := os.Rename(stagedPath, exePath); err != nil {
		return fmt.Errorf("replace %s: %w", exePath, err)
	}
	return nil
}
