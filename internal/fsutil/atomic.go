// Package fsutil provides concurrency- and Windows-safe atomic filesystem
// helpers shared by caches and object sidecar writers.
package fsutil

import (
	"fmt"
	"os"
	"sync/atomic"
)

var tmpSeq uint64

// NextTmpSeq returns a process-unique monotonic sequence number for temp paths.
func NextTmpSeq() uint64 {
	return atomic.AddUint64(&tmpSeq, 1)
}

// RenameAtomic atomically publishes tmp to dst, handling Windows rename-over-
// existing semantics and benign concurrent publication races.
func RenameAtomic(tmp, dst string) error {
	if err := os.Rename(tmp, dst); err != nil {
		// On Windows, os.Rename fails when dst already exists; remove and retry.
		_ = os.Remove(dst)
		if err2 := os.Rename(tmp, dst); err2 != nil {
			if _, stErr := os.Stat(dst); stErr == nil {
				// Another concurrent worker already published dst cleanly.
				_ = os.Remove(tmp)
				return nil
			}
			return err2
		}
	}
	return nil
}

// WriteAtomic writes data to a unique temp file beside path and atomically
// renames it into place.
func WriteAtomic(path string, data []byte) error {
	tmp := fmt.Sprintf("%s.%d.%d.tmp", path, os.Getpid(), NextTmpSeq())
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return err
	}
	if err := RenameAtomic(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}
