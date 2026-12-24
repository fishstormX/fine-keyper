//go:build !windows

package keyper

import (
	"os"

	"golang.org/x/sys/unix"
)

// A killed process leaves at most an unlocked file. Check the inode after
// locking in case a previous holder unlinked it between open and flock.
func lockPrompt(path string) func() {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|unix.O_NOFOLLOW, 0600)
	if err != nil {
		return nil
	}
	if unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB) != nil {
		f.Close()
		return nil
	}
	held, err := f.Stat()
	current, statErr := os.Lstat(path)
	if err != nil || statErr != nil || !held.Mode().IsRegular() || !os.SameFile(held, current) {
		f.Close()
		return nil
	}
	return func() {
		_ = os.Remove(path)
		f.Close()
	}
}
