//go:build unix

package traffic

import (
	"errors"
	"os"
	"syscall"
)

// openLock returns the handle a storeLock locks: dir itself, so that no lock
// file is left behind with the owner of whichever process ran first.
func openLock(dir string) (*os.File, error) { return os.Open(dir) }

func tryLockFile(f *os.File) (bool, error) {
	err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
	if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EINTR) {
		return false, nil
	}
	return err == nil, err
}

func unlockFile(f *os.File) error { return syscall.Flock(int(f.Fd()), syscall.LOCK_UN) }
