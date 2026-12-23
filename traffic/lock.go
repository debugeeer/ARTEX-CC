package traffic

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"sync"
	"time"
)

const (
	lockWait = 5 * time.Second
	lockPoll = time.Millisecond
	// lockYield is how long a loop that takes the lock again and again leaves
	// it free in between, so a recorder polling for it in another process gets
	// a turn.
	lockYield = 10 * lockPoll
)

var errStoreBusy = errors.New("another process is using the traffic store, try again")

// storeLock is a mutex that also excludes other processes on the same data
// directory, such as a second serve or artex-cc traffic purge.
type storeLock struct {
	mu sync.Mutex
	f  *os.File
	// gate, when set, is held while waiting for f. A busy process that has
	// just released f must then wait for the gate, instead of taking f again
	// before the waiting process looks.
	gate   *os.File
	held   bool
	warned bool
}

// Acquire fails when another process holds the lock for longer than lockWait.
func (l *storeLock) Acquire() error {
	l.mu.Lock()
	if err := l.lockFile(); err != nil {
		l.mu.Unlock()
		return err
	}
	return nil
}

// Wait is Acquire for a prune, which keeps trying until ctx ends.
func (l *storeLock) Wait(ctx context.Context) error {
	for {
		err := l.Acquire()
		if !errors.Is(err, errStoreBusy) {
			return err
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
	}
}

// Lock is Acquire for the recorder, which goes ahead without the other
// processes rather than hold up a request for good.
func (l *storeLock) Lock() {
	l.mu.Lock()
	if err := l.lockFile(); err != nil && !l.warned {
		l.warned = true
		slog.Warn("writing to the traffic store without its lock", "err", err)
	}
}

func (l *storeLock) Unlock() {
	if l.held {
		l.held = false
		if err := unlockFile(l.f); err != nil {
			slog.Error("failed to release the traffic store lock", "err", err)
		}
	}
	l.mu.Unlock()
}

func (l *storeLock) lockFile() error {
	if l.f == nil {
		return nil
	}
	deadline := time.Now().Add(lockWait)
	if l.gate != nil {
		if err := pollLock(l.gate, deadline); err != nil {
			return err
		}
		defer unlockFile(l.gate) //nolint:errcheck // closing the file releases it too
	}
	if err := pollLock(l.f, deadline); err != nil {
		return err
	}
	l.held = true
	return nil
}

func pollLock(f *os.File, deadline time.Time) error {
	for ; ; time.Sleep(lockPoll) {
		ok, err := tryLockFile(f)
		if ok || err != nil {
			return err
		}
		if time.Now().After(deadline) {
			return errStoreBusy
		}
	}
}

func (l *storeLock) close() {
	for _, f := range []*os.File{l.f, l.gate} {
		if f != nil {
			_ = f.Close()
		}
	}
}
