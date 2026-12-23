package traffic

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"
)

// Two handles on one directory exclude each other as two processes do.
func TestStoreLockExcludesOtherProcesses(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	open := func() *storeLock {
		f, err := openLock(dir)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { f.Close() })
		return &storeLock{f: f}
	}
	a, b := open(), open()
	if err := a.Acquire(); err != nil {
		t.Fatal(err)
	}
	got := make(chan error, 1)
	go func() { got <- b.Acquire() }()
	select {
	case err := <-got:
		t.Fatalf("second holder got the lock while the first held it: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	a.Unlock()
	if err := <-got; err != nil {
		t.Fatal(err)
	}

	if err := a.Acquire(); !errors.Is(err, errStoreBusy) {
		t.Fatalf("Acquire = %v; want errStoreBusy once lockWait has passed", err)
	}
	a.Lock()
	if a.held {
		t.Fatal("two holders")
	}
	a.Unlock()
	b.Unlock()
	if err := a.Acquire(); err != nil {
		t.Fatal(err)
	}
	a.Unlock()
}

// A process whose goroutines take the lock without pause must not keep another
// process out.
func TestStoreLockIsShared(t *testing.T) {
	t.Parallel()
	dir, gateDir := t.TempDir(), t.TempDir()
	open := func() *storeLock {
		f, err := openLock(dir)
		if err != nil {
			t.Fatal(err)
		}
		gate, err := openLock(gateDir)
		if err != nil {
			t.Fatal(err)
		}
		l := &storeLock{f: f, gate: gate}
		t.Cleanup(l.close)
		return l
	}
	busy, other := open(), open()
	stop := make(chan struct{})
	var wg sync.WaitGroup
	defer wg.Wait()
	defer close(stop)
	for range 3 {
		wg.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
				}
				busy.Lock()
				time.Sleep(3 * time.Millisecond)
				busy.Unlock()
			}
		})
	}
	time.Sleep(20 * time.Millisecond)
	start := time.Now()
	for range 50 {
		if err := other.Acquire(); err != nil {
			t.Fatal(err)
		}
		other.Unlock()
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("50 turns took %v", d)
	}
}

func TestStoreLockWaitEndsWithContext(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	var l [2]storeLock
	for i := range l {
		f, err := openLock(dir)
		if err != nil {
			t.Fatal(err)
		}
		l[i].f = f
		t.Cleanup(l[i].close)
	}
	if err := l[0].Acquire(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), lockWait+time.Second)
	defer cancel()
	if err := l[1].Wait(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("Wait = %v; want it to try past errStoreBusy until the context ends", err)
	}
}

// Whoever can open a directory can lock it, and executors share the host.
func TestStoreLocksAreOnPrivateDirectories(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permissions not enforced on Windows")
	}
	tr := openTestTraffic(t)
	for _, f := range []*os.File{tr.wmu.f, tr.wmu.gate} {
		assertMode(t, f.Name(), 0o700)
	}
}

// Blob collection holds the write lock, so a stream's body file must not exist
// before its recorder has it too.
func TestRecordRawTCPStreamWritesBlobsUnderLock(t *testing.T) {
	t.Parallel()
	tr := openTestTraffic(t)
	blobs := func() (n int) {
		_ = filepath.WalkDir(filepath.Join(tr.dir, "_blobs"), func(_ string, d fs.DirEntry, err error) error {
			if err == nil && d.Type().IsRegular() {
				n++
			}
			return nil
		})
		return n
	}
	tr.wmu.Lock()
	done := make(chan error, 1)
	go func() {
		_, err := tr.RecordRawTCPStream(RawTCPCapture{Host: "h", Port: 22, C2SData: bytes.Repeat([]byte("x"), 100)}, 10)
		done <- err
	}()
	time.Sleep(100 * time.Millisecond)
	if n := blobs(); n != 0 {
		t.Errorf("%d body files written without the lock", n)
	}
	tr.wmu.Unlock()
	if err := <-done; err != nil || blobs() != 1 {
		t.Errorf("recorded %d body files, %v; want 1", blobs(), err)
	}
}
