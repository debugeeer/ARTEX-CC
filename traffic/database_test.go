package traffic

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSetDatabaseKeepsTheFirst(t *testing.T) {
	t.Parallel()
	tr := openTestTraffic(t)
	if id, name, err := tr.Database(); id != "" || name != "" || err != nil {
		t.Fatalf("new store: %q, %q, %v", id, name, err)
	}
	for _, id := range []string{"A", "B"} {
		if unconfirmed, err := tr.SetDatabase(id, "db "+id); err != nil || unconfirmed {
			t.Fatalf("SetDatabase = %v, %v; want no hold on a store without traffic", unconfirmed, err)
		}
		if got, name, err := tr.Database(); got != "A" || name != "db A" || err != nil {
			t.Errorf("after recording %s: %q, %q, %v", id, got, name, err)
		}
	}
	if err := os.WriteFile(filepath.Join(tr.dir, databaseFile), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if id, _, err := tr.Database(); err == nil {
		t.Errorf("empty file read as %q", id)
	}
	if _, err := tr.SetDatabase("B", "db B"); err == nil {
		t.Error("a damaged record was replaced")
	}
}

func TestSetDatabaseUnconfirmedUntilTheRunEnds(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	run := func() (*Traffic, bool) {
		t.Helper()
		tr, err := Open(dir, "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { tr.Close() })
		if n, _ := tr.CountRawTCPStreams(""); n == 0 {
			if _, err := tr.RecordRawTCPStream(RawTCPCapture{Host: "h", Port: 22}, 0); err != nil {
				t.Fatal(err)
			}
		}
		unconfirmed, err := tr.SetDatabase("A", "db A")
		if err != nil {
			t.Fatal(err)
		}
		return tr, unconfirmed
	}
	first, held := run()
	if !held {
		t.Error("the run that recorded the database is not held")
	}
	for range 2 {
		if _, held := run(); !held {
			t.Error("a run started beside the first is not held")
		}
	}
	first.Close()
	if _, held := run(); held {
		t.Error("a run started after the first ended is held")
	}
}
