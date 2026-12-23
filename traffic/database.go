package traffic

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

const databaseFile = "database-id"

// Database returns the id and name of the database this store's traffic is
// cited from, both empty when none was recorded.
func (t *Traffic) Database() (id, name string, err error) {
	path := filepath.Join(t.dir, databaseFile)
	raw, err := os.ReadFile(path) //nolint:gosec // in the operator's data directory
	if errors.Is(err, fs.ErrNotExist) {
		return "", "", nil
	}
	if err != nil {
		return "", "", err
	}
	id, name, _ = strings.Cut(strings.TrimSpace(string(raw)), "\n")
	if id == "" {
		return "", "", fmt.Errorf("%s is empty", path)
	}
	return id, name, nil
}

// CheckDatabase returns an error when another database than id is recorded. name
// describes the one with that id.
func (t *Traffic) CheckDatabase(id, name string) error {
	recorded, was, err := t.Database()
	if err != nil || recorded == "" || recorded == id {
		return err
	}
	return fmt.Errorf("the traffic in %s belongs to database %s (id %s), not to %s (id %s); check ARTEX_PG or --pg", filepath.Dir(t.dir), was, recorded, name, id)
}

// SetDatabase records the database unless one is recorded already. Nobody has
// confirmed yet that a database recorded for existing traffic is the right one,
// so unconfirmed is true for the run that records it, and for every other that
// starts before that run ends. Such a run must not prune.
func (t *Traffic) SetDatabase(id, name string) (unconfirmed bool, err error) {
	if err := t.cmu.Acquire(); err != nil {
		return true, err
	}
	defer t.cmu.Unlock()
	path := filepath.Join(t.dir, databaseFile)
	if recorded, _, err := t.Database(); err != nil {
		return true, err
	} else if recorded != "" {
		f, err := os.Open(path) //nolint:gosec // in the operator's data directory
		if err != nil {
			return true, err
		}
		defer f.Close()
		free, err := tryLockFile(f)
		return !free, err
	}
	var existing bool
	if err := t.db.QueryRow(`SELECT EXISTS(SELECT 1 FROM exchanges) OR EXISTS(SELECT 1 FROM raw_tcp_streams)`).Scan(&existing); err != nil {
		return true, err
	}
	if err := os.WriteFile(path+".tmp", []byte(id+"\n"+name+"\n"), 0o600); err != nil {
		return true, err
	}
	if err := os.Rename(path+".tmp", path); err != nil || !existing {
		return existing, err
	}
	if t.recorded, err = os.Open(path); err != nil { //nolint:gosec // in the operator's data directory
		return true, err
	}
	_, err = tryLockFile(t.recorded)
	return true, err
}
