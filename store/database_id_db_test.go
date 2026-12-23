package store

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"
)

func TestDatabaseID(t *testing.T) {
	t.Parallel()
	s := testDB(t)
	ctx := context.Background()
	id, err := s.DatabaseID(ctx)
	if err != nil || len(id) != 36 {
		t.Fatalf("DatabaseID = %q, %v", id, err)
	}
	if _, err := s.ExecContext(ctx, `INSERT INTO database_id (singleton) VALUES (false)`); err == nil {
		t.Error("a second id was accepted")
	}

	name := fmt.Sprintf("artex_id_%d", time.Now().UnixNano())
	if _, err := s.ExecContext(ctx, `CREATE DATABASE `+name); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = s.ExecContext(context.Background(), `DROP DATABASE IF EXISTS `+name+` WITH (FORCE)`) })
	dsn := withDatabase(t, os.Getenv("ARTEX_TEST_PG"), name)
	var first string
	for i := range 2 {
		other, err := Open(ctx, dsn)
		if err != nil {
			t.Fatal(err)
		}
		got, err := other.DatabaseID(ctx)
		other.Close()
		if err != nil || got == id || i > 0 && got != first {
			t.Errorf("open %d: DatabaseID = %q, %v; want one of its own that lasts", i, got, err)
		}
		first = got
	}
}

func TestDSNDatabase(t *testing.T) {
	t.Parallel()
	for dsn, want := range map[string]string{
		"postgres://u:secret@db.example:5433/qa?sslmode=disable":        "qa on db.example:5433",
		"host=db.example port=5433 dbname=qa user=u password='sec ret'": "qa on db.example:5433",
		"postgres://u:secret@db.example:bad/qa":                         "unknown",
	} {
		if got := DSNDatabase(dsn); got != want {
			t.Errorf("DSNDatabase = %q, want %q", got, want)
		}
	}
}
