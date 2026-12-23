package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/SREsAreHumanToo/ARTEX-CC/config"
	"github.com/SREsAreHumanToo/ARTEX-CC/store"
	"github.com/SREsAreHumanToo/ARTEX-CC/tools"
	"github.com/SREsAreHumanToo/ARTEX-CC/traffic"
)

func TestParseBefore(t *testing.T) {
	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	for in, want := range map[string]string{
		"2026-06-01":                "2026-06-01T00:00:00Z",
		"2026-06-01T02:00:00+02:00": "2026-06-01T00:00:00Z",
		"2026-06-15":                "2026-06-15T00:00:00Z",
	} {
		got, err := parseBefore(in, now)
		if err != nil || got.Format(time.RFC3339) != want {
			t.Errorf("parseBefore(%q) = %v, %v; want %s", in, got, err, want)
		}
	}
	for _, in := range []string{"", "30d", "2026-06-16", "2026-06-15T12:00:01Z", "06/01/2026", "2026-6-1"} {
		if got, err := parseBefore(in, now); err == nil {
			t.Errorf("parseBefore(%q) = %v; want an error", in, got)
		}
	}
}

type fakeCitations struct {
	id   string
	eng  *tools.EngagementDetail
	err  error
	read bool
}

func (f *fakeCitations) DatabaseID(context.Context) (string, error) { return f.id, nil }

func (f *fakeCitations) GetEngagement(context.Context, int64) (*tools.EngagementDetail, error) {
	return f.eng, f.err
}

func (f *fakeCitations) CitedTraffic(context.Context) ([]string, error) {
	f.read = true
	return []string{"x"}, nil
}

func TestTrafficDatabase(t *testing.T) {
	here := config.EngagementConfig{TaskID: 1, ExplorationID: 1}
	detail := func(exploration int64) *tools.EngagementDetail {
		return &tools.EngagementDetail{EngagementSummary: tools.EngagementSummary{ID: 1, ExplorationID: exploration}}
	}
	for _, c := range []struct {
		name     string
		recorded string
		s        fakeCitations
		eng      config.EngagementConfig
		paired   string // the id recorded after pair
		want     string // the error of cited, empty when it reads
	}{
		{"first start", "", fakeCitations{id: "A", eng: detail(1)}, here, "A", ""},
		{"first start, engagement missing", "", fakeCitations{id: "A"}, here, "", "no database recorded"},
		{"first start, another exploration", "", fakeCitations{id: "A", eng: detail(9)}, here, "", "no database recorded"},
		{"first start, no .artex.json", "", fakeCitations{id: "A", eng: detail(1)}, config.EngagementConfig{}, "", "no database recorded"},
		{"same database", "A", fakeCitations{id: "A", eng: detail(1)}, here, "A", ""},
		{"same database, no .artex.json", "A", fakeCitations{id: "A"}, config.EngagementConfig{}, "A", ""},
		{"same database, engagement gone", "A", fakeCitations{id: "A"}, here, "A", "not in database"},
		{"same database, unreadable", "A", fakeCitations{id: "A", err: errors.New("down")}, here, "A", "down"},
		{"other database with the same engagement ids", "A", fakeCitations{id: "B", eng: detail(1)}, here, "A", "belongs to database old on h:1 (id A), not to new on h:2 (id B)"},
		{"other database, no .artex.json", "A", fakeCitations{id: "B", eng: detail(1)}, config.EngagementConfig{}, "A", "(id B)"},
	} {
		t.Run(c.name, func(t *testing.T) {
			tr, err := traffic.Open(t.TempDir(), "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { tr.Close() })
			if c.recorded != "" {
				if _, err := tr.SetDatabase(c.recorded, "old on h:1"); err != nil {
					t.Fatal(err)
				}
			}
			db := trafficDatabase{&c.s, tr, c.eng, "dir", "new on h:2"}
			if prune, err := db.pair(t.Context()); prune != (c.paired != "") || (err == nil) != prune {
				t.Errorf("pair = %v, %v", prune, err)
			}
			if id, _, err := tr.Database(); err != nil || id != c.paired {
				t.Errorf("recorded %q, %v; want %q", id, err, c.paired)
			}
			_, err = db.cited(t.Context())
			if c.want == "" && (err != nil || !c.s.read) || c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want) || c.s.read) {
				t.Errorf("cited: %v, citations read %v; want error %q", err, c.s.read, c.want)
			}
		})
	}
}

// The first run on existing traffic records a database nobody has confirmed.
// Neither it nor a run started beside it may prune; the next one does.
func TestRetentionHoldsOffAfterRecordingDatabase(t *testing.T) {
	dir := t.TempDir()
	eng := config.EngagementConfig{TaskID: 1, ExplorationID: 1}
	s := &fakeCitations{id: "A", eng: &tools.EngagementDetail{EngagementSummary: tools.EngagementSummary{ID: 1, ExplorationID: 1}}}
	start := func() *traffic.Traffic {
		t.Helper()
		tr, err := traffic.Open(dir, "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { tr.Close() })
		if n, err := tr.Count(); err != nil {
			t.Fatal(err)
		} else if n == 0 {
			if _, err := tr.DB().Exec(`INSERT INTO exchanges(id,ts,host,path) VALUES('old',1,'h','')`); err != nil {
				t.Fatal(err)
			}
		}
		trafficDatabase{s, tr, eng, dir, "db"}.startRetention(t.Context(), traffic.Retention{Traffic: time.Hour})
		return tr
	}
	pruned := func(tr *traffic.Traffic, wait time.Duration) bool {
		t.Helper()
		for deadline := time.Now().Add(wait); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
			if found, err := tr.Exists("old"); err != nil {
				t.Fatal(err)
			} else if !found {
				return true
			}
		}
		return false
	}
	first := start()
	second := start()
	if pruned(first, 500*time.Millisecond) {
		t.Fatal("pruned in the run that recorded the database, or one started beside it")
	}
	first.Close()
	second.Close()
	if third := start(); !pruned(third, 5*time.Second) {
		t.Error("the next run did not prune")
	}
}

func TestTrafficPurgeArguments(t *testing.T) {
	noEnv := func(string) string { return "" }
	for _, c := range []struct {
		args []string
		code int
		want string
	}{
		{nil, 1, "usage: artex-cc traffic"},
		{[]string{"prune"}, 1, "unknown traffic command"},
		{[]string{"help"}, 0, "purge"},
		{[]string{"purge"}, 2, "--before must be"},
		{[]string{"purge", "--before", "2999-01-01"}, 2, "in the future"},
		{[]string{"purge", "--before", "2026-01-01", "now"}, 2, "unexpected argument"},
		{[]string{"purge", "--before", "2026-01-01"}, 1, "ARTEX_PG is required"},
	} {
		var out, errOut bytes.Buffer
		code := runTraffic(t.Context(), c.args, noEnv, &out, &errOut)
		if code != c.code || !strings.Contains(errOut.String(), c.want) || out.Len() != 0 {
			t.Errorf("%v: code %d, stdout %q, stderr %q; want %d, %q", c.args, code, out.String(), errOut.String(), c.code, c.want)
		}
	}
}

func TestTrafficPurge(t *testing.T) {
	dsn := os.Getenv("ARTEX_TEST_PG")
	if dsn == "" {
		t.Skip("ARTEX_TEST_PG not set")
	}
	ctx := t.Context()
	s, err := store.Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	taskID, expID, err := s.CreateEngagement(ctx, "purge goal", "purge description")
	if err != nil {
		t.Fatal(err)
	}
	_, otherExp, err := s.CreateEngagement(ctx, "purge goal 2", "purge description")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	env := func(k string) string { return map[string]string{"ARTEX_PG": dsn}[k] }
	purge := func(args ...string) (int, string, string) {
		var out, errOut bytes.Buffer
		code := runTraffic(ctx, append([]string{"purge", "--data", dir, "--before", "2026-01-02"}, args...), env, &out, &errOut)
		return code, out.String(), errOut.String()
	}
	if code, _, errOut := purge(); code != 1 || !strings.Contains(errOut, "no recorded traffic") {
		t.Errorf("without a store: code %d, %q", code, errOut)
	}
	if err := config.SaveEngagement(dir, config.EngagementConfig{TaskID: taskID, ExplorationID: expID}); err != nil {
		t.Fatal(err)
	}

	// The store stays open, as it is under a running serve.
	tr, err := traffic.Open(filepath.Join(dir, "traffic"), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tr.Close() })
	jan1 := time.Date(2026, 1, 1, 23, 59, 59, 0, time.UTC).Unix()
	ids := map[string]string{}
	for i, name := range []string{"finding", "fact", "drop", "jan2"} {
		ids[name] = fmt.Sprintf("%d-%04d", taskID+1000000000, i)
		ts := jan1
		if name == "jan2" {
			ts++
		}
		if _, err := tr.DB().Exec(`INSERT INTO exchanges(id,ts,host,path) VALUES(?,?,'h','')`, ids[name], ts); err != nil {
			t.Fatal(err)
		}
	}
	f, _, err := s.AddFinding(ctx, tools.FindingInput{TaskID: taskID, ExplorationID: expID, VulnClass: "xss", Name: "x", Severity: "low", Summary: "s", Worker: "w"})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.BindFindingTraffic(ctx, taskID, f, ids["finding"], "baseline", "", 0); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddNode(ctx, otherExp, tools.KindFact, map[string]any{"summary": "s", tools.FactVerifiedTraffic: ids["fact"]}, 0, "confirmed", "w", nil); err != nil {
		t.Fatal(err)
	}
	day := filepath.Join(dir, "traffic-anthropic", "2026-01-01.jsonl")
	if err := os.MkdirAll(filepath.Dir(day), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(day, []byte("{}\n{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	if code, _, errOut := purge(); code != 1 || !strings.Contains(errOut, "no database recorded") {
		t.Errorf("unpaired: code %d, %q", code, errOut)
	}
	if id, _, err := tr.Database(); err != nil || id != "" {
		t.Errorf("purge recorded database %q, %v", id, err)
	}
	pairing := trafficDatabase{s, tr, config.EngagementConfig{TaskID: taskID, ExplorationID: expID}, dir, store.DSNDatabase(dsn)}
	if _, err := pairing.pair(ctx); err != nil {
		t.Fatal(err)
	}

	report := func(verb string) string {
		return "Traffic recorded before 2026-01-02T00:00:00Z\n" +
			"Exchanges:         " + verb + " 1, kept 2\n" +
			"TCP streams:       " + verb + " 0\n" +
			"Anthropic records: " + verb + " 2, in 1 daily files\n"
	}
	if code, out, errOut := purge("--dry-run"); code != 0 || out != report("would delete") {
		t.Errorf("dry run: code %d, stderr %q, stdout:\n%s", code, errOut, out)
	}
	if n, _ := tr.Count(); n != 4 {
		t.Errorf("%d exchanges after a dry run, want 4", n)
	}
	if _, err := os.Stat(filepath.Join(dir, "audit")); !os.IsNotExist(err) {
		t.Errorf("dry run opened the audit log: %v", err)
	}
	if code, out, errOut := purge(); code != 0 || out != report("deleted") {
		t.Errorf("purge: code %d, stderr %q, stdout:\n%s", code, errOut, out)
	}
	for name, id := range ids {
		if found, err := tr.Exists(id); err != nil || found != (name != "drop") {
			t.Errorf("%s: Exists = %v, %v", name, found, err)
		}
	}
	if _, err := os.Stat(day); !os.IsNotExist(err) {
		t.Errorf("anthropic day file: %v", err)
	}
	for _, stream := range []string{"target", "anthropic"} {
		raw, err := os.ReadFile(filepath.Join(dir, "audit", stream+".jsonl"))
		if err != nil || !strings.Contains(string(raw), `"event_name":"artex.audit_pruned"`) || strings.Contains(string(raw), "audit.tamper") {
			t.Errorf("%s audit stream: %s, %v", stream, raw, err)
		}
	}

	if err := config.SaveEngagement(dir, config.EngagementConfig{TaskID: taskID, ExplorationID: otherExp}); err != nil {
		t.Fatal(err)
	}
	if code, _, errOut := purge(); code != 1 || !strings.Contains(errOut, "not in database") {
		t.Errorf("other engagement: code %d, %q", code, errOut)
	}
}
