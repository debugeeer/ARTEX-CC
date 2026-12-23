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
	eng  *tools.EngagementDetail
	all  []tools.EngagementSummary
	err  error
	read bool
}

func (f *fakeCitations) GetEngagement(context.Context, int64) (*tools.EngagementDetail, error) {
	return f.eng, f.err
}

func (f *fakeCitations) ListEngagements(context.Context) ([]tools.EngagementSummary, error) {
	return f.all, f.err
}

func (f *fakeCitations) CitedTraffic(context.Context) ([]string, error) {
	f.read = true
	return []string{}, nil
}

func TestCitedTrafficRefusesAnotherDatabase(t *testing.T) {
	here := config.EngagementConfig{TaskID: 3, ExplorationID: 4}
	match := &tools.EngagementDetail{EngagementSummary: tools.EngagementSummary{ID: 3, ExplorationID: 4}}
	other := &tools.EngagementDetail{EngagementSummary: tools.EngagementSummary{ID: 3, ExplorationID: 9}}
	for _, c := range []struct {
		name string
		s    fakeCitations
		eng  config.EngagementConfig
		ok   bool
	}{
		{"same engagement", fakeCitations{eng: match}, here, true},
		{"no such engagement", fakeCitations{}, here, false},
		{"another engagement under the id", fakeCitations{eng: other}, here, false},
		{"database down", fakeCitations{err: errors.New("down")}, here, false},
		{"no config, engagements exist", fakeCitations{all: make([]tools.EngagementSummary, 1)}, config.EngagementConfig{}, true},
		{"no config, empty database", fakeCitations{}, config.EngagementConfig{}, false},
	} {
		got, err := citedTraffic(&c.s, c.eng)(t.Context())
		if (err == nil) != c.ok || c.s.read != c.ok || c.ok && got == nil {
			t.Errorf("%s: %v, %v, citations read %v", c.name, got, err, c.s.read)
		}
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
	if code, _, errOut := purge(); code != 1 || !strings.Contains(errOut, "not in this database") {
		t.Errorf("other database: code %d, %q", code, errOut)
	}
}
