package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/SREsAreHumanToo/ARTEX-CC/audit"
	"github.com/SREsAreHumanToo/ARTEX-CC/config"
	"github.com/SREsAreHumanToo/ARTEX-CC/store"
	"github.com/SREsAreHumanToo/ARTEX-CC/tools"
	"github.com/SREsAreHumanToo/ARTEX-CC/traffic"
)

const citationTimeout = 30 * time.Second

type citationStore interface {
	GetEngagement(ctx context.Context, id int64) (*tools.EngagementDetail, error)
	ListEngagements(ctx context.Context) ([]tools.EngagementSummary, error)
	CitedTraffic(ctx context.Context) ([]string, error)
}

// citedTraffic reads what cites the traffic of a data directory. It fails for
// a database the data directory's engagement is not in: its findings would
// cite none of this traffic, and everything would look deletable.
func citedTraffic(s citationStore, eng config.EngagementConfig) traffic.CitedFunc {
	return func(ctx context.Context) ([]string, error) {
		ctx, cancel := context.WithTimeout(ctx, citationTimeout)
		defer cancel()
		if eng.TaskID > 0 {
			found, err := s.GetEngagement(ctx, eng.TaskID)
			if err != nil {
				return nil, err
			}
			if found == nil || found.ExplorationID != eng.ExplorationID {
				return nil, fmt.Errorf("engagement %d of .artex.json is not in this database; check that ARTEX_PG (or --pg) names the database this traffic was recorded with", eng.TaskID)
			}
		} else {
			all, err := s.ListEngagements(ctx)
			if err != nil {
				return nil, err
			}
			if len(all) == 0 {
				return nil, errors.New("this database has no engagement; check that ARTEX_PG (or --pg) names the database this traffic was recorded with")
			}
		}
		return s.CitedTraffic(ctx)
	}
}

func cmdTraffic(args []string) {
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn})))
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()
	os.Exit(runTraffic(ctx, args, os.Getenv, os.Stdout, os.Stderr))
}

func trafficUsage(w io.Writer) {
	fmt.Fprintln(w, "usage: artex-cc traffic <command> [flags]")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "  purge  Delete traffic recorded before a date, except what is cited as evidence")
}

func runTraffic(ctx context.Context, args []string, getenv func(string) string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		trafficUsage(stderr)
		return 1
	}
	switch args[0] {
	case "purge":
		return trafficPurge(ctx, args[1:], getenv, stdout, stderr)
	case "-h", "--help", "help":
		trafficUsage(stderr)
		return 0
	default:
		fmt.Fprintf(stderr, "unknown traffic command: %s\n", args[0])
		trafficUsage(stderr)
		return 1
	}
}

// parseBefore reads --before. A bare date is midnight UTC, as the audit log and
// the Anthropic store's day files count days.
func parseBefore(s string, now time.Time) (time.Time, error) {
	t, err := time.Parse(time.DateOnly, s)
	if err != nil {
		t, err = time.Parse(time.RFC3339, s)
	}
	if err != nil {
		return time.Time{}, fmt.Errorf("--before must be a date such as 2026-01-31 (midnight UTC) or an RFC 3339 time, got %q", s)
	}
	if t.After(now) {
		return time.Time{}, fmt.Errorf("--before %s is in the future", s)
	}
	return t.UTC(), nil
}

func trafficPurge(ctx context.Context, args []string, getenv func(string) string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("traffic purge", flag.ContinueOnError)
	beforeFlag := fs.String("before", "", "delete traffic recorded before this date (2026-01-31 is midnight UTC) or RFC 3339 time (required)")
	dryRun := fs.Bool("dry-run", false, "print what would be deleted and kept without deleting it")
	pg := pgDSN(fs)
	dataDir := fs.String("data", ".", "data directory holding the traffic")
	auditDir := fs.String("audit-dir", "", "audit log directory (or ARTEX_AUDIT_DIR env, default <data>/audit)")
	if code, ok := parseFlags(fs, args, stderr); !ok {
		return code
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "unexpected argument: %s\n", fs.Arg(0))
		return 2
	}
	before, err := parseBefore(*beforeFlag, time.Now())
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	if err := purgeTraffic(ctx, before, *dryRun, *pg, *dataDir, *auditDir, getenv, stdout); err != nil {
		fmt.Fprintf(stderr, "traffic purge: %v\n", err)
		return 1
	}
	return 0
}

func purgeTraffic(ctx context.Context, before time.Time, dryRun bool, dsn, dataDir, auditDir string, getenv func(string) string, stdout io.Writer) error {
	if dsn == "" {
		dsn = getenv("ARTEX_PG")
	}
	if dsn == "" {
		return errors.New("--pg or ARTEX_PG is required, to read what findings and facts cite")
	}
	eng, err := config.LoadEngagement(dataDir)
	if err != nil {
		return fmt.Errorf("load engagement config: %w", err)
	}
	s, err := store.OpenExisting(ctx, dsn)
	if err != nil {
		return fmt.Errorf("open store: %w", err)
	}
	defer s.Close()
	t, err := traffic.OpenStore(filepath.Join(dataDir, "traffic"))
	if errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("no recorded traffic in %s: pass the data directory of serve with --data", dataDir)
	}
	if err != nil {
		return fmt.Errorf("open traffic store: %w", err)
	}
	defer t.Close()
	if !dryRun {
		log, err := openAuditLog(resolveAuditDir(auditDir, dataDir), audit.DefaultHeartbeat, eng.TaskID)
		if err != nil {
			return fmt.Errorf("open audit log: %w", err)
		}
		defer log.Close()
		t.SetAudit(log)
	}

	cited := citedTraffic(s, eng)
	if _, err := cited(ctx); err != nil {
		return fmt.Errorf("nothing was deleted, since what is cited is unknown: %w", err)
	}
	verb := "deleted"
	if dryRun {
		verb = "would delete"
	}
	fmt.Fprintf(stdout, "Traffic recorded before %s\n", before.Format(time.RFC3339))
	p, err := t.Prune(ctx, before, cited, dryRun)
	fmt.Fprintf(stdout, "Exchanges:         %s %d, kept %d\n", verb, p.Exchanges, p.Kept)
	fmt.Fprintf(stdout, "TCP streams:       %s %d\n", verb, p.TCPStreams)
	if err != nil && ctx.Err() != nil {
		return err
	}
	a, aerr := t.PruneAnthropic(anthropicDir(dataDir), before, dryRun)
	fmt.Fprintf(stdout, "Anthropic records: %s %d, in %d daily files\n", verb, a.Records, a.Files)
	t.WaitReclaimed()
	return errors.Join(err, aerr)
}
