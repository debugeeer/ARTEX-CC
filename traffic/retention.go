package traffic

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/SREsAreHumanToo/ARTEX-CC/audit"
)

const (
	// pruneRead is how many exchanges are deleted at most per reading of the
	// citations.
	pruneRead = 1000
	// pruneChunk is how many are deleted at once, which bounds how long the
	// recorder waits.
	pruneChunk = 100
	// citeYield is how long a prune then leaves the citation lock free, so that
	// waiting binds get through.
	citeYield = 50 * time.Millisecond
	// pruneMergePages is how much of the full-text index one merge step writes.
	pruneMergePages = 32
	// automergeDefault is FTS5's own.
	automergeDefault = 4
)

// Retention is how long recorded traffic is kept. Zero keeps it forever.
type Retention struct {
	Traffic   time.Duration
	Anthropic time.Duration
}

// RetentionFromEnv reads ARTEX_TRAFFIC_RETENTION and its override for the
// Anthropic store, ARTEX_TRAFFIC_RETENTION_ANTHROPIC.
func RetentionFromEnv(getenv func(string) string) (Retention, error) {
	age, err := audit.RetentionEnv(getenv, "ARTEX_TRAFFIC_RETENTION", 0)
	if err != nil {
		return Retention{}, err
	}
	anthropic, err := audit.RetentionEnv(getenv, "ARTEX_TRAFFIC_RETENTION_ANTHROPIC", age)
	if err != nil {
		return Retention{}, err
	}
	return Retention{Traffic: age, Anthropic: anthropic}, nil
}

// StartRetention prunes what is older than r now and every
// audit.PruneInterval until Close. Call it after SetAudit and SetAnthropic.
func (t *Traffic) StartRetention(r Retention, cited CitedFunc) {
	if r.Traffic == 0 && r.Anthropic == 0 {
		return
	}
	t.sweeping.Go(func() {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		go func() {
			select {
			case <-t.closed:
				cancel()
			case <-ctx.Done():
			}
		}()
		tick := time.NewTicker(audit.PruneInterval)
		defer tick.Stop()
		for {
			t.retain(ctx, r, cited)
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
			}
		}
	})
}

func (t *Traffic) retain(ctx context.Context, r Retention, cited CitedFunc) {
	now := time.Now()
	if _, err := cited(ctx); err != nil {
		if ctx.Err() == nil {
			slog.Error("traffic retention deleted nothing: what is cited is unknown", "err", err)
		}
		return
	}
	if r.Traffic > 0 {
		if _, err := t.Prune(ctx, now.Add(-r.Traffic), cited, false); err != nil && ctx.Err() == nil {
			slog.Error("traffic prune failed, keeping the rest until the next one", "err", err)
		}
	}
	if a := t.anthropic.Load(); r.Anthropic > 0 && a != nil && a.dir != "" && ctx.Err() == nil {
		if _, err := t.PruneAnthropic(a.dir, now.Add(-r.Anthropic), false); err != nil {
			slog.Error("anthropic traffic prune failed", "err", err)
		}
	}
}

// Pruned is what a prune of the target store deleted and kept, or would.
type Pruned struct {
	Exchanges  int64
	TCPStreams int64
	// BodyFiles and BodyBytes count the files deleted from _blobs.
	BodyFiles int64
	BodyBytes int64
	// Kept counts the exchanges old enough to delete that were kept, because
	// something cites them or their stream is still open.
	Kept int64
}

// A stream exchange is as old as its last message.
const expiredSQL = `ts < ? AND NOT EXISTS (SELECT 1 FROM stream_messages s WHERE s.exchange_id = exchanges.id AND s.ts >= ?)`

// Prune deletes the exchanges and raw TCP streams recorded before the given
// time, except exchanges that cited returns or whose stream is still open.
// Nothing is deleted without a fresh reading of cited. With dryRun it only
// counts.
func (t *Traffic) Prune(ctx context.Context, before time.Time, cited CitedFunc, dryRun bool) (Pruned, error) {
	var p Pruned
	err := t.prune(ctx, before, cited, dryRun, &p)
	if !dryRun && p.Exchanges+p.TCPStreams+p.BodyFiles > 0 {
		t.reclaim(0)
		slog.Info("traffic pruned", "before", before.UTC(), "exchanges", p.Exchanges, "tcp_streams", p.TCPStreams, "kept", p.Kept, "body_files", p.BodyFiles, "body_bytes", p.BodyBytes)
		attrs := map[string]any{
			"artex.audit_pruned.store":      "traffic",
			"artex.audit_pruned.before":     audit.FormatTime(before),
			"artex.audit_pruned.body_files": p.BodyFiles,
			"artex.audit_pruned.bytes":      p.BodyBytes,
			"artex.traffic.deleted":         p.Exchanges,
			"artex.traffic.kept":            p.Kept,
		}
		if p.TCPStreams > 0 {
			attrs["artex.traffic.deleted_tcp_streams"] = p.TCPStreams
		}
		t.emitAudit(audit.Event{
			Name:  audit.EventAuditPruned,
			Body:  fmt.Sprintf("pruned %d exchanges and %d TCP streams, kept %d", p.Exchanges, p.TCPStreams, p.Kept),
			Attrs: attrs,
		})
	}
	return p, err
}

func (t *Traffic) prune(ctx context.Context, before time.Time, cited CitedFunc, dryRun bool, p *Pruned) (err error) {
	if dryRun {
		if _, err := t.pruneExchanges(ctx, before.Unix(), cited, 0, p); err != nil {
			return err
		}
		return t.db.QueryRowContext(ctx, `SELECT count(*) FROM raw_tcp_streams WHERE ended_at < ?`, before.UnixMilli()).Scan(&p.TCPStreams)
	}
	if err := t.setAutomerge(ctx, 0); err != nil {
		return err
	}
	defer func() { err = errors.Join(err, t.setAutomerge(ctx, automergeDefault)) }()
	for unmerged := 0; ; {
		live, err := t.Count()
		if err != nil {
			return err
		}
		n, err := t.pruneExchanges(ctx, before.Unix(), cited, min(pruneRead, max(pruneChunk, live/2)), p)
		if err != nil {
			return err
		}
		if unmerged += n; n == 0 && unmerged > 0 || n > 0 && unmerged >= live/2 {
			if err := t.mergeIndex(ctx); err != nil {
				return err
			}
			unmerged = 0
		}
		if n == 0 {
			break
		}
		time.Sleep(citeYield)
	}
	for {
		n, err := t.pruneTCPStreams(ctx, before.UnixMilli())
		if err != nil {
			return err
		}
		if n == 0 {
			break
		}
		p.TCPStreams += n
		t.swept.Store(false)
		if err := pause(ctx); err != nil {
			return err
		}
	}
	if t.swept.Load() {
		return nil
	}
	if err := t.sweepBlobs(ctx, p); err != nil {
		return err
	}
	t.swept.Store(true)
	return nil
}

func pause(ctx context.Context) error {
	time.Sleep(lockYield)
	return ctx.Err()
}

// pruneExchanges deletes up to limit exchanges, or only counts them when limit
// is 0, and returns how many it took. Holding cmu from reading what is cited to
// the last delete is what makes a concurrent Cite either be read here or find
// its exchange gone.
func (t *Traffic) pruneExchanges(ctx context.Context, before int64, cited CitedFunc, limit int, p *Pruned) (int, error) {
	if err := t.cmu.Wait(ctx); err != nil {
		return 0, err
	}
	defer t.cmu.Unlock()
	citations, err := cited(ctx)
	if err != nil {
		return 0, fmt.Errorf("read what traffic is cited: %w", err)
	}
	keep := make(map[string]bool, len(citations))
	for _, id := range citations {
		keep[id] = true
	}
	t.wmu.Lock()
	maps.Copy(keep, t.live)
	t.wmu.Unlock()

	rows, err := t.db.QueryContext(ctx, `SELECT id FROM exchanges WHERE `+expiredSQL+` ORDER BY ts`, before, before)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	var expired []string
	p.Kept = 0
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return 0, err
		}
		if keep[id] {
			p.Kept++
			continue
		}
		if limit == 0 {
			p.Exchanges++
			continue
		}
		if len(expired) == limit {
			break
		}
		expired = append(expired, id)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return 0, err
	}
	if len(expired) == 0 {
		return 0, nil
	}
	t.swept.Store(false)
	for chunk := range slices.Chunk(expired, pruneChunk) {
		n, err := t.deleteExpired(ctx, chunk, before)
		p.Exchanges += n
		if err != nil {
			return 0, err
		}
		if err := pause(ctx); err != nil {
			return 0, err
		}
	}
	return len(expired), nil
}

// setAutomerge switches the merging FTS5 does whenever a transaction commits.
// While a prune deletes, that merging would read most of the index at once with
// the write lock held, so the prune turns it off and calls mergeIndex instead.
// The setting is stored in the index: initIndex restores it after a crash.
func (t *Traffic) setAutomerge(ctx context.Context, n int) error {
	if !t.fts {
		return nil
	}
	if err := t.wmu.Wait(ctx); err != nil {
		return err
	}
	defer t.wmu.Unlock()
	_, err := t.db.Exec(`INSERT INTO ex_fts(ex_fts, rank) VALUES('automerge', ?)`, n)
	return err
}

// mergeIndex drops deleted text from the full-text index in small steps, until
// no segment is due for merging, or for about as many steps as rewriting the
// index takes, since the recorder keeps adding to it. One step writes
// pruneMergePages at most, but reads as many more as hold deleted text, so it
// has to run before most of the index is deleted text.
func (t *Traffic) mergeIndex(ctx context.Context) error {
	if !t.fts {
		return nil
	}
	var terms int
	if err := t.db.QueryRowContext(ctx, `SELECT count(*) FROM ex_fts_idx`).Scan(&terms); err != nil {
		return err
	}
	for range terms/16 + 16 {
		merged, err := t.mergeStep(ctx)
		if err != nil {
			return fmt.Errorf("merge full-text index: %w", err)
		}
		if !merged {
			return nil
		}
		if err := pause(ctx); err != nil {
			return err
		}
	}
	return nil
}

func (t *Traffic) mergeStep(ctx context.Context) (bool, error) {
	if err := t.wmu.Wait(ctx); err != nil {
		return false, err
	}
	defer t.wmu.Unlock()
	// Row 10 is the structure record, which changes with every merge.
	const structure = `SELECT block FROM ex_fts_data WHERE id=10`
	var before, after []byte
	if err := t.db.QueryRow(structure).Scan(&before); err != nil {
		return false, err
	}
	if _, err := t.db.Exec(`INSERT INTO ex_fts(ex_fts, rank) VALUES('merge', ?)`, pruneMergePages); err != nil {
		return false, err
	}
	if err := t.db.QueryRow(structure).Scan(&after); err != nil {
		return false, err
	}
	return !bytes.Equal(before, after), nil
}

func (t *Traffic) deleteExpired(ctx context.Context, ids []string, before int64) (int64, error) {
	raw, err := json.Marshal(ids)
	if err != nil {
		return 0, err
	}
	if err := t.wmu.Wait(ctx); err != nil {
		return 0, err
	}
	defer t.wmu.Unlock()
	tx, err := t.db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback() //nolint:errcheck // no-op once committed
	n, err := t.deleteWhere(tx, `id IN (SELECT value FROM json_each(?)) AND `+expiredSQL, string(raw), before, before)
	if err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("commit traffic index deletion: %w", err)
	}
	return n, nil
}

func (t *Traffic) pruneTCPStreams(ctx context.Context, before int64) (int64, error) {
	if err := t.wmu.Wait(ctx); err != nil {
		return 0, err
	}
	defer t.wmu.Unlock()
	tx, err := t.db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback() //nolint:errcheck // no-op once committed
	var ids []byte
	if err := tx.QueryRow(`SELECT json_group_array(id) FROM (SELECT id FROM raw_tcp_streams WHERE ended_at < ? LIMIT ?)`, before, pruneChunk).Scan(&ids); err != nil {
		return 0, err
	}
	n, err := deleteRawTCPWhere(tx, `id IN (SELECT value FROM json_each(?))`, string(ids))
	if err != nil {
		return 0, err
	}
	return n, tx.Commit()
}

// sweepBlobs deletes the body files nothing references, the ones a crash
// orphaned included. Unlike gcBlobs it takes the write lock for one bucket at a
// time, so a large store does not hold up the recorder.
func (t *Traffic) sweepBlobs(ctx context.Context, p *Pruned) error {
	legacy := map[string]struct{}{}
	if err := t.legacyBlobRefs(legacy); err != nil {
		return err
	}
	root, err := os.OpenRoot(filepath.Join(t.dir, "_blobs", "sha256"))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer root.Close()
	buckets, err := fs.ReadDir(root.FS(), ".")
	if err != nil {
		return err
	}
	for _, b := range buckets {
		if !b.IsDir() {
			continue
		}
		if err := t.sweepBucket(ctx, root, b.Name(), legacy, p); err != nil {
			return err
		}
		if err := pause(ctx); err != nil {
			return err
		}
	}
	return nil
}

func (t *Traffic) sweepBucket(ctx context.Context, root *os.Root, bucket string, legacy map[string]struct{}, p *Pruned) error {
	if err := t.wmu.Wait(ctx); err != nil {
		return err
	}
	defer t.wmu.Unlock()
	dirs := []string{}
	err := fs.WalkDir(root.FS(), bucket, func(name string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			dirs = append(dirs, name)
			return nil
		}
		hash := strings.TrimSuffix(d.Name(), ".bin")
		if _, ok := legacy[hash]; ok {
			return nil
		}
		var used bool
		if err := t.db.QueryRow(`SELECT EXISTS(SELECT 1 FROM blob_refs WHERE hash=?)`, hash).Scan(&used); err != nil || used {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		if err := root.Remove(name); err != nil {
			return err
		}
		p.BodyFiles++
		p.BodyBytes += info.Size()
		return nil
	})
	if err != nil {
		return fmt.Errorf("delete unreferenced bodies: %w", err)
	}
	for _, d := range slices.Backward(dirs) {
		_ = root.Remove(d) // fails while it still holds files
	}
	return nil
}

// PrunedFiles is what a prune of the Anthropic store deleted, or would.
type PrunedFiles struct {
	Files   int64
	Records int64
	Bytes   int64
}

// PruneAnthropic deletes the day files in dir, the Anthropic store, whose whole
// UTC day is before the given time. With dryRun it only counts.
func (t *Traffic) PruneAnthropic(dir string, before time.Time, dryRun bool) (PrunedFiles, error) {
	var p PrunedFiles
	files, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return p, nil
	}
	if err != nil {
		return p, err
	}
	for _, f := range files {
		day, isDay := strings.CutSuffix(f.Name(), ".jsonl")
		start, perr := time.Parse(time.DateOnly, day)
		if !isDay || perr != nil || !f.Type().IsRegular() || start.AddDate(0, 0, 1).After(before) {
			continue
		}
		path := filepath.Join(dir, f.Name())
		records, size, cerr := countLines(path)
		if cerr == nil && !dryRun {
			cerr = os.Remove(path)
		}
		if cerr != nil {
			err = errors.Join(err, cerr)
			continue
		}
		p.Files++
		p.Records += records
		p.Bytes += size
	}
	if p.Files > 0 && !dryRun {
		slog.Info("anthropic traffic pruned", "before", before.UTC(), "files", p.Files, "records", p.Records, "bytes", p.Bytes)
		t.emitAuditTo(audit.StreamAnthropic, audit.Event{
			Name: audit.EventAuditPruned,
			Body: fmt.Sprintf("pruned %d Anthropic records in %d daily files", p.Records, p.Files),
			Attrs: map[string]any{
				"artex.audit_pruned.store":   "anthropic",
				"artex.audit_pruned.before":  audit.FormatTime(before),
				"artex.audit_pruned.files":   p.Files,
				"artex.audit_pruned.bytes":   p.Bytes,
				"artex.audit_pruned.records": p.Records,
			},
		})
	}
	return p, err
}

func countLines(path string) (lines, size int64, err error) {
	f, err := os.Open(path) //nolint:gosec // a day file of the Anthropic store
	if err != nil {
		return 0, 0, err
	}
	defer f.Close()
	buf := make([]byte, 64<<10)
	for {
		n, err := f.Read(buf)
		lines += int64(bytes.Count(buf[:n], []byte{'\n'}))
		size += int64(n)
		if err == io.EOF {
			return lines, size, nil
		}
		if err != nil {
			return 0, 0, err
		}
	}
}
