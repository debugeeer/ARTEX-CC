package audit

import (
	"bufio"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	EventAuditConfig = "artex.audit_config"
	EventAuditPruned = "artex.audit_pruned"

	DefaultRetention = 7 * 24 * time.Hour
	PruneInterval    = time.Hour
)

// StreamRetention bounds one stream's rotated files. A zero MaxAge keeps them
// forever and a zero MaxBytes sets no size cap.
type StreamRetention struct {
	MaxAge   time.Duration
	MaxBytes int64
}

type Retention map[Stream]StreamRetention

// RetentionFromEnv reads ARTEX_AUDIT_RETENTION and ARTEX_AUDIT_RETENTION_BYTES,
// and their per-stream overrides such as ARTEX_AUDIT_RETENTION_TARGET and
// ARTEX_AUDIT_RETENTION_BYTES_TARGET.
func RetentionFromEnv(getenv func(string) string) (Retention, error) {
	age, err := envValue(getenv, "ARTEX_AUDIT_RETENTION", DefaultRetention, ParseRetention)
	if err != nil {
		return nil, err
	}
	size, err := envValue(getenv, "ARTEX_AUDIT_RETENTION_BYTES", 0, ParseBytes)
	if err != nil {
		return nil, err
	}
	r := Retention{}
	for _, s := range Streams {
		suffix := "_" + strings.ToUpper(string(s))
		var sr StreamRetention
		if sr.MaxAge, err = envValue(getenv, "ARTEX_AUDIT_RETENTION"+suffix, age, ParseRetention); err != nil {
			return nil, err
		}
		if sr.MaxBytes, err = envValue(getenv, "ARTEX_AUDIT_RETENTION_BYTES"+suffix, size, ParseBytes); err != nil {
			return nil, err
		}
		r[s] = sr
	}
	return r, nil
}

// RetentionEnv reads the retention in variable name, or def when it is unset.
func RetentionEnv(getenv func(string) string, name string, def time.Duration) (time.Duration, error) {
	return envValue(getenv, name, def, ParseRetention)
}

func envValue[T any](getenv func(string) string, name string, def T, parse func(string) (T, error)) (T, error) {
	v := strings.TrimSpace(getenv(name))
	if v == "" {
		return def, nil
	}
	out, err := parse(v)
	if err != nil {
		return def, fmt.Errorf("%s=%q: %w", name, v, err)
	}
	return out, nil
}

// ParseRetention parses a Go duration that may start with a whole number of
// days, such as 7d or 1d12h. 0 means keep forever.
func ParseRetention(s string) (time.Duration, error) {
	if s == "0" {
		return 0, nil
	}
	var days time.Duration
	if i := strings.IndexByte(s, 'd'); i > 0 {
		n, err := strconv.ParseUint(s[:i], 10, 16)
		if err != nil {
			return 0, fmt.Errorf("not a duration such as 7d or 36h")
		}
		days = time.Duration(n) * 24 * time.Hour
		s = s[i+1:]
	}
	var rest time.Duration
	if s != "" {
		var err error
		if rest, err = time.ParseDuration(s); err != nil {
			return 0, fmt.Errorf("not a duration such as 7d or 36h")
		}
	}
	d := days + rest
	if d < 0 {
		return 0, fmt.Errorf("negative duration")
	}
	return d, nil
}

// ParseBytes parses a byte count with an optional KiB, MiB or GiB suffix.
// 0 means no cap.
func ParseBytes(s string) (int64, error) {
	mult := int64(1)
	for suffix, m := range map[string]int64{"KiB": 1 << 10, "MiB": 1 << 20, "GiB": 1 << 30} {
		if strings.HasSuffix(s, suffix) {
			s, mult = strings.TrimSpace(strings.TrimSuffix(s, suffix)), m
			break
		}
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n < 0 || n > (1<<62)/mult {
		return 0, fmt.Errorf("not a byte count such as 1073741824 or 500MiB")
	}
	return n * mult, nil
}

// StartRetention writes an artex.audit_config record to every stream, then
// prunes rotated files now and every PruneInterval until Close.
func (l *Log) StartRetention(r Retention) {
	hash := l.configHash(r)
	for _, s := range Streams {
		_ = l.Emit(s, Event{Name: EventAuditConfig, Body: "audit config loaded", Attrs: map[string]any{
			"artex.audit_config.hash":        hash,
			"artex.audit_config.retention_s": int64(r[s].MaxAge / time.Second),
			"artex.audit_config.max_bytes":   r[s].MaxBytes,
		}})
	}
	l.beat.Add(1)
	go func() {
		defer l.beat.Done()
		t := time.NewTicker(PruneInterval)
		defer t.Stop()
		for {
			l.prune(r)
			select {
			case <-l.stop:
				return
			case <-t.C:
			}
		}
	}()
}

// configHash is a SHA-256 over the effective audit settings, so a consumer
// can tell from one record whether the configuration changed between runs.
func (l *Log) configHash(r Retention) string {
	type stream struct {
		Name     Stream `json:"name"`
		MaxAgeNS int64  `json:"max_age_ns"`
		MaxBytes int64  `json:"max_bytes"`
	}
	cfg := struct {
		Dir         string   `json:"dir"`
		MaxSize     int64    `json:"max_size"`
		MaxLine     int      `json:"max_line"`
		HeartbeatNS int64    `json:"heartbeat_ns"`
		Streams     []stream `json:"streams"`
	}{Dir: l.opts.Dir, MaxSize: l.opts.MaxSize, MaxLine: l.opts.MaxLine, HeartbeatNS: int64(l.opts.Heartbeat)}
	for _, s := range Streams {
		cfg.Streams = append(cfg.Streams, stream{s, int64(r[s].MaxAge), r[s].MaxBytes})
	}
	b, _ := json.Marshal(cfg)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

type rotated struct {
	path string
	at   time.Time
	gen  int
	size int64
}

func (l *Log) prune(r Retention) {
	now := l.opts.now()
	for _, s := range Streams {
		if sr := r[s]; sr.MaxAge > 0 || sr.MaxBytes > 0 {
			l.files[s].prune(now, sr)
		}
	}
}

// prune deletes the stream's rotated files older than sr.MaxAge, then the
// oldest ones while the stream, live file included, is over sr.MaxBytes. The
// live file is never deleted.
func (f *file) prune(now time.Time, sr StreamRetention) {
	f.mu.Lock()
	live := f.size
	busy := make(map[string]bool, len(f.compressing))
	for p := range f.compressing {
		busy[p] = true
	}
	f.mu.Unlock()

	files := f.rotatedFiles(busy)
	total := live
	for _, rf := range files {
		total += rf.size
	}
	var n int
	var freed int64
	for _, rf := range files {
		expired := sr.MaxAge > 0 && now.Sub(rf.at) > sr.MaxAge
		over := sr.MaxBytes > 0 && total > sr.MaxBytes
		if !expired && !over {
			break
		}
		if err := os.Remove(rf.path); err != nil {
			slog.Warn("audit prune failed", "file", rf.path, "err", err)
			break
		}
		n++
		freed += rf.size
		total -= rf.size
	}
	if n == 0 {
		return
	}
	attrs := map[string]any{
		"artex.audit_pruned.files": n,
		"artex.audit_pruned.bytes": freed,
	}
	oldest := f.path
	if n < len(files) {
		oldest = files[n].path
	}
	if t, ok := firstRecordTime(oldest); ok {
		attrs["artex.audit_pruned.oldest_kept"] = t.UTC().Format(timeLayout)
	}
	slog.Info("audit files pruned", "stream", f.stream, "files", n, "bytes", freed)
	_ = f.log.Emit(f.stream, Event{Time: now, Name: EventAuditPruned, Body: fmt.Sprintf("pruned %d rotated files", n), Attrs: attrs})
}

// rotatedFiles lists the stream's rotated generations, oldest first, leaving
// out files being compressed and anything not named by rotatedName.
func (f *file) rotatedFiles(busy map[string]bool) []rotated {
	matches, _ := filepath.Glob(f.path + ".*")
	var out []rotated
	for _, p := range matches {
		name := strings.TrimSuffix(p, ".gz")
		if busy[name] || (name == p && exists(p+".gz")) {
			continue
		}
		stamp, gen := strings.TrimPrefix(name, f.path+"."), 0
		if i := strings.IndexByte(stamp, '-'); i >= 0 {
			g, err := strconv.Atoi(stamp[i+1:])
			if err != nil {
				continue
			}
			stamp, gen = stamp[:i], g
		}
		at, err := time.Parse("20060102T150405Z", stamp)
		if err != nil {
			continue
		}
		st, err := os.Lstat(p)
		if err != nil || !st.Mode().IsRegular() {
			continue
		}
		out = append(out, rotated{path: p, at: at, gen: gen, size: st.Size()})
	}
	slices.SortFunc(out, func(a, b rotated) int {
		if c := a.at.Compare(b.at); c != 0 {
			return c
		}
		return a.gen - b.gen
	})
	return out
}

func firstRecordTime(path string) (time.Time, bool) {
	fh, err := os.Open(path)
	if err != nil {
		return time.Time{}, false
	}
	defer fh.Close()
	var r io.Reader = fh
	if strings.HasSuffix(path, ".gz") {
		zr, err := gzip.NewReader(fh)
		if err != nil {
			return time.Time{}, false
		}
		r = zr
	}
	line, err := bufio.NewReader(r).ReadBytes('\n')
	if err != nil {
		return time.Time{}, false
	}
	var rec struct {
		Time time.Time `json:"time"`
	}
	if json.Unmarshal(line, &rec) != nil || rec.Time.IsZero() {
		return time.Time{}, false
	}
	return rec.Time, true
}
