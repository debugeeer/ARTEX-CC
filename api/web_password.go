package api

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/crypto/bcrypt"

	"github.com/SREsAreHumanToo/ARTEX-CC/tools"
)

const (
	maxPasswordLen      = 72 // bcrypt takes no more
	maxWebPasswordInput = 4 << 10
)

var (
	bcryptMark = regexp.MustCompile(`\$2[a-z]?\$`)
	bcryptHash = regexp.MustCompile(`^\$2[aby]\$\d\d\$[./A-Za-z0-9]{53}$`)
)

// WebPassword is a checked web UI password, or the bcrypt hash of one.
type WebPassword struct {
	plain, hash string
}

// ReadWebPassword reads a password or a bcrypt hash of one, with or without a
// line break at the end. Its errors never quote what it read.
func ReadWebPassword(r io.Reader) (WebPassword, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxWebPasswordInput))
	if err != nil {
		return WebPassword{}, err
	}
	s := strings.TrimSuffix(strings.TrimSuffix(string(data), "\n"), "\r")
	switch {
	case strings.TrimSpace(s) == "":
		return WebPassword{}, errors.New("the password is empty")
	case bcryptMark.MatchString(s):
		// A cut hash, or the user:hash line htpasswd prints, must not become
		// the password itself.
		if _, err := bcrypt.Cost([]byte(s)); err != nil || !bcryptHash.MatchString(s) {
			return WebPassword{}, errors.New("this looks like a bcrypt hash but is not a valid one: give the 60 characters from $2a$, $2b$ or $2y$ on and nothing else")
		}
		return WebPassword{hash: s}, nil
	case !utf8.ValidString(s) || strings.ContainsFunc(s, func(r rune) bool { return !unicode.IsPrint(r) }):
		return WebPassword{}, errors.New("the password must be one line of UTF-8 text without control or invisible characters")
	case len(s) < minPasswordLen:
		return WebPassword{}, fmt.Errorf("the password must be at least %d characters", minPasswordLen)
	case len(s) > maxPasswordLen:
		return WebPassword{}, fmt.Errorf("the password must be at most %d bytes", maxPasswordLen)
	}
	return WebPassword{plain: s}, nil
}

// ReadWebPasswordFile reads the web UI password from path, and refuses a file
// that agents' commands, which ec describes, could read or replace.
func ReadWebPasswordFile(path string, ec tools.ExecConfig) (WebPassword, error) {
	info, err := os.Stat(path)
	if err != nil {
		return WebPassword{}, err
	}
	// Opening a named pipe would wait for a writer.
	if !info.Mode().IsRegular() {
		return WebPassword{}, fmt.Errorf("%s is not a regular file", path)
	}
	f, err := os.Open(path) //nolint:gosec // path is the operator's ARTEX_WEB_PASSWORD_FILE
	if err != nil {
		return WebPassword{}, err
	}
	defer f.Close()
	if info, err = f.Stat(); err != nil {
		return WebPassword{}, err
	}
	if err := checkPrivateFile(path, info, ec); err != nil {
		return WebPassword{}, err
	}
	p, err := ReadWebPassword(f)
	if err != nil {
		return WebPassword{}, fmt.Errorf("%s: %w", path, err)
	}
	return p, nil
}

func checkPrivateFile(path string, info os.FileInfo, ec tools.ExecConfig) error {
	if perm := info.Mode().Perm(); runtime.GOOS != "windows" && perm&0o077 != 0 {
		return fmt.Errorf("%s has mode %04o, so other users, such as those agents' commands run as, may read or change it: run chmod 600 on it", path, perm)
	}
	if !ec.Drop {
		return nil
	}
	if owner, ok := fileOwner(info); ok && owner >= ec.UID && owner < ec.UID+execIDRange {
		return fmt.Errorf("%s belongs to uid %d, which agents' commands can run as (%d to %d): change its owner or ARTEX_EXEC_UID", path, owner, ec.UID, ec.UID+execIDRange-1)
	}
	// Some mounts, such as those of Docker Desktop, may grant more than the mode
	// says. An id this process cannot take on cannot run a command either, such
	// as one that rootless Docker does not map, so that error is not one here.
	readable := false
	_ = asExecutor(ec.UID, ec.GID, func() error {
		f, err := os.Open(path) //nolint:gosec // path is the operator's ARTEX_WEB_PASSWORD_FILE
		if err == nil {
			readable = true
			f.Close()
		}
		return nil
	})
	if readable {
		return fmt.Errorf("agents' commands can read %s in spite of its mode: keep it on a file system that enforces permissions", path)
	}
	return nil
}

// Hash returns the bcrypt hash of p.
func (p WebPassword) Hash() (string, error) {
	if p.hash != "" {
		return p.hash, nil
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(p.plain), bcrypt.DefaultCost)
	return string(hash), err
}

func (p WebPassword) matches(hash string) bool {
	if p.hash != "" {
		return p.hash == hash
	}
	return bcrypt.CompareHashAndPassword([]byte(hash), []byte(p.plain)) == nil
}

// UsePasswordFile makes p, read from ARTEX_WEB_PASSWORD_FILE, the web UI
// password in place of a setup token, and refuses password changes in the web
// UI. When p is not the stored password, it replaces it and ends every session.
func (a *API) UsePasswordFile(p WebPassword) (changed bool, err error) {
	defer a.lockAuth()()
	a.passwordFile = true
	if cfg, ok := a.loadAuth(); ok && p.matches(cfg.PasswordHash) {
		return false, a.files.Delete(setupTokenFile)
	}
	hash, err := p.Hash()
	if err != nil {
		return false, err
	}
	return true, replaceWebPassword(a.files, hash)
}

// SetWebPassword replaces the web UI password in dataDir and ends every
// session. A running serve follows at once.
func SetWebPassword(dataDir string, p WebPassword) error {
	if err := checkServeUser(dataDir); err != nil {
		return err
	}
	hash, err := p.Hash()
	if err != nil {
		return err
	}
	files := NewFileStore(dataDir)
	unlock, err := files.Lock(authLockFile)
	if err != nil {
		return err
	}
	defer unlock()
	return replaceWebPassword(files, hash)
}

func replaceWebPassword(files *FileStore, hash string) error {
	if err := files.WriteJSON(authFile, AuthConfig{PasswordHash: hash}); err != nil {
		return err
	}
	return files.Delete(setupTokenFile)
}

// checkServeUser refuses a directory serve never used, and one of another
// user, whose serve could not read the auth.json this process would write.
func checkServeUser(dataDir string) error {
	for _, name := range []string{"mcp-config.json", ".artex.json"} {
		info, err := os.Stat(filepath.Join(dataDir, name))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if owner, ok := fileOwner(info); ok && owner != os.Geteuid() {
			return fmt.Errorf("%s belongs to uid %d: run this command as the user serve runs as", filepath.Join(dataDir, name), owner)
		}
		return nil
	}
	return fmt.Errorf("%s holds no engagement; pass --data with the directory serve uses", dataDir)
}
