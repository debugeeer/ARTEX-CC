package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode"

	"github.com/SREsAreHumanToo/ARTEX-CC/tools"
)

type Credential struct {
	ID        int64     `json:"id"`
	TaskID    int64     `json:"task_id"`
	Domain    string    `json:"domain"`
	Username  string    `json:"username"`
	Password  string    `json:"password"`
	Source    string    `json:"source"`
	Note      string    `json:"note,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

var errCredentialInvalid = errors.New("credential domain and username are required")

func (s *Store) SaveCredential(ctx context.Context, taskID int64, cred tools.CredentialInput) (int64, error) {
	domain := DomainKey(cred.Domain)
	username := strings.TrimSpace(cred.Username)
	password := strings.TrimSpace(cred.Password)
	note := strings.TrimSpace(cred.Note)
	source := cred.Source
	if source == "" {
		source = "agent"
	}
	if domain == "" || username == "" {
		return 0, errCredentialInvalid
	}
	if password == "" && source == "agent" {
		return 0, fmt.Errorf("agent-recorded credentials require a password")
	}
	stored, err := s.sealPassword(password, taskID, domain, username)
	if err != nil {
		return 0, fmt.Errorf("encrypt credential: %w", err)
	}

	var id int64
	err = s.QueryRowContext(ctx, `
		INSERT INTO task_credentials (task_id, domain, username, password, source, note)
		VALUES ($1, $2, $3, $4, $5, $6)
		ON CONFLICT (task_id, domain, username) DO UPDATE
		SET password   = EXCLUDED.password,
		    source     = EXCLUDED.source,
		    note       = CASE WHEN EXCLUDED.note = '' THEN task_credentials.note ELSE EXCLUDED.note END,
		    updated_at = now()
		RETURNING id`,
		taskID, domain, username, stored, source, note).Scan(&id)
	return id, err
}

// oldSealedPassword matches a non-empty password encrypted through 0.14.2: the
// hex of a 12-byte nonce, the ciphertext and a 16-byte tag.
var oldSealedPassword = regexp.MustCompile(`^enc:[0-9a-f]{58,}$`)

// boundPassword matches an encrypted password, also one cut short or with a
// character changed after "enc:v2:": the start of a key id, a whole key id and
// its colon, or a run of hex as long as the shortest sealed value. Any other
// value with that prefix is a password 0.14.2 or earlier saved without a key.
var boundPassword = regexp.MustCompile(`(?is)^enc:v2:([0-9a-f]{0,16}$|[0-9a-f]{16}:|.*[0-9a-f]{58})`)

func (s *Store) sealPassword(password string, taskID int64, domain, username string) (string, error) {
	if password == "" {
		return "", nil
	}
	return s.credentialKeys.Seal(password, passwordPlace(taskID, domain, username))
}

func (s *Store) openPassword(stored string, taskID int64, domain, username string) (string, SecretState, error) {
	if strings.HasPrefix(stored, "enc:") && !strings.HasPrefix(stored, escapedPrefix) &&
		!oldSealedPassword.MatchString(stored) && !boundPassword.MatchString(stored) {
		// A password saved without a key before escapedPrefix existed.
		return stored, SecretPlaintext, nil
	}
	return s.credentialKeys.Open(stored, passwordPlace(taskID, domain, username))
}

func undecryptable(err error) string { return "cannot be decrypted: " + err.Error() }

// ListCredentials returns every credential of the task. One whose password
// cannot be decrypted has PasswordError set and no Password.
func (s *Store) ListCredentials(ctx context.Context, taskID int64) ([]tools.Credential, error) {
	rows, err := s.QueryContext(ctx, `
		SELECT id, domain, username, password, source, note
		FROM task_credentials WHERE task_id = $1 ORDER BY id`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []tools.Credential
	for rows.Next() {
		var c tools.Credential
		if err := rows.Scan(&c.ID, &c.Domain, &c.Username, &c.Password, &c.Source, &c.Note); err != nil {
			return nil, err
		}
		if c.Password, _, err = s.openPassword(c.Password, taskID, c.Domain, c.Username); err != nil {
			c.PasswordError = undecryptable(err)
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// CredentialPasswords returns the task's non-empty stored passwords that read
// back as plaintext. A row that cannot be decrypted, or is encrypted while no
// credential key is set, is counted in unreadable rather than failing the
// whole list.
func (s *Store) CredentialPasswords(ctx context.Context, taskID int64) ([]string, int, error) {
	rows, err := s.QueryContext(ctx,
		`SELECT domain, username, password FROM task_credentials WHERE task_id = $1 AND password <> '' ORDER BY id`, taskID)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	var out []string
	unreadable := 0
	for rows.Next() {
		var domain, username, password string
		if err := rows.Scan(&domain, &username, &password); err != nil {
			return nil, 0, err
		}
		plain, _, err := s.openPassword(password, taskID, domain, username)
		if err != nil {
			unreadable++
			continue
		}
		if plain != "" {
			out = append(out, plain)
		}
	}
	return out, unreadable, rows.Err()
}

// assetURLCredential extracts the userinfo NormalizeAssetURL strips from an
// asset URL, percent-decoded, with the host it belongs to.
func assetURLCredential(raw string) (domain, username, password string, ok bool) {
	stripped, userinfo, found := tools.SplitURLUserinfo(strings.TrimSpace(raw))
	if !found {
		return "", "", "", false
	}
	start, end := tools.URLAuthority(stripped)
	host := stripped[start:end]
	if strings.HasPrefix(host, "[") {
		host, _, _ = strings.Cut(host[1:], "]")
	} else {
		host, _, _ = strings.Cut(host, ":")
	}
	if strings.IndexFunc(host, unicode.IsSpace) >= 0 {
		return "", "", "", false
	}
	user, pass, _ := strings.Cut(userinfo, ":")
	domain = DomainKey(host)
	username = strings.TrimSpace(unescapeUserinfo(user))
	password = unescapeUserinfo(pass)
	return domain, username, password, domain != "" && username != ""
}

func unescapeUserinfo(s string) string {
	if u, err := url.PathUnescape(s); err == nil {
		return u
	}
	return s
}

// saveAssetURLCredential records userinfo stripped from an asset URL. It never
// replaces an existing credential for the same domain and username.
func (s *Store) saveAssetURLCredential(ctx context.Context, tx *sql.Tx, taskID int64, rawURL string) error {
	domain, username, password, ok := assetURLCredential(rawURL)
	if !ok {
		return nil
	}
	stored, err := s.sealPassword(password, taskID, domain, username)
	if err != nil {
		return fmt.Errorf("encrypt credential: %w", err)
	}
	_, err = tx.ExecContext(ctx, `
		INSERT INTO task_credentials (task_id, domain, username, password, source)
		VALUES ($1, $2, $3, $4, 'asset_url')
		ON CONFLICT (task_id, domain, username) DO NOTHING`,
		taskID, domain, username, stored)
	return err
}
