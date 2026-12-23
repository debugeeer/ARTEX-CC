package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

// RekeyResult counts stored secrets by how a rekey found them.
type RekeyResult struct {
	Current     int
	PreviousKey int
	OldFormat   int
	Plaintext   int
	// Problems describes each secret left as it is, without its value.
	Problems []string
}

func (r *RekeyResult) Count(state SecretState) {
	switch state {
	case SecretCurrent:
		r.Current++
	case SecretPreviousKey:
		r.PreviousKey++
	case SecretOldFormat:
		r.OldFormat++
	case SecretPlaintext:
		r.Plaintext++
	}
}

// ErrCopiedSecret is why a rekey leaves a secret CopiedSecrets returns.
var ErrCopiedSecret = errors.New("the same encrypted value is stored in another place too, so one of them is a copy: get rid of the copy first, then run the command again")

// ErrRekeyRunning is returned by LockRekey while another rekey holds the lock.
var ErrRekeyRunning = errors.New("another credentials rekey is running on this database: wait for it to finish")

const rekeyLockKey int64 = 7337741002

// LockRekey keeps a second rekey from starting until release is called or this
// process ends.
func (s *Store) LockRekey(ctx context.Context) (release func(), err error) {
	conn, err := s.Conn(ctx)
	if err != nil {
		return nil, err
	}
	var locked bool
	if err := conn.QueryRowContext(ctx, `SELECT pg_try_advisory_lock($1)`, rekeyLockKey).Scan(&locked); err != nil {
		conn.Close()
		return nil, err
	}
	if !locked {
		conn.Close()
		return nil, ErrRekeyRunning
	}
	return func() {
		_, _ = conn.ExecContext(context.Background(), `SELECT pg_advisory_unlock($1)`, rekeyLockKey)
		conn.Close()
	}, nil
}

// CopiedSecrets returns the values in the format used through 0.14.2 that are
// stored in more than one place, counting apiKeys, the stored API keys of the
// Claude accounts. Each encryption has its own random nonce, so equal values
// are copies, and re-encrypting one would bind another place's secret to it.
// The same domain and username in two engagements is one place: importing an
// exported engagement could copy the value through 0.14.2.
func (s *Store) CopiedSecrets(ctx context.Context, apiKeys []string) (map[string]bool, error) {
	places := map[string]int{}
	for _, k := range apiKeys {
		if oldSealedPassword.MatchString(k) {
			places[k]++
		}
	}
	rows, err := s.QueryContext(ctx, `
		SELECT password, count(DISTINCT (domain, username)) FROM task_credentials
		WHERE password ~ '^enc:[0-9a-f]{58,}$' GROUP BY password`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var stored string
		var n int
		if err := rows.Scan(&stored, &n); err != nil {
			return nil, err
		}
		places[stored] += n
	}
	copied := map[string]bool{}
	for stored, n := range places {
		if n > 1 {
			copied[stored] = true
		}
	}
	return copied, rows.Err()
}

// RekeyCredentials encrypts every stored password with the current key, one
// row and transaction at a time, so it can be interrupted, run again and run
// next to serve. It leaves a password it cannot decrypt, or one in copied, as
// it is and reports it in Problems. A dry run only reads.
func (s *Store) RekeyCredentials(ctx context.Context, copied map[string]bool, dryRun bool) (RekeyResult, error) {
	var res RekeyResult
	if !dryRun {
		// It renames domains, which a password is bound to.
		if err := s.BackfillCredentialDomains(ctx); err != nil {
			return res, err
		}
	}
	var id int64
	for {
		var err error
		id, err = s.rekeyNextCredential(ctx, id, copied, dryRun, &res)
		if errors.Is(err, sql.ErrNoRows) {
			return res, nil
		}
		if err != nil {
			return res, err
		}
	}
}

func (s *Store) rekeyNextCredential(ctx context.Context, after int64, copied map[string]bool, dryRun bool, res *RekeyResult) (int64, error) {
	tx, err := s.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback() //nolint:errcheck
	query := `SELECT id, task_id, domain, username, password FROM task_credentials
		WHERE id > $1 AND password <> '' ORDER BY id LIMIT 1`
	if !dryRun {
		query += ` FOR UPDATE`
	}
	var id, taskID int64
	var domain, username, stored string
	if err := tx.QueryRowContext(ctx, query, after).Scan(&id, &taskID, &domain, &username, &stored); err != nil {
		return 0, err
	}
	password, state, err := s.openPassword(stored, taskID, domain, username)
	if err == nil && copied[stored] {
		err = ErrCopiedSecret
	}
	if err != nil {
		res.Problems = append(res.Problems, fmt.Sprintf("credential %d (engagement %d, %q at %q): %v", id, taskID, username, domain, err))
		return id, nil
	}
	if state != SecretCurrent && !dryRun {
		sealed, err := s.sealPassword(password, taskID, domain, username)
		if err != nil {
			return 0, err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE task_credentials SET password = $1 WHERE id = $2`, sealed, id); err != nil {
			return 0, err
		}
		if err := tx.Commit(); err != nil {
			return 0, err
		}
	}
	res.Count(state)
	return id, nil
}
