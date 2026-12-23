package store

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/SREsAreHumanToo/ARTEX-CC/tools"
)

func TestCredentialCiphertextIsBoundToItsRowDB(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := &Store{DB: testDB(t).DB, credentialKeys: CredentialKeys{Current: testKey(1)}}
	host := fmt.Sprintf("bound-%d.example.com", os.Getpid())
	bundle := &tools.EngagementExport{Version: 1, Goal: "bound", Credentials: []map[string]any{
		{"domain": strings.ToUpper(host) + ".", "username": " imported ", "password": "Imp0rted!", "source": "agent"},
	}}
	taskID, _, err := s.ImportEngagementData(ctx, bundle)
	if err != nil {
		t.Fatal(err)
	}
	other, _, err := s.ImportEngagementData(ctx, bundle)
	if err != nil {
		t.Fatal(err)
	}
	save := func(username, password string) {
		t.Helper()
		if _, err := s.SaveCredential(ctx, taskID, tools.CredentialInput{Domain: strings.ToUpper(host), Username: username, Password: password}); err != nil {
			t.Fatal(err)
		}
	}
	save("admin", "first")
	save("admin", "Adm1n-pass!")
	save("guest", "Gu3st-pass!")
	want := map[string]string{" imported ": "Imp0rted!", "admin": "Adm1n-pass!", "guest": "Gu3st-pass!"}
	for user, password := range want {
		if c := credentialsByUser(t, s, taskID)[user]; c.Password != password {
			t.Fatalf("%s = %+v, want %q", user, c, password)
		}
	}
	var unbound int
	if err := s.QueryRowContext(ctx, `SELECT count(*) FROM task_credentials WHERE task_id = $1 AND password NOT LIKE 'enc:v2:%'`, taskID).Scan(&unbound); err != nil || unbound != 0 {
		t.Fatalf("%d passwords not in the new format, %v", unbound, err)
	}

	apiKey, err := s.credentialKeys.Seal("sk-ant-api03-other", ClaudeAPIKeyPlace("console"))
	if err != nil {
		t.Fatal(err)
	}
	const copyTo = `UPDATE task_credentials SET password = (SELECT password FROM task_credentials WHERE task_id = $1 AND username = 'admin') WHERE task_id = $2 AND username = $3`
	for name, change := range map[string]struct {
		query    string
		args     []any
		taskID   int64
		username string
	}{
		"another row":        {copyTo, []any{taskID, taskID, "guest"}, taskID, "guest"},
		"another engagement": {copyTo, []any{taskID, other, " imported "}, other, " imported "},
		"API key":            {`UPDATE task_credentials SET password = $1 WHERE task_id = $2 AND username = 'guest'`, []any{apiKey, taskID}, taskID, "guest"},
		"domain changed":     {`UPDATE task_credentials SET domain = 'evil.example.com' WHERE task_id = $1 AND username = ' imported '`, []any{taskID}, taskID, " imported "},
	} {
		if _, err := s.ExecContext(ctx, change.query, change.args...); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if c := credentialsByUser(t, s, change.taskID)[change.username]; c.Password != "" || c.PasswordError == "" {
			t.Errorf("%s: read back as %+v, want a password_error", name, c)
		}
	}
	if err := s.DeleteEngagement(ctx, taskID); err != nil {
		t.Fatal(err)
	}
	var left int
	if err := s.QueryRowContext(ctx, `SELECT count(*) FROM task_credentials WHERE task_id = $1`, taskID).Scan(&left); err != nil || left != 0 {
		t.Errorf("%d credentials left after deleting the engagement, %v", left, err)
	}
}

func TestReadingOldCredentialsLeavesThemAsTheyAreDB(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := &Store{DB: testDB(t).DB, credentialKeys: CredentialKeys{Current: testKey(1)}}
	taskID, _ := testEngagement(t, s, "old-format")
	const host = "old.example.com"
	old := sealOldFormat(t, testKey(1), "0ld-pass!")
	if _, err := s.ExecContext(ctx, `INSERT INTO task_credentials (task_id, domain, username, password) VALUES ($1, $2, 'admin', $3)`, taskID, host, old); err != nil {
		t.Fatal(err)
	}
	stored := func() (p string) {
		t.Helper()
		if err := s.QueryRowContext(ctx, `SELECT password FROM task_credentials WHERE task_id = $1`, taskID).Scan(&p); err != nil {
			t.Fatal(err)
		}
		return p
	}
	if c := credentialsByUser(t, s, taskID)["admin"]; c.Password != "0ld-pass!" {
		t.Fatalf("old value reads as %+v", c)
	}
	if passwords, _, err := s.CredentialPasswords(ctx, taskID); err != nil || len(passwords) != 1 {
		t.Fatalf("CredentialPasswords = %q, %v", passwords, err)
	}
	if _, err := s.ExportEngagementData(ctx, taskID); err != nil {
		t.Fatal(err)
	}
	if got := stored(); got != old {
		t.Fatalf("a read rewrote the value to %q", got)
	}
	if _, err := s.SaveCredential(ctx, taskID, tools.CredentialInput{Domain: host, Username: "admin", Password: "0ld-pass!"}); err != nil {
		t.Fatal(err)
	}
	if got := stored(); !strings.HasPrefix(got, "enc:v2:") {
		t.Errorf("an update stored %q", got)
	}
}
