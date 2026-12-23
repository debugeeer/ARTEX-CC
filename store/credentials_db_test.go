package store

import (
	"context"
	"strings"
	"testing"

	"github.com/DATA-DOG/go-sqlmock"
	"github.com/SREsAreHumanToo/ARTEX-CC/tools"
)

func TestSaveCredentialDB(t *testing.T) {
	t.Parallel()
	s, mock := newRegexpMockStore(t)
	ctx := context.Background()

	mock.ExpectQuery("INSERT INTO task_credentials").
		WithArgs(int64(1), "app.example.com", "admin", "secret123", "agent", "found in config").
		WillReturnRows(sqlmock.NewRows([]string{"id"}).AddRow(int64(5)))

	id, err := s.SaveCredential(ctx, 1, tools.CredentialInput{
		Domain:   "app.example.com",
		Username: "admin",
		Password: "secret123",
		Source:   "agent",
		Note:     "found in config",
	})
	if err != nil {
		t.Fatalf("SaveCredential: %v", err)
	}
	if id != 5 {
		t.Errorf("id = %d, want 5", id)
	}
}

func TestSaveCredentialDefaultSource(t *testing.T) {
	t.Parallel()
	s, mock := newRegexpMockStore(t)
	ctx := context.Background()

	mock.ExpectQuery("INSERT INTO task_credentials").
		WithArgs(int64(1), "app.example.com", "admin", "pass", "agent", "").
		WillReturnRows(sqlmock.NewRows([]string{"id"}).AddRow(int64(1)))

	_, err := s.SaveCredential(ctx, 1, tools.CredentialInput{
		Domain:   "app.example.com",
		Username: "admin",
		Password: "pass",
	})
	if err != nil {
		t.Fatalf("SaveCredential: %v", err)
	}
}

func TestSaveCredentialEmptyDomain(t *testing.T) {
	t.Parallel()
	s, _ := newRegexpMockStore(t)
	ctx := context.Background()

	_, err := s.SaveCredential(ctx, 1, tools.CredentialInput{
		Username: "admin",
		Password: "pass",
	})
	if err == nil {
		t.Fatal("expected error for empty domain")
	}
}

func TestSaveCredentialEmptyUsername(t *testing.T) {
	t.Parallel()
	s, _ := newRegexpMockStore(t)
	ctx := context.Background()

	_, err := s.SaveCredential(ctx, 1, tools.CredentialInput{
		Domain:   "app.example.com",
		Password: "pass",
	})
	if err == nil {
		t.Fatal("expected error for empty username")
	}
}

func TestSaveCredentialAgentNoPassword(t *testing.T) {
	t.Parallel()
	s, _ := newRegexpMockStore(t)
	ctx := context.Background()

	_, err := s.SaveCredential(ctx, 1, tools.CredentialInput{
		Domain:   "app.example.com",
		Username: "admin",
		Source:   "agent",
	})
	if err == nil {
		t.Fatal("expected error for agent without password")
	}
}

func TestSaveCredentialManualNoPassword(t *testing.T) {
	t.Parallel()
	s, mock := newRegexpMockStore(t)
	ctx := context.Background()

	mock.ExpectQuery("INSERT INTO task_credentials").
		WithArgs(int64(1), "app.example.com", "admin", "", "manual", "").
		WillReturnRows(sqlmock.NewRows([]string{"id"}).AddRow(int64(1)))

	_, err := s.SaveCredential(ctx, 1, tools.CredentialInput{
		Domain:   "app.example.com",
		Username: "admin",
		Source:   "manual",
	})
	if err != nil {
		t.Fatalf("SaveCredential: %v (manual source should allow empty password)", err)
	}
}

func TestSaveCredentialWithEncryptionKey(t *testing.T) {
	t.Parallel()
	s, mock := newRegexpMockStore(t)
	s.credentialKeys.Current = make([]byte, 32)
	ctx := context.Background()

	mock.ExpectQuery("INSERT INTO task_credentials").
		WithArgs(int64(1), "app.example.com", "admin", sqlmock.AnyArg(), "agent", "").
		WillReturnRows(sqlmock.NewRows([]string{"id"}).AddRow(int64(1)))

	_, err := s.SaveCredential(ctx, 1, tools.CredentialInput{
		Domain:   "app.example.com",
		Username: "admin",
		Password: "secret123",
		Source:   "agent",
	})
	if err != nil {
		t.Fatalf("SaveCredential with encryption: %v", err)
	}
}

func TestListCredentialsDB(t *testing.T) {
	t.Parallel()
	s, mock := newRegexpMockStore(t)
	ctx := context.Background()

	rows := sqlmock.NewRows([]string{"id", "domain", "username", "password", "source", "note"}).
		AddRow(int64(1), "app.example.com", "admin", "hunter2", "agent", "login form").
		AddRow(int64(2), "api.example.com", "svc", "token123", "manual", "")

	mock.ExpectQuery("SELECT .+ FROM task_credentials").
		WithArgs(int64(1)).
		WillReturnRows(rows)

	creds, err := s.ListCredentials(ctx, 1)
	if err != nil {
		t.Fatalf("ListCredentials: %v", err)
	}
	if len(creds) != 2 {
		t.Fatalf("got %d creds, want 2", len(creds))
	}
	if creds[0].Domain != "app.example.com" {
		t.Errorf("Domain = %q", creds[0].Domain)
	}
	if creds[0].Password != "hunter2" {
		t.Errorf("Password = %q, want %q", creds[0].Password, "hunter2")
	}
}

func TestListCredentialsWithDecryption(t *testing.T) {
	t.Parallel()
	s, mock := newRegexpMockStore(t)
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i)
	}
	s.credentialKeys.Current = key
	ctx := context.Background()

	rows := sqlmock.NewRows([]string{"id", "domain", "username", "password", "source", "note"}).
		AddRow(int64(1), "app.example.com", "admin", sealOldFormat(t, key, "decrypted_pass"), "agent", "")

	mock.ExpectQuery("SELECT .+ FROM task_credentials").
		WithArgs(int64(1)).
		WillReturnRows(rows)

	creds, err := s.ListCredentials(ctx, 1)
	if err != nil {
		t.Fatalf("ListCredentials: %v", err)
	}
	if len(creds) != 1 {
		t.Fatalf("got %d creds, want 1", len(creds))
	}
	if creds[0].Password != "decrypted_pass" {
		t.Errorf("Password = %q, want %q", creds[0].Password, "decrypted_pass")
	}
}

func TestCredentialPasswordsSkipsUnreadableRows(t *testing.T) {
	t.Parallel()
	s, mock := newRegexpMockStore(t)
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i)
	}
	s.credentialKeys.Current = key
	mock.ExpectQuery("SELECT domain, username, password FROM task_credentials").
		WithArgs(int64(1)).
		WillReturnRows(sqlmock.NewRows([]string{"domain", "username", "password"}).
			AddRow("a.example.com", "u", sealOldFormat(t, key, "decrypted_pass")).
			AddRow("b.example.com", "u", sealOldFormat(t, make([]byte, 32), "other_key_pass")).
			AddRow("c.example.com", "u", "plain_pass"))

	got, unreadable, err := s.CredentialPasswords(context.Background(), 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0] != "decrypted_pass" || got[1] != "plain_pass" || unreadable != 1 {
		t.Errorf("got %v, %d unreadable; want the two readable passwords and 1", got, unreadable)
	}
}

func TestCredentialPasswordsWithoutKey(t *testing.T) {
	t.Parallel()
	s, mock := newRegexpMockStore(t)
	mock.ExpectQuery("SELECT domain, username, password FROM task_credentials").
		WithArgs(int64(1)).
		WillReturnRows(sqlmock.NewRows([]string{"domain", "username", "password"}).
			AddRow("a.example.com", "u", "enc:"+strings.Repeat("ab", 40)).
			AddRow("b.example.com", "u", "plain_pass").
			AddRow("c.example.com", "u", "enc:Saved1!"))
	got, unreadable, err := s.CredentialPasswords(context.Background(), 1)
	if err != nil || len(got) != 2 || got[0] != "plain_pass" || got[1] != "enc:Saved1!" || unreadable != 1 {
		t.Errorf("got %v, %d, %v", got, unreadable, err)
	}
}

func TestSaveCredentialEscapesEncPrefixWithoutKey(t *testing.T) {
	t.Parallel()
	s, mock := newRegexpMockStore(t)
	mock.ExpectQuery("INSERT INTO task_credentials").
		WithArgs(int64(1), "app.example.com", "admin", "enc:plain:enc:Saved1!", "agent", "").
		WillReturnRows(sqlmock.NewRows([]string{"id"}).AddRow(int64(1)))
	if _, err := s.SaveCredential(context.Background(), 1, tools.CredentialInput{
		Domain: "app.example.com", Username: "admin", Password: "enc:Saved1!",
	}); err != nil {
		t.Fatalf("SaveCredential: %v", err)
	}
}

func TestListCredentialsReportsUnreadableRows(t *testing.T) {
	t.Parallel()
	key := make([]byte, 32)
	good := sealOldFormat(t, key, "decrypted_pass")
	bad := sealOldFormat(t, []byte(strings.Repeat("k", 32)), "other_key_pass")
	for _, tc := range []struct {
		name string
		key  []byte
		want []string
	}{
		{"key", key, []string{"decrypted_pass", "", "enc:Saved1!", "enc:Escaped1!"}},
		{"no key", nil, []string{"", "", "enc:Saved1!", "enc:Escaped1!"}},
	} {
		s, mock := newRegexpMockStore(t)
		s.credentialKeys.Current = tc.key
		rows := sqlmock.NewRows([]string{"id", "domain", "username", "password", "source", "note"})
		for i, stored := range []string{good, bad, "enc:Saved1!", "enc:plain:enc:Escaped1!"} {
			rows.AddRow(int64(i+1), "app.example.com", "admin", stored, "agent", "")
		}
		mock.ExpectQuery("SELECT .+ FROM task_credentials").WithArgs(int64(1)).WillReturnRows(rows)

		creds, err := s.ListCredentials(context.Background(), 1)
		if err != nil || len(creds) != len(tc.want) {
			t.Fatalf("%s: ListCredentials = %+v, %v, want every row", tc.name, creds, err)
		}
		for i, want := range tc.want {
			if creds[i].Password != want || (creds[i].PasswordError != "") != (want == "") {
				t.Errorf("%s: row %d = %+v, want password %q", tc.name, i+1, creds[i], want)
			}
		}
	}
}

func TestListCredentialsEmpty(t *testing.T) {
	t.Parallel()
	s, mock := newRegexpMockStore(t)
	ctx := context.Background()

	mock.ExpectQuery("SELECT .+ FROM task_credentials").
		WithArgs(int64(1)).
		WillReturnRows(sqlmock.NewRows([]string{"id", "domain", "username", "password", "source", "note"}))

	creds, err := s.ListCredentials(ctx, 1)
	if err != nil {
		t.Fatalf("ListCredentials: %v", err)
	}
	if creds != nil {
		t.Errorf("expected nil, got %d", len(creds))
	}
}
