package main

import (
	"bytes"
	"context"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/SREsAreHumanToo/ARTEX-CC/api"
	"github.com/SREsAreHumanToo/ARTEX-CC/store"
	"github.com/SREsAreHumanToo/ARTEX-CC/tools"
)

func runCredentialsCmd(t *testing.T, env map[string]string, args ...string) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := runCredentials(args, func(k string) string { return env[k] }, &stdout, &stderr)
	for _, name := range []string{"ARTEX_CREDENTIAL_KEY", "ARTEX_CREDENTIAL_KEY_PREVIOUS"} {
		if v := env[name]; v != "" && strings.Contains(stdout.String()+stderr.String(), v) {
			t.Errorf("%v shows %s", args, name)
		}
	}
	return code, stdout.String(), stderr.String()
}

func TestCredentialsRekeyRefuses(t *testing.T) {
	key, other := strings.Repeat("01", 32), strings.Repeat("02", 32)
	for name, tc := range map[string]struct {
		env    map[string]string
		args   []string
		code   int
		errHas string
	}{
		"no command":       {nil, nil, 1, "usage"},
		"unknown command":  {nil, []string{"rotate"}, 1, "unknown credentials command"},
		"extra argument":   {nil, []string{"rekey", "x"}, 2, "unexpected argument"},
		"no key":           {nil, []string{"rekey"}, 1, "ARTEX_CREDENTIAL_KEY is not set"},
		"only the old key": {map[string]string{"ARTEX_CREDENTIAL_KEY_PREVIOUS": key}, []string{"rekey"}, 1, "ARTEX_CREDENTIAL_KEY is not"},
		"same key twice":   {map[string]string{"ARTEX_CREDENTIAL_KEY": key, "ARTEX_CREDENTIAL_KEY_PREVIOUS": key}, []string{"rekey"}, 1, "same key"},
		"bad previous key": {map[string]string{"ARTEX_CREDENTIAL_KEY": key, "ARTEX_CREDENTIAL_KEY_PREVIOUS": "zz"}, []string{"rekey"}, 1, "ARTEX_CREDENTIAL_KEY_PREVIOUS: not valid hex"},
		"no data dir":      {map[string]string{"ARTEX_CREDENTIAL_KEY": key}, []string{"rekey", "--data", "/nonexistent-artex/x"}, 1, "data directory"},
		"no database":      {map[string]string{"ARTEX_CREDENTIAL_KEY": key, "ARTEX_CREDENTIAL_KEY_PREVIOUS": other}, []string{"rekey"}, 1, "ARTEX_PG is required"},
	} {
		if code, _, errOut := runCredentialsCmd(t, tc.env, tc.args...); code != tc.code || !strings.Contains(errOut, tc.errHas) {
			t.Errorf("%s: %d %q, want %d and %q", name, code, errOut, tc.code, tc.errHas)
		}
	}
}

func TestCredentialsRekey(t *testing.T) {
	adminDSN := os.Getenv("ARTEX_TEST_PG")
	if adminDSN == "" {
		t.Skip("ARTEX_TEST_PG not set")
	}
	ctx := context.Background()
	admin, err := store.Open(ctx, adminDSN)
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(adminDSN)
	if err != nil {
		t.Fatal(err)
	}
	name := fmt.Sprintf("artex_rekey_cli_%d", time.Now().UnixNano())
	u.Path = "/" + name
	s, err := store.Open(ctx, u.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		s.Close()
		_, _ = admin.ExecContext(ctx, `DROP DATABASE IF EXISTS `+name+` WITH (FORCE)`)
		admin.Close()
	})

	data := t.TempDir()
	oldKey, newKey := strings.Repeat("01", 32), strings.Repeat("02", 32)
	keys := func(current, previous string) store.CredentialKeys {
		k, err := store.LoadCredentialKeys(func(name string) string {
			return map[string]string{"ARTEX_CREDENTIAL_KEY": current, "ARTEX_CREDENTIAL_KEY_PREVIOUS": previous}[name]
		})
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	taskID, _, err := s.CreateEngagement(ctx, "rekey", "")
	if err != nil {
		t.Fatal(err)
	}
	save := func(k store.CredentialKeys, username string) {
		t.Helper()
		s.SetCredentialKeys(k)
		if _, err := s.SaveCredential(ctx, taskID, tools.CredentialInput{Domain: "a.example.com", Username: username, Password: "pw-of-" + username}); err != nil {
			t.Fatal(err)
		}
	}
	save(store.CredentialKeys{}, "plain")
	save(keys(oldKey, ""), "old")
	accounts := api.NewClaudeAccounts(data, keys(oldKey, ""))
	acct, err := accounts.Create("ci", api.ClaudeAccountAPIKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := accounts.SetAPIKey(acct.ID, "sk-ant-ci"); err != nil {
		t.Fatal(err)
	}

	env := map[string]string{"ARTEX_PG": u.String(), "ARTEX_CREDENTIAL_KEY": newKey, "ARTEX_CREDENTIAL_KEY_PREVIOUS": oldKey}
	run := func(wantCode int, want []string, args ...string) {
		t.Helper()
		code, out, errOut := runCredentialsCmd(t, env, append([]string{"rekey", "--data", data}, args...)...)
		if code != wantCode {
			t.Errorf("rekey %v = %d\n%s%s", args, code, out, errOut)
		}
		squeezed := strings.Join(strings.Fields(out+errOut), " ")
		for _, w := range want {
			if !strings.Contains(squeezed, w) {
				t.Errorf("rekey %v lacks %q:\n%s%s", args, w, out, errOut)
			}
		}
		if strings.Contains(out+errOut, "pw-of-") || strings.Contains(out+errOut, "sk-ant") {
			t.Errorf("rekey shows a secret:\n%s%s", out, errOut)
		}
	}
	run(0, []string{"ARTEX_CREDENTIAL_KEY_PREVIOUS 1 1", "plaintext 1 0", "nothing was changed. 3 to re-encrypt"}, "--dry-run")

	release, err := s.LockRekey(ctx)
	if err != nil {
		t.Fatal(err)
	}
	run(1, []string{"another credentials rekey is running"})
	run(0, []string{"3 to re-encrypt"}, "--dry-run")
	release()

	delete(env, "ARTEX_CREDENTIAL_KEY_PREVIOUS")
	run(1, []string{"cannot be re-encrypted 1 1", `"old" at "a.example.com"): it is encrypted with another key`, "API key of Claude account ci: it is encrypted with another key", "2 left unchanged"})

	env["ARTEX_CREDENTIAL_KEY_PREVIOUS"] = oldKey
	done := "Nothing in this database or in " + accounts.Dir("") + " needs ARTEX_CREDENTIAL_KEY_PREVIOUS now. Any other data directory"
	other := t.TempDir()
	for _, args := range [][]string{{"--dry-run"}, nil, {"--dry-run"}} {
		code, out, errOut := runCredentialsCmd(t, env, append([]string{"rekey", "--data", other}, args...)...)
		if code != 0 || !strings.Contains(out, "no API keys were checked") || strings.Contains(out, "Nothing in this database") || strings.Contains(out, "look swapped") {
			t.Errorf("another directory, %v: %d\n%s%s", args, code, out, errOut)
		}
		if rekeyed := !strings.Contains(out, "1 to re-encrypt"); rekeyed != strings.Contains(out, "but API keys may") {
			t.Errorf("another directory, %v: does not say API keys may need the old key\n%s", args, out)
		}
	}
	if _, out, _ := runCredentialsCmd(t, env, "rekey", "--data", data, "--dry-run"); strings.Contains(out, "swapped") {
		t.Errorf("a rotation under way mentions swapped keys:\n%s", out)
	}
	run(0, []string{"Re-encrypted 1.", done})
	if _, out, _ := runCredentialsCmd(t, env, "rekey", "--data", data); strings.Contains(out, "look swapped") || !strings.Contains(out, "if the first run with these keys said so too") {
		t.Errorf("a finished rotation, which swapped keys look like:\n%s", out)
	}
	run(0, []string{"encrypted with ARTEX_CREDENTIAL_KEY 2 1", "0 to re-encrypt", done}, "--dry-run")

	s.SetCredentialKeys(keys(newKey, ""))
	creds, err := s.ListCredentials(ctx, taskID)
	if err != nil || len(creds) != 2 {
		t.Fatalf("credentials = %+v, %v", creds, err)
	}
	for _, c := range creds {
		if c.Password != "pw-of-"+c.Username {
			t.Errorf("%+v does not read with the new key alone", c)
		}
	}
	if envs, err := api.NewClaudeAccounts(data, keys(newKey, "")).Environ(nil, "ci"); err != nil || !strings.Contains(strings.Join(envs, "\n"), "ANTHROPIC_API_KEY=sk-ant-ci") {
		t.Errorf("API key does not read with the new key alone: %v, %v", envs, err)
	}

	sealed, err := os.ReadFile(filepath.Join(accounts.Dir("ci"), "artex-api-key"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.ExecContext(ctx, `UPDATE task_credentials SET password = $1 WHERE username = 'old'`, string(sealed)); err != nil {
		t.Fatal(err)
	}
	run(1, []string{"it was encrypted for another place", "1 left unchanged"})

	const writtenBy0142 = "enc:1be7cb318aa64ac0ae0d2d496e81f04232a1600b6f19bbd27352e86534679f9c4d4ace0c523506c472790f96c898"
	if _, err := s.ExecContext(ctx, `DELETE FROM task_credentials WHERE username <> 'old'`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ExecContext(ctx, `UPDATE task_credentials SET password = $1`, writtenBy0142); err != nil {
		t.Fatal(err)
	}
	swapped := map[string]string{"ARTEX_PG": u.String(), "ARTEX_CREDENTIAL_KEY_PREVIOUS": newKey,
		"ARTEX_CREDENTIAL_KEY": "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"}
	if code, out, _ := runCredentialsCmd(t, swapped, "rekey", "--data", other); code != 0 || !strings.Contains(out, "look swapped") || strings.Contains(out, "ARTEX_CREDENTIAL_KEY_PREVIOUS now") {
		t.Errorf("swapped keys: %d\n%s", code, out)
	}
}
