package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/SREsAreHumanToo/ARTEX-CC/api"
	"github.com/SREsAreHumanToo/ARTEX-CC/store"
)

// fakeClaudeAccounts writes a claude stand-in that logs each call's
// arguments and environment, signs in by writing a marker into
// CLAUDE_CONFIG_DIR unless LOGIN_FAILS is set, and reports the marker as a
// login from auth status.
func fakeClaudeAccounts(t *testing.T) (bin, log string) {
	t.Helper()
	dir := t.TempDir()
	log = filepath.Join(dir, "log")
	bin = filepath.Join(dir, "claude")
	script := `#!/bin/sh
echo "ARGS $*" >> '` + log + `'
env | grep -E '^(CLAUDE_CONFIG_DIR|ANTHROPIC_CONFIG_DIR|HTTPS_PROXY|ANTHROPIC_API_KEY|CLAUDE_CODE_OAUTH_TOKEN)=' | sed 's/^/ENV /' >> '` + log + `'
case "$1 $2" in
"auth login")
  [ -n "$LOGIN_FAILS" ] && exit 3
  [ -z "$LOGIN_SILENT" ] && touch "$CLAUDE_CONFIG_DIR/.credentials.json"
  exit 0 ;;
"auth status")
  if [ -f "$CLAUDE_CONFIG_DIR/.credentials.json" ]; then
    echo '{"loggedIn":true,"authMethod":"claude.ai","email":"op@example.com","subscriptionType":"max"}'
  elif [ -n "$ANTHROPIC_API_KEY" ]; then
    echo '{"loggedIn":true,"authMethod":"api_key"}'
  else
    echo '{"loggedIn":false,"authMethod":"none"}'; exit 1
  fi ;;
"auth logout") rm -f "$CLAUDE_CONFIG_DIR/.credentials.json" ;;
esac
`
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return bin, log
}

func runAccountCmd(t *testing.T, env map[string]string, stdin string, args ...string) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := runClaudeAccount(args, func(k string) string { return env[k] }, strings.NewReader(stdin), &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func TestClaudeAccountAddLogin(t *testing.T) {
	bin, log := fakeClaudeAccounts(t)
	data := t.TempDir()
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:8788")
	t.Setenv("CLAUDE_CODE_OAUTH_TOKEN", "host-oauth")
	env := map[string]string{"ARTEX_CLAUDE_BIN": bin}

	code, out, errOut := runAccountCmd(t, env, "", "add", "Work Max", "--console", "--email", "op@example.com", "--data", data)
	if code != 0 {
		t.Fatalf("add = %d\n%s%s", code, out, errOut)
	}
	if !strings.Contains(out, "Added Claude account work-max") || !strings.Contains(out, "op@example.com") {
		t.Errorf("output = %q", out)
	}
	logged, _ := os.ReadFile(log)
	accounts := api.NewClaudeAccounts(data, store.CredentialKeys{})
	for _, want := range []string{"ARGS auth login --console --email op@example.com", "ENV CLAUDE_CONFIG_DIR=" + accounts.Dir("work-max")} {
		if !strings.Contains(string(logged), want) {
			t.Errorf("log lacks %q:\n%s", want, logged)
		}
	}
	if strings.Contains(string(logged), "HTTPS_PROXY") || strings.Contains(string(logged), "host-oauth") {
		t.Errorf("login saw the proxy or host credentials:\n%s", logged)
	}
	a, err := accounts.Get("work-max")
	if err != nil || !a.LoggedIn || a.Email != "op@example.com" {
		t.Errorf("account = %+v, %v", a, err)
	}

	code, out, _ = runAccountCmd(t, env, "", "list", "--data", data)
	if code != 0 || !strings.Contains(out, "work-max") || !strings.Contains(out, "logged in") {
		t.Errorf("list = %d %q", code, out)
	}
	code, out, _ = runAccountCmd(t, env, "", "status", "work-max", "--data", data)
	if code != 0 || !strings.Contains(out, "claude.ai") {
		t.Errorf("status = %d %q", code, out)
	}
	if code, _, _ := runAccountCmd(t, env, "", "status", "nope", "--data", data); code != 1 {
		t.Errorf("status of a missing account = %d", code)
	}

	code, out, errOut = runAccountCmd(t, env, "", "remove", "work-max", "--data", data)
	if code != 0 || !strings.Contains(out, "Removed Claude account work-max") {
		t.Fatalf("remove = %d %s", code, errOut)
	}
	if logged, _ := os.ReadFile(log); !strings.Contains(string(logged), "ARGS auth logout") {
		t.Errorf("remove did not sign out:\n%s", logged)
	}
	if _, err := accounts.Get("work-max"); err == nil {
		t.Error("account still there after remove")
	}
}

func TestClaudeAccountAddLoginFails(t *testing.T) {
	bin, _ := fakeClaudeAccounts(t)
	data := t.TempDir()
	for _, tc := range []struct{ name, env string }{{"login exits", "LOGIN_FAILS"}, {"no login recorded", "LOGIN_SILENT"}} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(tc.env, "1")
			code, _, errOut := runAccountCmd(t, map[string]string{"ARTEX_CLAUDE_BIN": bin}, "", "add", "work", "--data", data)
			if code != 1 || !strings.Contains(errOut, "removed") {
				t.Errorf("add = %d %q", code, errOut)
			}
			if list, _ := api.NewClaudeAccounts(data, store.CredentialKeys{}).List(); len(list) != 0 {
				t.Errorf("accounts left behind: %+v", list)
			}
		})
	}
}

func TestClaudeAccountAddAPIKey(t *testing.T) {
	bin, _ := fakeClaudeAccounts(t)
	data := t.TempDir()
	key := "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
	env := map[string]string{"ARTEX_CLAUDE_BIN": bin, "ARTEX_CREDENTIAL_KEY": key}
	code, out, errOut := runAccountCmd(t, env, "sk-ant-api03-cli\n", "add", "console", "--api-key", "--data", data)
	if code != 0 || strings.Contains(out+errOut, "sk-ant") || strings.Contains(errOut, "plaintext") {
		t.Fatalf("add = %d %q %q", code, out, errOut)
	}
	a, err := api.NewClaudeAccounts(data, store.CredentialKeys{}).Get("console")
	if err != nil || a.Kind != api.ClaudeAccountAPIKey || !a.KeyEncrypted || !a.LoggedIn {
		t.Errorf("account = %+v, %v", a, err)
	}

	delete(env, "ARTEX_CREDENTIAL_KEY")
	code, _, errOut = runAccountCmd(t, env, "sk-ant-api03-cli", "add", "plain", "--api-key", "--data", data)
	if code != 0 || !strings.Contains(errOut, "plaintext") {
		t.Errorf("add without a key = %d %q", code, errOut)
	}
	if code, _, _ := runAccountCmd(t, env, "  ", "add", "empty", "--api-key", "--data", data); code != 1 {
		t.Errorf("empty key = %d", code)
	}
	if _, err := api.NewClaudeAccounts(data, store.CredentialKeys{}).Get("empty"); err == nil {
		t.Error("account with an empty key left behind")
	}
	if code, _, _ := runAccountCmd(t, env, "k", "add", "x", "--api-key", "--console", "--data", data); code != 2 {
		t.Errorf("--api-key with --console = %d", code)
	}
	if code, _, _ := runAccountCmd(t, map[string]string{"ARTEX_CREDENTIAL_KEY": "zz"}, "k", "add", "x", "--api-key", "--data", data); code != 1 {
		t.Errorf("bad credential key = %d", code)
	}
}

func TestClaudeAccountRemoveRefusesDefault(t *testing.T) {
	bin, _ := fakeClaudeAccounts(t)
	data := t.TempDir()
	accounts := api.NewClaudeAccounts(data, store.CredentialKeys{})
	if _, err := accounts.Create("work", api.ClaudeAccountLogin); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(data, "settings"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(data, "settings", "llm.json"), []byte(`{"backend":"claude","default_account":"work"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, errOut := runAccountCmd(t, map[string]string{"ARTEX_CLAUDE_BIN": bin}, "", "remove", "work", "--data", data)
	if code != 1 || !strings.Contains(errOut, "default account") {
		t.Errorf("remove = %d %q", code, errOut)
	}
	if _, err := accounts.Get("work"); err != nil {
		t.Errorf("account removed: %v", err)
	}
}

func TestClaudeAccountUsage(t *testing.T) {
	if code, _, _ := runAccountCmd(t, nil, ""); code != 1 {
		t.Errorf("no command = %d", code)
	}
	if code, _, _ := runAccountCmd(t, nil, "", "bogus"); code != 1 {
		t.Errorf("unknown command = %d", code)
	}
	if code, _, _ := runAccountCmd(t, nil, "", "add", "--data", t.TempDir()); code != 2 {
		t.Errorf("add without a label = %d", code)
	}
	if code, _, _ := runAccountCmd(t, nil, "", "list", "--data", filepath.Join(t.TempDir(), "missing")); code != 1 {
		t.Errorf("list of a missing data dir = %d", code)
	}
}
