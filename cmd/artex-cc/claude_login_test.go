package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/SREsAreHumanToo/ARTEX-CC/api"
	"github.com/SREsAreHumanToo/ARTEX-CC/store"
)

func TestClaudeLoginOption(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("sign-in from the web UI is unavailable on Windows")
	}
	for _, tc := range []struct {
		env    map[string]string
		mode   string
		reason string
	}{
		{map[string]string{}, api.ClaudeLoginLocal, ""},
		{map[string]string{"ARTEX_CONTAINER": "1"}, api.ClaudeLoginUnavailable, api.ClaudeLoginInContainer},
		{map[string]string{"ARTEX_CONTAINER": "1", "ARTEX_CLAUDE_LOGIN_URL": "http://127.0.0.1:1"}, api.ClaudeLoginSidecar, ""},
	} {
		dir := t.TempDir()
		opt, stop, err := claudeLoginOption(dir, "", api.NewClaudeAccounts(dir, store.CredentialKeys{}), func(k string) string { return tc.env[k] })
		if err != nil {
			t.Fatalf("%v: %v", tc.env, err)
		}
		a := api.New(nil, nil, 1, 1, api.WithDataDir(dir), opt)
		rec := httptest.NewRecorder()
		a.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/claude/login", nil))
		stop()
		var info struct {
			Mode   string `json:"mode"`
			Reason string `json:"reason"`
		}
		json.Unmarshal(rec.Body.Bytes(), &info) //nolint:errcheck
		if info.Mode != tc.mode || info.Reason != tc.reason {
			t.Errorf("%v: %d %s", tc.env, rec.Code, rec.Body)
		}
		_, err = os.Stat(filepath.Join(dir, api.ClaudeLoginTokenFile))
		if (tc.mode == api.ClaudeLoginSidecar) != (err == nil) {
			t.Errorf("%v: token file: %v", tc.env, err)
		}
	}
	if _, _, err := claudeLoginOption(t.TempDir(), "", nil, func(k string) string {
		return map[string]string{"ARTEX_CLAUDE_LOGIN_URL": "claude-login:9411"}[k]
	}); err == nil {
		t.Error("a URL without a scheme was accepted")
	}
}
