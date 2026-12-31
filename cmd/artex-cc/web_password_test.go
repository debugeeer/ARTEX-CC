package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"

	"github.com/SREsAreHumanToo/ARTEX-CC/api"
)

func TestRunWebPassword(t *testing.T) {
	run := func(env, stdin string, args ...string) (int, string, string) {
		var stdout, stderr bytes.Buffer
		code := runWebPassword(args, func(string) string { return env }, strings.NewReader(stdin), &stdout, &stderr)
		return code, stdout.String(), stderr.String()
	}
	dir := t.TempDir()
	if code, _, _ := run("", "battery staple\n", "--data", dir); code != 1 {
		t.Errorf("a directory serve never used: exit %d", code)
	}
	if err := os.WriteFile(filepath.Join(dir, ".artex.json"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		env, stdin string
		args       []string
		code       int
	}{
		"empty":           {code: 1},
		"short":           {stdin: "s3cret!", code: 1},
		"as an argument":  {stdin: "battery staple", args: []string{"s3cret!-one"}, code: 2},
		"as a flag":       {stdin: "battery staple", args: []string{"--password=s3cret!-one"}, code: 2},
		"file is in use":  {env: "/run/secrets/x", stdin: "battery staple", code: 1},
		"half of a hash":  {stdin: "$2a$10$abcdefgh", code: 1},
		"hash and a file": {env: "/run/secrets/x", args: []string{"--hash"}, code: 1},
	} {
		code, stdout, stderr := run(c.env, c.stdin, append([]string{"--data", dir}, c.args...)...)
		if code != c.code || stderr == "" || stdout != "" {
			t.Errorf("%s: exit %d, stdout %q, stderr %q", name, code, stdout, stderr)
		}
		if strings.Contains(stdout+stderr, "s3cret") {
			t.Errorf("%s: the output holds the password: %q", name, stderr)
		}
		if set, _ := api.LoginState(dir); set {
			t.Fatalf("%s: a password was set", name)
		}
	}
	code, stdout, stderr := run("/run/secrets/x", "battery staple\n", "--hash")
	if code != 0 || bcrypt.CompareHashAndPassword([]byte(strings.TrimSpace(stdout)), []byte("battery staple")) != nil {
		t.Errorf("--hash: exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
	code, stdout, stderr = run("", "battery staple\n", "--data", dir)
	if code != 0 || strings.Contains(stdout+stderr, "battery") {
		t.Errorf("exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
	if set, _ := api.LoginState(dir); !set {
		t.Error("no password was set")
	}
}

func TestServeRefusesABadPasswordFile(t *testing.T) {
	if args := os.Getenv("ARTEX_TEST_SERVE_ARGS"); args != "" {
		cmdServe(strings.Fields(args))
		os.Exit(0)
	}
	dir := t.TempDir()
	write := func(name, content string, mode os.FileMode) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(content), mode); err != nil {
			t.Fatal(err)
		}
		return path
	}
	for name, path := range map[string]string{
		"missing":        filepath.Join(dir, "missing"),
		"blank name":     " ",
		"directory":      dir,
		"empty":          write("empty", "", 0o600),
		"short":          write("short", "s3cret!", 0o600),
		"truncated hash": write("hash", "$2b$12$s3crets3crets3cret", 0o600),
		"world-readable": write("world", "s3cret!-one", 0o644),
	} {
		for _, mode := range []string{"--web", "--web --listen :0", "--stdio"} {
			data := filepath.Join(t.TempDir(), "data")
			cmd := exec.Command(os.Args[0], "-test.run=^TestServeRefusesABadPasswordFile$")
			cmd.Env = append(os.Environ(),
				"ARTEX_TEST_SERVE_ARGS="+mode+" --pg postgres://127.0.0.1:1/none --data "+data,
				"ARTEX_WEB_PASSWORD_FILE="+path)
			out, err := cmd.CombinedOutput()
			if exit, ok := err.(*exec.ExitError); !ok || exit.ExitCode() != 1 {
				t.Errorf("%s, serve %s: %v, want status 1: %s", name, mode, err, out)
			}
			if s := string(out); !strings.Contains(s, "error: ARTEX_WEB_PASSWORD_FILE: ") || strings.Contains(s, "s3cret") || strings.Contains(s, "etup token") {
				t.Errorf("%s, serve %s: output %q", name, mode, s)
			}
			if _, err := os.Stat(data); !os.IsNotExist(err) {
				t.Errorf("%s, serve %s touched the data directory: %v", name, mode, err)
			}
		}
	}
}
