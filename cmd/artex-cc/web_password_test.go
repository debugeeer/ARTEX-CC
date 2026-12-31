package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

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
