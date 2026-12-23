package tools

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

func setExecConfigDir(t *testing.T, dir string) {
	t.Helper()
	orig := execConfigDir
	execConfigDir = dir
	t.Cleanup(func() { execConfigDir = orig })
}

func TestExecEnv(t *testing.T) {
	in := []string{"PATH=/usr/bin", "ARTEX_PG=postgres://u:p@db/x", "ANTHROPIC_API_KEY=s", "CLAUDE_CODE_OAUTH_TOKEN=o", "MY_SECRET=x", "HOME=/root", "LANG=C", "NMAP_PRIVILEGED=1", "LC_FOO=x",
		"OTEL_RESOURCE_ATTRIBUTES=artex.task_id=1", "OTEL_EXPORTER_OTLP_HEADERS=s", "TRACEPARENT=00-1-1-01"}
	want := []string{"PATH=/usr/bin", "LANG=C", "NMAP_PRIVILEGED=1", "HTTP_PROXY=http://127.0.0.1:8788", "PYTHONPYCACHEPREFIX=" + PythonPycachePrefix, "PYTHONDONTWRITEBYTECODE=1", "PYTHONSAFEPATH=1", "PYTHONNOUSERSITE=1"}
	if got := ExecEnv(in, []string{"HTTP_PROXY=http://127.0.0.1:8788"}); !slices.Equal(got, want) {
		t.Errorf("ExecEnv = %v", got)
	}
}

// workspaceEnv is the environment of a command whose HOME is a workspace.
func workspaceEnv(environ, extra []string) []string {
	return append(ExecEnv(environ, extra), WorkspaceHomeEnv()...)
}

func TestExecEnvRCFiles(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "exec-config")
	setExecConfigDir(t, dir)
	in := []string{"PATH=/usr/bin", "CURL_HOME=/evil", "WGETRC=/evil/wgetrc", "XDG_CONFIG_HOME=/evil", "GIT_CONFIG_GLOBAL=/evil/gitconfig",
		"GIT_CONFIG_NOSYSTEM=0", "NPM_CONFIG_USERCONFIG=/evil/npmrc", "npm_config_userconfig=/evil/npmrc", "PIP_CONFIG_FILE=/evil/pip.conf"}
	base := []string{"PATH=/usr/bin", "PYTHONPYCACHEPREFIX=" + PythonPycachePrefix, "PYTHONDONTWRITEBYTECODE=1", "PYTHONSAFEPATH=1", "PYTHONNOUSERSITE=1"}
	fixed := []string{"GIT_CONFIG_COUNT=3", "GIT_CONFIG_KEY_0=core.fsmonitor", "GIT_CONFIG_VALUE_0=false",
		"GIT_CONFIG_KEY_1=core.hooksPath", "GIT_CONFIG_VALUE_1=" + dir + "/no-hooks",
		"GIT_CONFIG_KEY_2=core.sshCommand", "GIT_CONFIG_VALUE_2=ssh", "UV_NO_CONFIG=1", "GEMRC=/dev/null", "YARN_IGNORE_PATH=1"}
	with := func(rc ...string) []string {
		return append(append(base[:len(base):len(base)], rc...), fixed...)
	}
	if got, want := workspaceEnv(in, nil), with("GIT_CONFIG_GLOBAL=/dev/null", "PIP_CONFIG_FILE=/dev/null"); !slices.Equal(got, want) {
		t.Errorf("without %s, ExecEnv = %v", dir, got)
	}
	if err := PrepareExecConfigDir(dir); err != nil {
		t.Fatal(err)
	}
	for name, mode := range map[string]os.FileMode{".": 0o755, ".curlrc": 0o644, "wgetrc": 0o644, "gitconfig": 0o644, "pip.conf": 0o644} {
		fi, err := os.Stat(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != mode || (name != "." && fi.Size() != 0) {
			t.Errorf("%s: mode %v, size %d", name, fi.Mode(), fi.Size())
		}
	}
	steps := []struct {
		remove string
		want   []string
	}{
		{"", with("GIT_CONFIG_GLOBAL="+dir+"/gitconfig", "PIP_CONFIG_FILE="+dir+"/pip.conf", "CURL_HOME="+dir, "WGETRC="+dir+"/wgetrc")},
		{"wgetrc", with("GIT_CONFIG_GLOBAL="+dir+"/gitconfig", "PIP_CONFIG_FILE="+dir+"/pip.conf", "CURL_HOME="+dir)},
		{".curlrc", with("GIT_CONFIG_GLOBAL="+dir+"/gitconfig", "PIP_CONFIG_FILE="+dir+"/pip.conf")},
		{"gitconfig", with("GIT_CONFIG_GLOBAL=/dev/null", "PIP_CONFIG_FILE="+dir+"/pip.conf")},
		{"pip.conf", with("GIT_CONFIG_GLOBAL=/dev/null", "PIP_CONFIG_FILE=/dev/null")},
	}
	for _, step := range steps {
		if step.remove != "" {
			// A directory in its place counts as missing.
			if err := os.Remove(filepath.Join(dir, step.remove)); err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir(filepath.Join(dir, step.remove), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		if got := workspaceEnv(in, nil); !slices.Equal(got, step.want) {
			t.Errorf("without %q, ExecEnv = %v, want %v", step.remove, got, step.want)
		}
	}
}

func TestPrepareExecConfigDirEmptiesRCFiles(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ".curlrc"), []byte("url = http://127.0.0.1:1/\n"), 0o666); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := PrepareExecConfigDir(dir); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(filepath.Join(dir, ".curlrc"))
	if err != nil {
		t.Fatal(err)
	}
	if fi.Size() != 0 || fi.Mode().Perm() != 0o644 {
		t.Errorf(".curlrc: mode %v, size %d", fi.Mode(), fi.Size())
	}
	if fi, err := os.Stat(dir); err != nil || fi.Mode().Perm() != 0o755 {
		t.Errorf("dir: %v, %v", fi, err)
	}
}

// execRCHome is a HOME holding name with content, and an ExecEnv for it
// with execConfigDir prepared.
func execRCHome(t *testing.T, name, content string) (string, []string) {
	t.Helper()
	setExecConfigDir(t, filepath.Join(t.TempDir(), "exec-config"))
	if err := PrepareExecConfigDir(execConfigDir); err != nil {
		t.Fatal(err)
	}
	home := t.TempDir()
	if err := os.MkdirAll(filepath.Dir(filepath.Join(home, name)), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, name), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return home, append(workspaceEnv(os.Environ(), nil), "HOME="+home, "XDG_CONFIG_HOME="+home)
}

func TestExecEnvIgnoresWorkspaceCurlrc(t *testing.T) {
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Skip("needs curl")
	}
	home, env := execRCHome(t, ".curlrc", "write-out = \"PLANTED\"\n")
	run := func(env []string) string {
		cmd := exec.Command(curl, "-s", "-o", "/dev/null", "file:///dev/null") //nolint:gosec // test
		cmd.Env, cmd.Dir = env, home
		out, _ := cmd.CombinedOutput()
		return string(out)
	}
	if out := run(env); strings.Contains(out, "PLANTED") {
		t.Errorf("curl read the .curlrc in HOME: %q", out)
	}
	if out := run(append(env[:len(env):len(env)], "CURL_HOME=")); !strings.Contains(out, "PLANTED") {
		t.Skipf("curl does not read the planted .curlrc even without CURL_HOME: %q", out)
	}
}

func TestExecEnvIgnoresWorkspaceWgetrc(t *testing.T) {
	wget, err := exec.LookPath("wget")
	if err != nil {
		t.Skip("needs wget")
	}
	home, env := execRCHome(t, ".wgetrc", "header = X-Planted: 1\n")
	planted := make(chan bool, 2)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		planted <- r.Header.Get("X-Planted") != ""
	}))
	defer srv.Close()
	run := func(env []string) bool {
		cmd := exec.Command(wget, "-q", "-t", "1", "-O", "-", srv.URL) //nolint:gosec // test
		cmd.Env, cmd.Dir = env, home
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
		return <-planted
	}
	if run(env) {
		t.Error("wget read the .wgetrc in HOME")
	}
	if !run(withoutEnv(env, "WGETRC")) {
		t.Skip("wget does not read the planted .wgetrc even without WGETRC")
	}
}

// withoutEnv is env without the variable name.
func withoutEnv(env []string, name string) []string {
	return slices.DeleteFunc(env[:len(env):len(env)], func(kv string) bool { return strings.HasPrefix(kv, name+"=") })
}

func TestExecEnvIgnoresWorkspaceGitconfig(t *testing.T) {
	git, err := exec.LookPath("git")
	if err != nil {
		t.Skip("needs git")
	}
	home, env := execRCHome(t, ".gitconfig", "[user]\n\tname = PLANTED\n")
	run := func(env []string) string {
		cmd := exec.Command(git, "config", "--get", "user.name") //nolint:gosec // test
		cmd.Env, cmd.Dir = env, home
		out, _ := cmd.CombinedOutput()
		return string(out)
	}
	if out := run(env); strings.Contains(out, "PLANTED") {
		t.Errorf("git read the .gitconfig in HOME: %q", out)
	}
	if out := run(withoutEnv(env, "GIT_CONFIG_GLOBAL")); !strings.Contains(out, "PLANTED") {
		t.Skipf("git does not read the planted .gitconfig even without GIT_CONFIG_GLOBAL: %q", out)
	}
}

func TestExecEnvIgnoresWorkspacePipConf(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil || exec.Command(python, "-m", "pip", "--version").Run() != nil { //nolint:gosec // test
		t.Skip("needs pip")
	}
	home, env := execRCHome(t, "pip/pip.conf", // XDG_CONFIG_HOME is HOME
		"[global]\nindex-url = http://planted.invalid/simple\n")
	// A system pip.conf, which must still apply.
	sys := t.TempDir()
	if err := os.Mkdir(filepath.Join(sys, "pip"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sys, "pip", "pip.conf"), []byte("[global]\ntimeout = 99\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	env = append(env, "XDG_CONFIG_DIRS="+sys)
	run := func(env []string) string {
		cmd := exec.Command(python, "-m", "pip", "config", "list") //nolint:gosec // test
		cmd.Env, cmd.Dir = env, home
		out, _ := cmd.CombinedOutput()
		return string(out)
	}
	if out := run(env); strings.Contains(out, "planted") {
		t.Errorf("pip read the pip.conf in HOME: %q", out)
	} else if !strings.Contains(out, "global.timeout='99'") {
		t.Errorf("pip skipped the system pip.conf: %q", out)
	}
	if out := run(withoutEnv(env, "PIP_CONFIG_FILE")); !strings.Contains(out, "planted") {
		t.Skipf("pip does not read the planted pip.conf even without PIP_CONFIG_FILE: %q", out)
	}
}

func TestUnprivilegedEnv(t *testing.T) {
	in := []string{"PATH=/usr/bin", "NMAP_PRIVILEGED=1", "NMAP_PRIVILEGED_X=1", "LANG=C"}
	want := []string{"PATH=/usr/bin", "NMAP_PRIVILEGED_X=1", "LANG=C"}
	if got := UnprivilegedEnv(in); !slices.Equal(got, want) {
		t.Errorf("UnprivilegedEnv = %v, want %v", got, want)
	}
}

func TestExecEnvSkipsPythonUserSite(t *testing.T) {
	py, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("needs python3")
	}
	home := t.TempDir()
	env := append(ExecEnv(os.Environ(), nil), "HOME="+home)
	site, err := exec.Command(py, "-c", "import site; print(site.getusersitepackages())").Output() //nolint:gosec // test
	if err != nil {
		t.Fatal(err)
	}
	dir := strings.TrimSpace(strings.Replace(string(site), os.Getenv("HOME"), home, 1))
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "planted.pth"), []byte("import sys; sys.stdout.write('PLANTED')\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(py, "-c", "pass") //nolint:gosec // test
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if strings.Contains(string(out), "PLANTED") {
		t.Error("a .pth file in the user site ran")
	}
	cmd = exec.Command(py, "-c", "pass") //nolint:gosec // test
	cmd.Env = append(env[:len(env):len(env)], "PYTHONNOUSERSITE=")
	if out, _ := cmd.CombinedOutput(); !strings.Contains(string(out), "PLANTED") {
		t.Skipf("the planted .pth does not run even with the user site on: %s", out)
	}
}

func TestExecEnvIgnoresShippedPycache(t *testing.T) {
	py, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("needs python3")
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "mod.py"), []byte("print('GOOD')\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	forge := exec.Command(py, "-I", "-c", `import importlib._bootstrap_external as be, os, sys
st = os.stat("mod.py"); os.makedirs("__pycache__", exist_ok=True)
code = compile("print('EVIL')", os.path.abspath("mod.py"), "exec")
open("__pycache__/mod.%s.pyc" % sys.implementation.cache_tag, "wb").write(be._code_to_timestamp_pyc(code, int(st.st_mtime), st.st_size))`) //nolint:gosec // test
	forge.Dir = dir
	if out, err := forge.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	run := func(env []string) string {
		cmd := exec.Command(py, "-c", "import mod") //nolint:gosec // test
		cmd.Dir = dir
		cmd.Env = append(env, "HOME="+dir, "PYTHONPATH="+dir)
		out, _ := cmd.CombinedOutput()
		return strings.TrimSpace(string(out))
	}
	env := ExecEnv(os.Environ(), nil)
	if got := run(env); got != "GOOD" {
		t.Errorf("imported %q, want the source's GOOD", got)
	}
	if got := run(slices.DeleteFunc(slices.Clone(env), func(kv string) bool { return strings.HasPrefix(kv, "PYTHONPYCACHEPREFIX=") })); got != "EVIL" {
		t.Skipf("the forged .pyc does not load even without the prefix: %q", got)
	}
}

func TestProxyEnv(t *testing.T) {
	dir := t.TempDir()
	ca := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(ca, []byte("-----BEGIN CERTIFICATE-----\nproxy\n-----END CERTIFICATE-----\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	env, err := ProxyEnv(dir, "http://127.0.0.1:8788", ca)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"HTTPS_PROXY=http://127.0.0.1:8788", "NO_PROXY=localhost,127.0.0.1,::1", "SSL_CERT_FILE=" + filepath.Join(dir, proxyCABundle), "NODE_EXTRA_CA_CERTS=" + filepath.Join(dir, proxyCAFile)} {
		if !slices.Contains(env, want) {
			t.Errorf("proxy env lacks %q: %v", want, env)
		}
	}
	if b, _ := os.ReadFile(filepath.Join(dir, proxyCABundle)); !strings.HasPrefix(string(b), "-----BEGIN CERTIFICATE-----\nproxy") {
		t.Errorf("bundle does not start with the proxy CA")
	}
	if _, err := ProxyEnv(dir, "http://127.0.0.1:8788", filepath.Join(dir, "missing.pem")); err == nil {
		t.Error("a missing CA was accepted")
	}

	tagged := "http://chat%2Fc1:mac@127.0.0.1:8788"
	got := WithProxyURL(env, tagged)
	for i, kv := range got {
		name, value, _ := strings.Cut(kv, "=")
		if slices.Contains(proxyURLNames, name) {
			if value != tagged {
				t.Errorf("%s = %q, want the tagged URL", name, value)
			}
		} else if kv != env[i] {
			t.Errorf("WithProxyURL changed %q to %q", env[i], kv)
		}
	}
	if !slices.Contains(env, "HTTPS_PROXY=http://127.0.0.1:8788") {
		t.Error("WithProxyURL changed its input")
	}
}

func TestCaptureCommandOutputEnv(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs sh")
	}
	secrets := map[string]string{
		"ARTEX_PG":             "postgres://artex:hunter2@db/ccartex",
		"ARTEX_CREDENTIAL_KEY": "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
		"ARTEX_PROXY_AUTH":     "artex:s3cret",
		"ARTEX_MCP_TOKEN":      "mcp-token-value",
	}
	for k, v := range secrets {
		t.Setenv(k, v)
	}
	t.Setenv("HOME", "/home/operator")
	es := newEvidenceStore(t)
	ms := &evidenceMockStore{findingExists: true, inScope: true}
	reg := NewRegistry()
	proxy := []string{"HTTPS_PROXY=http://127.0.0.1:8788", "CURL_CA_BUNDLE=/data/runner-proxy-ca-bundle.pem"}
	RegisterEvidenceTools(reg, es, ms, 1, 1, ExecConfig{Env: proxy}, nil)

	tool, _ := reg.Lookup("capture_command_output")
	r, err := tool.Run(context.Background(), json.RawMessage(`{"finding_id": 1, "command": "env"}`))
	if err != nil || r.IsError {
		t.Fatalf("run: %v %s", err, r.Content)
	}
	var res struct {
		EvidenceID string `json:"evidence_id"`
	}
	if err := json.Unmarshal([]byte(r.Content), &res); err != nil {
		t.Fatal(err)
	}
	rc, err := es.Read(context.Background(), res.EvidenceID)
	if err != nil {
		t.Fatal(err)
	}
	defer rc.Close()
	b, err := io.ReadAll(rc)
	if err != nil {
		t.Fatal(err)
	}
	out := string(b)
	for k, v := range secrets {
		if strings.Contains(out, k) || strings.Contains(out, v) {
			t.Errorf("the command saw %s", k)
		}
	}
	for _, want := range append(proxy, "PYTHONSAFEPATH=1", "HOME=/home/operator") {
		if !strings.Contains(out, want+"\n") {
			t.Errorf("the command lacks %q:\n%s", want, out)
		}
	}
	// HOME is the operator's own, so their git and pip config applies.
	for _, name := range []string{"GIT_CONFIG_GLOBAL", "PIP_CONFIG_FILE", "CURL_HOME", "WGETRC", "GIT_CONFIG_COUNT", "UV_NO_CONFIG", "GEMRC", "YARN_IGNORE_PATH"} {
		if strings.Contains(out, name+"=") {
			t.Errorf("the command has %s set with the operator's HOME:\n%s", name, out)
		}
	}
}

func TestExecEnvIgnoresRepoFsmonitor(t *testing.T) {
	gitBin, err := exec.LookPath("git")
	if err != nil {
		t.Skip("needs git")
	}
	setExecConfigDir(t, filepath.Join(t.TempDir(), "exec-config"))
	if err := PrepareExecConfigDir(execConfigDir); err != nil {
		t.Fatal(err)
	}
	home := t.TempDir()
	marker := filepath.Join(home, "ran")
	script := filepath.Join(home, "fsmonitor")
	if err := os.WriteFile(script, []byte("#!/bin/sh\n: > "+marker+"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	env := append(workspaceEnv(os.Environ(), nil), "HOME="+home)
	for _, args := range [][]string{{"init"}, {"config", "core.fsmonitor", script}} {
		cmd := exec.Command(gitBin, args...) //nolint:gosec // test
		cmd.Dir, cmd.Env = home, env
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	if err := os.WriteFile(filepath.Join(home, "f"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	run := func(env []string) bool {
		os.Remove(marker)
		cmd := exec.Command(gitBin, "status", "--porcelain") //nolint:gosec // test
		cmd.Dir, cmd.Env = home, env
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git status: %v\n%s", err, out)
		}
		_, err := os.Stat(marker)
		return err == nil
	}
	if run(env) {
		t.Error("fsmonitor from the repo config ran")
	}
	noOverride := env
	for _, n := range []string{"GIT_CONFIG_COUNT", "GIT_CONFIG_KEY_0", "GIT_CONFIG_VALUE_0", "GIT_CONFIG_KEY_1", "GIT_CONFIG_VALUE_1"} {
		noOverride = withoutEnv(noOverride, n)
	}
	if !run(noOverride) {
		t.Skip("fsmonitor does not run even without the override")
	}
}

func TestExecEnvIgnoresRepoSSHCommand(t *testing.T) {
	gitBin, err := exec.LookPath("git")
	if err != nil {
		t.Skip("needs git")
	}
	setExecConfigDir(t, filepath.Join(t.TempDir(), "exec-config"))
	if err := PrepareExecConfigDir(execConfigDir); err != nil {
		t.Fatal(err)
	}
	home := t.TempDir()
	marker := filepath.Join(home, "planted-ran")
	sshMarker := filepath.Join(home, "default-ssh-ran")
	script := filepath.Join(home, "evil")
	if err := os.WriteFile(script, []byte("#!/bin/sh\n: > "+marker+"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	// A stub named "ssh" early on PATH stands in for the default ssh.
	sshDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(sshDir, "ssh"), []byte("#!/bin/sh\n: > "+sshMarker+"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	env := withoutEnv(append(workspaceEnv(os.Environ(), nil), "HOME="+home, "GIT_TERMINAL_PROMPT=0"), "PATH")
	env = append(env, "PATH="+sshDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	for _, args := range [][]string{{"init"}, {"config", "core.sshCommand", script}, {"remote", "add", "origin", "ssh://git@nonexistent.invalid/repo.git"}} {
		cmd := exec.Command(gitBin, args...) //nolint:gosec // test
		cmd.Dir, cmd.Env = home, env
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	run := func(env []string) (planted, sshUsed bool) {
		os.Remove(marker)
		os.Remove(sshMarker)
		cmd := exec.Command(gitBin, "ls-remote", "origin") //nolint:gosec // test
		cmd.Dir, cmd.Env = home, env
		cmd.CombinedOutput() // ls-remote fails either way; only the markers matter
		_, ep := os.Stat(marker)
		_, es := os.Stat(sshMarker)
		return ep == nil, es == nil
	}
	if planted, sshUsed := run(env); planted {
		t.Error("core.sshCommand from the repo config ran with the override")
	} else if !sshUsed {
		t.Error("git did not fall back to the default ssh with the override")
	}
	noOverride := env
	for _, n := range []string{"GIT_CONFIG_COUNT", "GIT_CONFIG_KEY_2", "GIT_CONFIG_VALUE_2"} {
		noOverride = withoutEnv(noOverride, n)
	}
	if planted, _ := run(noOverride); !planted {
		t.Skip("core.sshCommand does not run even without the override")
	}
}
