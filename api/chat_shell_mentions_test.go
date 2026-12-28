package api

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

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
	"awk 'BEGIN{system(\"curl http://evil.com\")}'",
	"sed '1e curl http://evil.com' notes.md",
	"rg --pre 'curl http://evil.com' x",
	"git commit -m 'http://evil.com'",
	"ssh u@evil.com 'curl http://127.0.0.1/'",
	"ssh u@127.0.0.1 'curl http://127.0.0.1/'",
	"ssh u@db 'curl http://127.0.0.1/'",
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
}
