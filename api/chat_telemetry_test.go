package api

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestResourceAttributes(t *testing.T) {
	const own = "artex.task_id=7,artex.identity=chat/c,artex.instance_id=inst"
	for _, tc := range []struct {
		name, operator, instance string
		task                     int64
		want                     string
	}{
		{"unset", "", "inst", 7, own},
		{"appended to the operator's", "team=red,org.name=Acme%2C%20Inc", "inst", 7, "team=red,org.name=Acme%2C%20Inc," + own},
		{"no engagement", "", "inst", 0, "artex.identity=chat/c,artex.instance_id=inst"},
		{"instance id encoded", "", "a b,c=d;e%20", 7, "artex.task_id=7,artex.identity=chat/c,artex.instance_id=a%20b%2Cc%3Dd%3Be%2520"},
		{"operator's artex key wins", "artex.task_id=99,artex.team=x", "inst", 7, "artex.task_id=99,artex.team=x,artex.identity=chat/c,artex.instance_id=inst"},
		{"service.name dropped", "a=1, service.name = artex ,service.namespace=pentest,service%2Ename=x", "inst", 7, "a=1,service.namespace=pentest," + own},
		{"malformed kept as written", "novalue,=x,a=b=c,bad%zz=1,q=\"a b\"", "inst", 7, "novalue,=x,a=b=c,bad%zz=1,q=\"a b\"," + own},
		{"empty entries", "a=1,, ,", "inst", 7, "a=1," + own},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := NewRunner("claude", "/tmp/mcp.json", t.TempDir(), 1)
			r.SetResourceAttributes(tc.instance, func() int64 { return tc.task })
			if got := r.resourceAttributes("c", tc.operator); got != tc.want {
				t.Errorf("got  %s\nwant %s", got, tc.want)
			}
		})
	}
}

func TestRunnerTelemetryEnv(t *testing.T) {
	t.Setenv("CLAUDE_CODE_ENABLE_TELEMETRY", "1")
	t.Setenv("OTEL_SERVICE_NAME", "artex-prod")
	t.Setenv("OTEL_RESOURCE_ATTRIBUTES", "team=red,service.name=artex-prod")
	otel := func(env []string) []string {
		var out []string
		for _, kv := range env {
			if strings.HasPrefix(kv, "OTEL_") || strings.HasPrefix(kv, "CLAUDE_CODE_ENABLE_TELEMETRY") {
				out = append(out, kv)
			}
		}
		return out
	}
	inherited := otel(os.Environ())

	dir := t.TempDir()
	out := filepath.Join(dir, "env")
	bin := writeFakeClaude(t, `env > '`+out+`.tmp'; mv '`+out+`.tmp' '`+out+`'; cat >/dev/null`+"\n")
	r := NewRunner(bin, "/tmp/mcp.json", dir, 1)
	task := int64(7)
	r.SetResourceAttributes("inst", func() int64 { return task })
	accounts := NewClaudeAccounts(dir, nil)
	acct, err := accounts.Create("client", ClaudeAccountLogin)
	if err != nil {
		t.Fatal(err)
	}
	a := New(&mockStore{}, nil, 1, 1, WithDataDir(dir), WithRunner(r), WithClaudeAccounts(accounts))
	t.Cleanup(func() { r.StopAll(context.Background()) })

	for _, account := range []string{"", acct.ID} {
		conv, err := a.chat.Create(CreateConversationRequest{AccountID: account})
		if err != nil {
			t.Fatal(err)
		}
		// The second run resumes the conversation after switch_engagement.
		for _, task = range []int64{7, 8} {
			os.Remove(out)
			if err := r.Start(context.Background(), conv.ID, "", "", ""); err != nil {
				t.Fatal(err)
			}
			waitFor(t, func() bool { _, err := os.Stat(out); return err == nil })
			b, _ := os.ReadFile(out)
			want := []string{fmt.Sprintf("OTEL_RESOURCE_ATTRIBUTES=team=red,artex.task_id=%d,artex.identity=chat/%s,artex.instance_id=inst", task, conv.ID)}
			for _, kv := range inherited {
				if name, _, _ := strings.Cut(kv, "="); name != "OTEL_SERVICE_NAME" && name != "OTEL_RESOURCE_ATTRIBUTES" {
					want = append(want, kv)
				}
			}
			got := otel(strings.Split(string(b), "\n"))
			slices.Sort(got)
			slices.Sort(want)
			if !slices.Equal(got, want) {
				t.Errorf("account %q, task %d: telemetry env\ngot  %q\nwant %q", account, task, got, want)
			}
			r.stopProcess(conv.ID)
			if _, err := a.chat.Update(conv.ID, func(c *Conversation) { c.SessionID = "s1" }); err != nil {
				t.Fatal(err)
			}
		}
	}

	t.Setenv("CLAUDE_CODE_ENABLE_TELEMETRY", "0")
	conv, err := a.chat.Create(CreateConversationRequest{})
	if err != nil {
		t.Fatal(err)
	}
	os.Remove(out)
	if err := r.Start(context.Background(), conv.ID, "", "", ""); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { _, err := os.Stat(out); return err == nil })
	b, _ := os.ReadFile(out)
	if strings.Contains(string(b), "artex.task_id") || strings.Contains(string(b), "OTEL_SERVICE_NAME") {
		t.Errorf("telemetry off: got %q", otel(strings.Split(string(b), "\n")))
	}
}
