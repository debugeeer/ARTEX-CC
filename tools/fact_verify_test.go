package tools

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
)

type factVerifyStore struct {
	*explorationMockStore
	hints   []Hint
	updated map[string]any
}

func (m *factVerifyStore) ListHints(_ context.Context, _ int64) ([]Hint, error) {
	return m.hints, nil
}

func (m *factVerifyStore) UpdateNodeFields(_ context.Context, _, _ int64, _ string, merge map[string]any) error {
	m.updated = merge
	return nil
}

func proveFact(t *testing.T, ms *factVerifyStore, payload map[string]any) Result {
	t.Helper()
	ms.nodeMap[1] = &Node{ID: 1, Kind: KindGoal, State: "open"}
	ms.nodeMap[2] = &Node{ID: 2, Kind: KindFact, State: "confirmed", Payload: payload}
	reg := NewRegistry()
	RegisterExplorationTools(reg, ms, 1)
	tool, _ := reg.Lookup("prove_goal")
	r, err := tool.Run(context.Background(), json.RawMessage(`{"goal_id":1,"evidence_id":2}`))
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestProveGoalRequiresVerifiedFact(t *testing.T) {
	t.Parallel()
	hint := func(origin, text string) Hint {
		return Hint{Node: Node{Kind: KindHint, Origin: origin, Payload: map[string]any{"text": text}}}
	}
	for _, c := range []struct {
		name    string
		payload map[string]any
		hints   []Hint
		ok      bool
	}{
		{"observed, unverified tool output", map[string]any{"confidence": "observed", "source": "tool_output", "evidence": "uid=0(root)"}, nil, false},
		{"observed, unverified target response", map[string]any{"confidence": "observed", "source": "target_response"}, nil, false},
		{"verified against traffic", map[string]any{"confidence": "observed", "source": "target_response", FactVerifiedTraffic: "ex-1"}, nil, true},
		{"verified against command output", map[string]any{"confidence": "observed", "source": "tool_output", FactVerifiedEvidence: "ev1"}, nil, true},
		{"operator input in a web UI hint", map[string]any{"confidence": "observed", "source": "operator_input", "summary": "Admin  password is Winter2026"},
			[]Hint{hint(OriginWebUI, "FYI: the admin password is winter2026, use it")}, true},
		{"operator input only in an agent hint", map[string]any{"confidence": "observed", "source": "operator_input", "summary": "admin password is winter2026"},
			[]Hint{hint(OriginAgent, "admin password is winter2026")}, false},
		{"operator input not in the hint", map[string]any{"confidence": "observed", "source": "operator_input", "summary": "domain admin obtained"},
			[]Hint{hint(OriginWebUI, "the maintenance window is at 02:00")}, false},
	} {
		ms := &factVerifyStore{explorationMockStore: newExplorationMockStore(), hints: c.hints}
		r := proveFact(t, ms, c.payload)
		if r.IsError == c.ok {
			t.Errorf("%s: IsError = %v, content %q", c.name, r.IsError, r.Content)
		}
		if !c.ok && !strings.Contains(r.Content, "unverified") {
			t.Errorf("%s: want an unverified refusal, got %q", c.name, r.Content)
		}
	}
}

func TestBindFactTraffic(t *testing.T) {
	t.Parallel()
	exchanges := map[string]string{
		"ex-1": "GET /api/me HTTP/1.1\r\nHost: t\r\n\r\nHTTP/1.1 200 OK\r\n\r\n{\"user\": \"admin\",\n  \"role\": \"superuser\"}",
	}
	text := func(id string) (string, error) {
		if s, ok := exchanges[id]; ok {
			return s, nil
		}
		return "", errors.New("not found")
	}
	for _, c := range []struct {
		name, evidence, traffic, want string
		kind                          string
		ok                            bool
	}{
		{"quote in the response", `"USER": "admin", "role": "superuser"`, "ex-1", "verified against exchange ex-1", KindFact, true},
		{"quote not in the exchange", `"role": "guest" returned`, "ex-1", "does not appear", KindFact, false},
		{"quote too short", "200 OK", "ex-1", "at least", KindFact, false},
		{"unknown exchange", `"role": "superuser"`, "ex-9", "not found", KindFact, false},
		{"not a fact", `"role": "superuser"`, "ex-1", "must be a fact", KindFinding, false},
	} {
		ms := &factVerifyStore{explorationMockStore: newExplorationMockStore()}
		ms.nodeMap[2] = &Node{ID: 2, Kind: c.kind, Payload: map[string]any{"evidence": c.evidence}}
		tool := makeBindFactTraffic(ms, 1, text, snapshotFound)
		r, err := tool.Run(context.Background(), json.RawMessage(fmt.Sprintf(`{"fact_id":2,"traffic_id":%q}`, c.traffic)))
		if err != nil {
			t.Fatal(err)
		}
		if r.IsError == c.ok || !strings.Contains(r.Content, c.want) {
			t.Errorf("%s: IsError = %v, content %q, want %q", c.name, r.IsError, r.Content, c.want)
		}
		if got := ms.updated[FactVerifiedTraffic]; c.ok != (got == c.traffic) {
			t.Errorf("%s: stored %v", c.name, ms.updated)
		}
	}
}
