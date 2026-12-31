package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// ExecEgress is the ARTEX_EXEC_EGRESS mode that confines executors' commands.
// serve sets it before any tool runs.
var ExecEgress string

// execEgressNotes tell an agent what a target being in scope does not say:
// whether its commands can connect to it.
var execEgressNotes = map[string]string{
	"proxy": "Commands ARTEX runs (a chat agent's Bash, capture_command_output) reach this target only through the recording proxy, since ARTEX_EXEC_EGRESS=proxy rejects every direct connection. " + rejectedNote,
	"scope": "Commands ARTEX runs (a chat agent's Bash, capture_command_output) connect directly only to in-scope IPs and CIDRs and to the addresses in-scope domain names themselves resolve to. " +
		"Any other subdomain is reached only through the recording proxy until its address or range is in scope. " + rejectedNote,
}

const rejectedNote = "A rejected connection (host unreachable, permission denied, filtered or host down in nmap) is not a closed port: the target was never reached, so do not record it as clean."

func RegisterScopeTools(reg *Registry, store Store, taskID, explorationID int64) {
	reg.Register(makeRecordCoverage(reg, store, taskID, explorationID))
	reg.Register(makeCheckScope(store, taskID))
}

func makeCheckScope(store Store, taskID int64) Tool {
	return Tool{
		Name:        "check_scope",
		Category:    CategoryAssets,
		Description: "Check whether a target (domain, IP, or URL) is within the engagement's scope rules.",
		ReadOnly:    true,
		Schema: obj(map[string]any{
			"target": str("domain, IP address, or URL to check"),
		}, "target"),
		Run: func(ctx context.Context, in json.RawMessage) (Result, error) {
			var a struct {
				Target string `json:"target"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return errResult("invalid input: " + err.Error()), nil
			}
			if strings.TrimSpace(a.Target) == "" {
				return errResult("target is required"), nil
			}
			ok, reason, rule, err := store.IsInScope(ctx, taskID, a.Target)
			if err != nil {
				return errResult("scope check failed: " + err.Error()), nil
			}
			out := map[string]any{
				"in_scope":      ok,
				"reason":        reason,
				"matching_rule": rule,
			}
			if note := execEgressNotes[ExecEgress]; ok && note != "" {
				out["egress_note"] = note
			}
			return jsonResult(out)
		},
	}
}

// minDiscoveryEntries is the smallest wordlist run that counts toward a
// discovery checklist, so a handful of guessed paths cannot close a route space.
const minDiscoveryEntries = 50

type discoveryChecklist struct {
	Wordlist         string   `json:"wordlist"`
	EntriesTested    int      `json:"entries_tested"`
	NestedPaths      []string `json:"nested_paths"`
	ParametersTested []string `json:"parameters_tested"`
	MethodsTested    []string `json:"methods_tested"`
	StaticReviewed   []string `json:"static_reviewed"`
}

func (c discoveryChecklist) Missing() []string {
	var missing []string
	if strings.TrimSpace(c.Wordlist) == "" || c.EntriesTested < minDiscoveryEntries {
		missing = append(missing, fmt.Sprintf("wordlist and entries_tested of at least %d (a real wordlist run, such as /opt/wordlists/common.txt)", minDiscoveryEntries))
	}
	if len(nonBlank(c.NestedPaths)) == 0 {
		missing = append(missing, "nested_paths (discovery below the routes found)")
	}
	if len(nonBlank(c.ParametersTested)) == 0 {
		missing = append(missing, "parameters_tested (parameter discovery)")
	}
	if len(nonBlank(c.MethodsTested)) == 0 {
		missing = append(missing, "methods_tested (HTTP method matrix)")
	}
	if len(nonBlank(c.StaticReviewed)) == 0 {
		missing = append(missing, "static_reviewed (static docs and JavaScript reviewed for routes)")
	}
	return missing
}

func nonBlank(items []string) []string {
	var out []string
	for _, s := range items {
		if t := strings.TrimSpace(s); t != "" {
			out = append(out, t)
		}
	}
	return out
}

// isDiscoveryRiskArea reports whether a coverage risk area is content or route
// discovery, where no_issue_found or ruled_out claims the route space explored.
func isDiscoveryRiskArea(riskArea string) bool {
	r := strings.NewReplacer(" ", "_", "-", "_").Replace(strings.ToLower(strings.TrimSpace(riskArea)))
	switch r {
	case "routes", "endpoints", "api_routes", "directories", "forced_browsing":
		return true
	}
	for _, k := range []string{"content_discovery", "route_discovery", "endpoint_discovery", "surface_discovery", "directory_discovery",
		"path_discovery", "api_discovery", "route_enumeration", "endpoint_enumeration", "directory_enumeration", "directory_bruteforce", "dir_bruteforce", "path_bruteforce"} {
		if strings.Contains(r, k) {
			return true
		}
	}
	return false
}

var discoveryChecklistGuide = fmt.Sprintf("a wordlist run of at least %d entries (wordlist, entries_tested), nested_paths below the routes found, "+
	"parameters_tested, methods_tested (the HTTP method matrix) and static_reviewed (docs and JavaScript read for routes)", minDiscoveryEntries)

const discoveryFallback = "Until those are done, record needs_follow_up, or not_applicable with a reason when discovery is out of scope or not permitted."

// evidenceNode matches a fact, finding or intent that coverage evidence names by
// id. "fact: 12" is left out, since prose such as "finding: 3 hosts" reads alike.
var evidenceNode = regexp.MustCompile(`(?i)\b(fact|finding|intent)s?(?:[ _-]?ids?[ :=]*|[ :=-]?)#?(\d+)\b`)

var (
	evidenceBareID   = regexp.MustCompile(`^#?(\d+)$`)
	evidenceExchange = regexp.MustCompile(`\b(?:tcp-\d{12,}|\d{9,})-\d{4}\b`)
)

// missingEvidence returns the first fact, finding or intent that evidence names
// and the engagement does not have, and how many it names.
func missingEvidence(ctx context.Context, store Store, taskID, explorationID int64, evidence string) (missing string, named int, err error) {
	refs := evidenceNode.FindAllStringSubmatch(evidence, -1)
	if m := evidenceBareID.FindStringSubmatch(strings.TrimSpace(evidence)); m != nil {
		refs = [][]string{{m[0], "", m[1]}}
	}
	for _, ref := range refs {
		kind := strings.ToLower(ref[1])
		id, err := strconv.ParseInt(ref[2], 10, 64)
		if err != nil {
			return ref[0], len(refs), nil
		}
		node, err := findNode(ctx, store, explorationID, id)
		if err != nil {
			return "", 0, err
		}
		if node != nil && (node.Kind == kind || kind == "" && (node.Kind == KindFact || node.Kind == KindIntent || node.Kind == KindFinding)) {
			continue
		}
		found := false
		if kind == "" || kind == KindFinding {
			if found, err = store.FindingExists(ctx, taskID, id); err != nil {
				return "", 0, err
			}
		}
		if !found {
			return ref[0], len(refs), nil
		}
	}
	return "", len(refs), nil
}

func makeRecordCoverage(reg *Registry, store Store, taskID, explorationID int64) Tool {
	return Tool{
		Name:     "record_coverage",
		Category: CategoryAssets,
		Description: "Record what you examined on a surface for one risk class (use the goal's vulnclass as risk_area when it applies), " +
			"including negative results, so an absent finding is never read as a clean target. " +
			"Content and route discovery (risk_area content_discovery, route_discovery, endpoint_discovery and the like) counts as explored " +
			"only after real discovery: recording it no_issue_found or ruled_out needs discovery_checklist with " + discoveryChecklistGuide + ". " +
			"ffuf wordlists (common.txt, api.txt, params.txt, subdomains.txt) are in /opt/wordlists in the Docker image and /usr/share/artex-cc/wordlists from the .deb. " +
			"A 404 on a few guessed paths is not exhaustive. " + discoveryFallback + " " +
			"If every path answers the same JSON or 404, the host may be a catch-all or a secondary virtual host: find the main host before recording.",
		Schema: obj(map[string]any{
			"surface":   str("what was examined: a URL, endpoint, parameter, host or feature"),
			"risk_area": str("risk class, e.g. sqli, xss, idor, content_discovery"),
			"outcome":   enm([]string{"reported", "no_issue_found", "ruled_out", "not_applicable", "needs_follow_up"}, "result for this surface and risk class"),
			"evidence":  str(`required for no_issue_found: what shows the test, named as "fact 12", "finding 3", "intent 7" or by its traffic id. What it names must be recorded in this engagement; other text is stored with a note that nothing recorded backs it`),
			"reason":    str("required for ruled_out and not_applicable: why"),
			"discovery_checklist": obj(map[string]any{
				"wordlist":          str("wordlist run against the surface, e.g. /opt/wordlists/common.txt"),
				"entries_tested":    intp(fmt.Sprintf("entries of that wordlist sent, at least %d", minDiscoveryEntries)),
				"nested_paths":      arr(map[string]any{"type": "string"}, "paths fuzzed below routes found, e.g. /api/v1/FUZZ"),
				"parameters_tested": arr(map[string]any{"type": "string"}, "parameter names tried or discovered"),
				"methods_tested":    arr(map[string]any{"type": "string"}, "HTTP methods tried on the routes found, e.g. GET, POST, PUT, DELETE, OPTIONS"),
				"static_reviewed":   arr(map[string]any{"type": "string"}, "docs, JavaScript bundles, robots.txt, sitemaps or API specs read for routes"),
			}),
			"intent_id": intp("the intent you are working; renews your claim on it"),
			"owner":     str(renewOwnerArgDesc),
		}, "surface", "risk_area", "outcome"),
		Run: func(ctx context.Context, in json.RawMessage) (Result, error) {
			if taskID <= 0 {
				return errResult("record_coverage requires a task context"), nil
			}
			var a struct {
				CoverageEntry
				Owner     string              `json:"owner"`
				Checklist *discoveryChecklist `json:"discovery_checklist"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return errResult("invalid input: " + err.Error()), nil
			}
			e := a.CoverageEntry
			e.Outcome = strings.ToLower(strings.TrimSpace(e.Outcome))
			if isDiscoveryRiskArea(e.RiskArea) && (e.Outcome == "no_issue_found" || e.Outcome == "ruled_out") {
				if a.Checklist == nil {
					return errResult("recording " + e.RiskArea + " as " + e.Outcome + " says the route space is explored, which needs discovery_checklist: " +
						discoveryChecklistGuide + ". " + discoveryFallback), nil
				}
				if missing := a.Checklist.Missing(); len(missing) > 0 {
					return errResult("discovery_checklist incomplete, missing: " + strings.Join(missing, "; ") + ". " + discoveryFallback), nil
				}
			}
			missing, named, err := missingEvidence(ctx, store, taskID, explorationID, e.Evidence)
			if err != nil {
				return errResult("check evidence: " + err.Error()), nil
			}
			if missing != "" {
				return errResult(fmt.Sprintf("evidence names %q, but this engagement has no such fact, finding or intent; name one it has, or describe the test without an id", missing)), nil
			}
			result := "recorded"
			exchanges := evidenceExchange.FindAllString(e.Evidence, -1)
			switch {
			case len(exchanges) > 0 && reg.trafficExists == nil:
				result += "; the traffic id in the evidence was not checked, since this server runs without the recording proxy"
			case len(exchanges) == 0 && named == 0 && strings.TrimSpace(e.Evidence) != "":
				result += `; the evidence names no fact, finding, intent or exchange, so nothing recorded backs this entry. Record it again with one, such as "fact 12", to back it`
			}
			if reg.trafficExists != nil {
				for _, id := range exchanges {
					found, err := reg.trafficExists(id)
					if err != nil {
						return errResult("check evidence: " + err.Error()), nil
					}
					if !found {
						return errResult(fmt.Sprintf("evidence names traffic %s, which is not in the recorded traffic; take the id from traffic_search", id)), nil
					}
				}
			}
			if err := store.RecordCoverage(ctx, taskID, e); err != nil {
				return errResult(err.Error()), nil
			}
			renewHeldIntents(ctx, store, explorationID, a.Owner, []int64{e.IntentID})
			return textResult(result), nil
		},
	}
}
