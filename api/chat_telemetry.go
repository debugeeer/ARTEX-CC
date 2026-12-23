package api

import (
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
)

// SetResourceAttributes sets the artex.instance_id and artex.task_id that
// conversations' claude processes report in their own OpenTelemetry data.
// activeTask is read as each process starts: a conversation has no engagement
// of its own, its tool calls work on the server's active one.
func (r *Runner) SetResourceAttributes(instanceID string, activeTask func() int64) {
	r.instanceID, r.activeTask = instanceID, activeTask
}

// claudeTelemetryOn reports whether the operator turned Claude Code's telemetry
// on. With it off, Claude Code can still send Anthropic usage metrics that
// carry every resource attribute.
func claudeTelemetryOn() bool {
	return slices.Contains([]string{"1", "true", "yes", "on"}, strings.ToLower(strings.TrimSpace(os.Getenv("CLAUDE_CODE_ENABLE_TELEMETRY"))))
}

// resourceAttributes is conversation id's OTEL_RESOURCE_ATTRIBUTES: the
// operator's entries as they wrote them, then the artex.* ones they did not
// set. service.name is left out, since it names ARTEX and would replace
// Claude Code's own.
func (r *Runner) resourceAttributes(id, operator string) string {
	var pairs []string
	set := map[string]bool{}
	for pair := range strings.SplitSeq(operator, ",") {
		k, _, ok := strings.Cut(pair, "=")
		key, _ := url.PathUnescape(strings.TrimSpace(k))
		if strings.TrimSpace(pair) == "" || ok && key == "service.name" {
			continue
		}
		set[key] = true
		pairs = append(pairs, pair)
	}
	add := func(key, value string) {
		if !set[key] {
			pairs = append(pairs, key+"="+value)
		}
	}
	if r.activeTask != nil {
		if task := r.activeTask(); task > 0 {
			add("artex.task_id", strconv.FormatInt(task, 10))
		}
	}
	add("artex.identity", conversationIdentity(id))
	if r.instanceID != "" {
		// An operator's service.instance.id can hold any character.
		add("artex.instance_id", strings.ReplaceAll(url.QueryEscape(r.instanceID), "+", "%20"))
	}
	return strings.Join(pairs, ",")
}
