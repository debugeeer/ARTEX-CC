package api

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/SREsAreHumanToo/ARTEX-CC/config"
	"github.com/SREsAreHumanToo/ARTEX-CC/identity"
	"github.com/SREsAreHumanToo/ARTEX-CC/mcpserver"
	"github.com/SREsAreHumanToo/ARTEX-CC/tools"
)

const (
	defaultMaxConversations = 5
	stopGracePeriod         = 5 * time.Second
	maxStderrBytes          = 8 << 10
)

var ErrRunnerAtCapacity = errors.New("too many running conversations")
var ErrNotRunning = errors.New("conversation is not running")
var ErrShuttingDown = errors.New("the server is shutting down")

type ChatRunner interface {
	Bind(store *ChatStore, hub *Hub)
	Available() bool
	Running(conversationID string) bool
	Start(ctx context.Context, conversationID, model, agent, systemPrompt string) error
	Send(conversationID, message string) error
	Stop(conversationID string) error
	Forget(conversationID string)
}

type Runner struct {
	claudeBin string
	mcpConfig string
	dataDir   string
	maxConvs  int
	settings  func() LLMSettings
	signer    *identity.Signer
	store     *ChatStore
	hub       *Hub
	mu        sync.Mutex
	processes map[string]*runningConv
	afterExit func(id string)
	release   func(ctx context.Context, holder string) (int64, error)
	onAlert   func(Alert)
	wrapup    *runnerWrapup
	accounts  *ClaudeAccounts

	shell      ShellConfig
	userConfig bool
	extraTools []string
	shellExe   string
	proxy      RunnerProxy
	instanceID string
	activeTask func() int64
	execMu     sync.Mutex
	execIDs    *execIDTable
	hookKey    []byte
	hookURL    string
	now        func() time.Time
	// shuttingDown makes Start refuse once StopAll begins.
	shuttingDown atomic.Bool
}

type runningConv struct {
	cmd       *exec.Cmd
	mcpConfig string
	settings  string
	stdin     io.WriteCloser
	cancel    context.CancelFunc
	sessionID string
	model     string
	done      chan struct{}
	exited    atomic.Bool
	stopping  atomic.Bool
	stderr    *limitedBuffer
	started   time.Time
	lastCost  float64
	// readUsage is set once the runner has acted on the process's first
	// rate limit reading.
	readUsage atomic.Bool
	// noReadings is set once the usage gate has waited for a reading in vain,
	// so later calls do not wait again. A reading that arrives after all is
	// still the first one, which can hold the conversation.
	noReadings atomic.Bool
	// toolResulted is set once the process has reported a tool result,
	// after which claude has sent its first usage reading if it sends any.
	toolResulted atomic.Bool
}

type limitedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if room := maxStderrBytes - b.buf.Len(); room > 0 {
		b.buf.Write(p[:min(room, len(p))])
	}
	return len(p), nil
}

func (b *limitedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func NewRunner(claudeBin, mcpConfig, dataDir string, maxConversations int) *Runner {
	if claudeBin == "" {
		claudeBin = "claude"
	}
	if maxConversations <= 0 {
		maxConversations = defaultMaxConversations
	}
	if abs, err := filepath.Abs(dataDir); err == nil {
		dataDir = abs
	}
	return &Runner{
		claudeBin: claudeBin,
		mcpConfig: mcpConfig,
		dataDir:   dataDir,
		maxConvs:  maxConversations,
		processes: make(map[string]*runningConv),
		now:       time.Now,
	}
}

const chatWorkspacesDir = "chat-workspaces"

func (r *Runner) workspace(id string) (string, error) {
	dir := filepath.Join(r.dataDir, chatWorkspacesDir, id)
	if err := os.MkdirAll(dir, 0o700); err != nil { //nolint:gosec // id is a UUID-validated conversation id
		return "", err
	}
	if err := r.chownWorkspace(id, dir); err != nil {
		return "", err
	}
	return dir, nil
}

// workspaceDenySettings denies Claude Code's file tools everything in the
// data directory except the conversation's own workspace. Deny rules always
// beat allow rules, a rule matching a directory covers everything below it,
// and character classes cannot be negated, so the rules name every other
// entry instead of the whole tree: what ARTEX writes there, whatever else is
// there now, and every other UUID-named workspace. They also override an
// operator's own allow rules. Bash is only checked against them on a
// best-effort basis, so they are not a boundary against a shell.
func workspaceDenySettings(dataDir, id string) (string, error) {
	owned := append(config.OwnedPaths(), "traffic")
	entries, err := os.ReadDir(dataDir)
	if err != nil {
		return "", err
	}
	var present []string
	for _, e := range entries {
		if e.Name() != chatWorkspacesDir {
			present = append(present, e.Name())
		}
	}
	dirs := []string{dataDir}
	if real, err := filepath.EvalSymlinks(dataDir); err == nil && real != dataDir {
		dirs = append(dirs, real)
	}
	var deny []string
	for _, d := range dirs {
		base := "/" + filepath.ToSlash(d)
		patterns := otherWorkspacePatterns(base+"/"+chatWorkspacesDir, id)
		for _, n := range owned {
			// The ?* form covers .tmp files and the temp file a key rotation writes.
			patterns = append(patterns, base+"/"+n, base+"/"+n+"?*")
		}
		for _, n := range present {
			patterns = append(patterns, base+"/"+n)
		}
		for _, p := range patterns {
			deny = append(deny, "Read("+p+")", "Edit("+p+")")
		}
	}
	data, err := json.Marshal(map[string]any{"permissions": map[string]any{"deny": deny}})
	return string(data), err
}

// writeWorkspaceSettings writes the deny rules to a file next to the
// conversation MCP configs, since for a crowded data directory they can
// outgrow the limit on a single command-line argument.
func (r *Runner) writeWorkspaceSettings(id string) (string, error) {
	data, err := workspaceDenySettings(r.dataDir, id)
	if err != nil {
		return "", err
	}
	if hooks := r.shellHooks(id); hooks != nil {
		if err := r.writeHookToken(id); err != nil {
			return "", err
		}
		var settings map[string]any
		if err := json.Unmarshal([]byte(data), &settings); err != nil {
			return "", err
		}
		settings["hooks"] = hooks
		b, err := json.Marshal(settings)
		if err != nil {
			return "", err
		}
		data = string(b)
	}
	dir := filepath.Join(r.dataDir, "chat-mcp")
	if err := os.MkdirAll(dir, 0o700); err != nil { //nolint:gosec // dir is the data dir's chat-mcp
		return "", err
	}
	path := filepath.Join(dir, id+".settings.json")
	return path, os.WriteFile(path, []byte(data), 0o600) //nolint:gosec // id is a UUID-validated conversation id
}

const uuidChars = "0123456789abcdef"

// otherWorkspacePatterns matches every UUID-named entry of dir except keep:
// names that first differ from keep at some position, its strict prefixes,
// and names extending it.
func otherWorkspacePatterns(dir, keep string) []string {
	var out []string
	for i := range len(keep) {
		class := strings.ReplaceAll(uuidChars+"-", keep[i:i+1], "")
		out = append(out, dir+"/"+keep[:i]+"["+class+"]*")
		if i > 0 {
			out = append(out, dir+"/"+keep[:i])
		}
	}
	return append(out, dir+"/"+keep+"?*")
}

type mcpConfigFile struct {
	MCPServers map[string]mcpHTTPServer `json:"mcpServers"`
}

type mcpHTTPServer struct {
	Type    string            `json:"type"`
	URL     string            `json:"url"`
	Headers map[string]string `json:"headers"`
}

func writeMCPConfigFile(path string, cfg mcpConfigFile) error {
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o600) //nolint:gosec // path is the operator's data dir or a chat-mcp file named by a UUID-validated conversation id
}

func WriteMCPConfig(dataDir, listenAddr, token string) (string, error) {
	_, port, err := net.SplitHostPort(listenAddr)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(dataDir, 0o711); err != nil {
		return "", err
	}
	path, err := filepath.Abs(filepath.Join(dataDir, "mcp-config.json"))
	if err != nil {
		return "", err
	}
	cfg := mcpConfigFile{MCPServers: map[string]mcpHTTPServer{
		builtinMCPName: {
			Type:    "http",
			URL:     "http://127.0.0.1:" + port + "/mcp",
			Headers: map[string]string{"Authorization": "Bearer " + token},
		},
	}}
	if err := writeMCPConfigFile(path, cfg); err != nil {
		return "", err
	}
	return path, nil
}

// conversationMCPConfig writes a copy of the runner's MCP config whose artex
// server also sends a freshly minted chat/<id> identity, so the conversation
// holds its own claims. They end when its process exits, including at
// shutdown through StopAll; resumed under the same identity, it can renew
// any that nobody took over in the meantime.
func (r *Runner) conversationMCPConfig(id string) (string, error) {
	token, err := r.signer.Issue(conversationIdentity(id), identity.DefaultTTL)
	if err != nil {
		return "", err
	}
	var cfg mcpConfigFile
	data, err := os.ReadFile(r.mcpConfig) //nolint:gosec // mcpConfig is the server's own generated config path
	if err != nil {
		return "", err
	}
	if err := json.Unmarshal(data, &cfg); err != nil {
		return "", fmt.Errorf("parse %s: %w", r.mcpConfig, err)
	}
	srv, ok := cfg.MCPServers[builtinMCPName]
	if !ok {
		return "", fmt.Errorf("%s has no %s server", r.mcpConfig, builtinMCPName)
	}
	headers := map[string]string{mcpserver.IdentityHeader: token}
	for k, v := range srv.Headers {
		headers[k] = v
	}
	srv.Headers = headers
	cfg.MCPServers[builtinMCPName] = srv
	dir := filepath.Join(filepath.Dir(r.mcpConfig), "chat-mcp")
	if err := os.MkdirAll(dir, 0o700); err != nil { //nolint:gosec // dir sits next to the server's own generated MCP config
		return "", err
	}
	path := filepath.Join(dir, id+".json")
	if err := writeMCPConfigFile(path, cfg); err != nil {
		return "", err
	}
	return path, nil
}

func (r *Runner) Bind(store *ChatStore, hub *Hub) {
	r.store = store
	r.hub = hub
}

func (r *Runner) SetSettings(fn func() LLMSettings) {
	r.settings = fn
}

// SetIdentitySigner gives each conversation's claude process its own
// chat/<conversation id> identity on the artex MCP server.
func (r *Runner) SetIdentitySigner(s *identity.Signer) {
	r.signer = s
}

// SetClaimReleaser sets how the runner ends a conversation's intent claims
// once its claude process exits. Each conversation has its own identity, so
// the exit means that holder is gone and other agents need not wait out the
// lease to take its intents over.
func (r *Runner) SetClaimReleaser(fn func(ctx context.Context, holder string) (int64, error)) {
	r.release = fn
}

// SetAlertPublisher sets how the runner passes its alerts to other
// processes, besides broadcasting them to this one's SSE clients.
// SetClaudeAccounts gives the runner the named accounts conversations may
// choose instead of the server's own login.
func (r *Runner) SetClaudeAccounts(s *ClaudeAccounts) {
	r.accounts = s
}

func (r *Runner) SetAlertPublisher(fn func(Alert)) {
	r.onAlert = fn
}

func (r *Runner) releaseClaims(id, reason string) {
	if r.release == nil || r.signer == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	holder := tools.IdentityHolder(conversationIdentity(id))
	n, err := r.release(ctx, holder)
	switch {
	case err != nil:
		slog.Warn("releasing intent claims of a conversation", "conversation", id, "reason", reason, "err", err)
	case n > 0:
		slog.Info("released intent claims of a conversation", "conversation", id, "reason", reason, "claims", n)
		al := ClaimsReleased{Holder: tools.OwnerLabel(holder), Count: n, Reason: reason, ConversationID: id}.Alert()
		publishGlobal(r.hub, al.Type, al.Data)
		if r.onAlert != nil {
			r.onAlert(al)
		}
	}
}

func conversationIdentity(id string) string {
	return "chat/" + id
}

func (r *Runner) Available() bool {
	_, err := exec.LookPath(r.claudeBin)
	return err == nil
}

func (r *Runner) Running(id string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	rc, ok := r.processes[id]
	return ok && !rc.exited.Load()
}

// processDone is closed when the conversation's running process ends, and
// nil when none runs.
func (r *Runner) processDone(id string) <-chan struct{} {
	r.mu.Lock()
	defer r.mu.Unlock()
	if rc := r.processes[id]; rc != nil {
		return rc.done
	}
	return nil
}

func (r *Runner) Start(ctx context.Context, id, model, agent, systemPrompt string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	for old := r.processes[id]; old != nil; old = r.processes[id] {
		if !old.exited.Load() {
			return nil
		}
		// Wait out the old pump's final writes so they cannot overwrite the new process's status.
		r.mu.Unlock()
		<-old.done
		r.mu.Lock()
	}
	if r.shuttingDown.Load() {
		return ErrShuttingDown
	}
	var settings LLMSettings
	if r.settings != nil {
		settings = r.settings()
	}
	maxConvs := r.maxConvs
	if settings.MaxConversations > 0 {
		maxConvs = settings.MaxConversations
	}
	if len(r.processes) >= maxConvs {
		return ErrRunnerAtCapacity
	}
	conv, err := r.store.Get(id)
	if err != nil {
		return err
	}
	baseEnv := os.Environ()
	if conv.AccountID != "" {
		if r.accounts == nil {
			return fmt.Errorf("claude account %s: %w", conv.AccountID, ErrClaudeAccountNotFound)
		}
		if baseEnv, err = r.accounts.Environ(baseEnv, conv.AccountID); err != nil {
			return fmt.Errorf("claude account %s: %w", conv.AccountID, err)
		}
	}

	maxTurns := 50
	if settings.MaxTurns > 0 {
		maxTurns = settings.MaxTurns
	}
	if model == "" && agent == "" {
		model = settings.MasterModel
	}
	if model == "" {
		model = settings.DefaultModel
	}
	workDir, err := r.workspace(id)
	if err != nil {
		return fmt.Errorf("create conversation workspace: %w", err)
	}
	if err := r.prepareShell(id); err != nil {
		return fmt.Errorf("write conversation shell: %w", err)
	}
	settingsFile, err := r.writeWorkspaceSettings(id)
	if err != nil {
		return fmt.Errorf("write conversation settings: %w", err)
	}
	mcpConfig := r.mcpConfig
	started := false
	defer func() {
		if !started {
			os.Remove(settingsFile) //nolint:gosec // settingsFile was just written by writeWorkspaceSettings
			if mcpConfig != r.mcpConfig {
				os.Remove(mcpConfig) //nolint:gosec // mcpConfig was just written by conversationMCPConfig
			}
		}
	}()
	if r.signer != nil {
		if mcpConfig, err = r.conversationMCPConfig(id); err != nil {
			return fmt.Errorf("write conversation mcp config: %w", err)
		}
	}

	args := []string{
		"-p",
		"--output-format", "stream-json",
		"--verbose",
		"--input-format", "stream-json",
		"--max-turns", strconv.Itoa(maxTurns),
		"--mcp-config", mcpConfig,
		"--strict-mcp-config",
		"--settings", settingsFile,
		"--disallowedTools", r.disallowedTools(),
		"--allowedTools", "mcp__artex__*",
	}
	args = append(args, r.shellArgs()...)
	args = append(args, r.extraTools...)
	args = append(args, r.configArgs()...)
	if model != "" {
		args = append(args, "--model", model)
	}
	if agent != "" {
		args = append(args, "--agent", agent)
	}
	if conv.SessionID != "" {
		args = append(args, "--resume", conv.SessionID)
	}
	env := append(r.shellEnv(id), r.configEnv()...)
	env = append(env, r.agentEnv(id)...)
	baseEnv = withoutEnv(baseEnv, func(name string) bool { return name == "OTEL_SERVICE_NAME" })
	if claudeTelemetryOn() {
		env = append(env, "OTEL_RESOURCE_ATTRIBUTES="+r.resourceAttributes(id, os.Getenv("OTEL_RESOURCE_ATTRIBUTES")))
	}
	if settings.SubagentModel != "" {
		env = append(env, "CLAUDE_CODE_SUBAGENT_MODEL="+settings.SubagentModel)
	}
	switch settings.Thinking {
	case "off":
		env = append(env, "MAX_THINKING_TOKENS=0")
	case "low", "medium", "high", "xhigh", "max":
		args = append(args, "--effort", settings.Thinking)
	}
	if settings.GlobalSystemPrompt != "" {
		args = append(args, "--system-prompt", settings.GlobalSystemPrompt)
	}
	var appendPrompts []string
	if systemPrompt != "" {
		appendPrompts = append(appendPrompts, systemPrompt)
	}
	if !r.shell.Capture {
		appendPrompts = append(appendPrompts, noCommandsNote)
	}
	switch settings.SubagentStrategy {
	case "parallel":
		appendPrompts = append(appendPrompts, "Dispatch independent subagent tasks in parallel when possible.")
		if settings.MaxParallelSubagents > 0 {
			appendPrompts = append(appendPrompts, fmt.Sprintf("Limit concurrent subagents to %d.", settings.MaxParallelSubagents))
		}
	case "sequential":
		appendPrompts = append(appendPrompts, "Run subagent tasks sequentially, one at a time.")
	case "per_agent":
		appendPrompts = append(appendPrompts, "Use each agent preset's configured model for subagents.")
	}
	// Claude Code keeps only the last --append-system-prompt, so they go in one.
	if len(appendPrompts) > 0 {
		args = append(args, "--append-system-prompt", strings.Join(appendPrompts, "\n\n"))
	}

	runCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	cmd := exec.CommandContext(runCtx, r.claudeBin, args...) //nolint:gosec // claudeBin is the operator's --claude-bin setting
	cmd.Dir = workDir
	cmd.Env = append(baseEnv, env...)
	setProcessGroup(cmd)
	cmd.Cancel = func() error { return killProcessGroup(cmd) }
	cmd.WaitDelay = stopGracePeriod
	stderr := &limitedBuffer{}
	cmd.Stderr = stderr
	stdin, err := cmd.StdinPipe()
	if err != nil {
		cancel()
		return err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		cancel()
		return err
	}
	if err := cmd.Start(); err != nil {
		cancel()
		return fmt.Errorf("start claude: %w", err)
	}
	started = true
	if _, err := r.store.Update(id, func(c *Conversation) {
		if c.Health == nil {
			c.Health = &ChatHealth{}
		}
		c.Health.RequestedModel, c.Health.Model, c.Health.ModelMismatch = model, "", false
		clearStaleHealth(c.Health, time.Now())
	}); err != nil {
		slog.Error("storing requested model", "conversation", id, "err", err)
	}

	rc := &runningConv{
		cmd:       cmd,
		mcpConfig: mcpConfig,
		settings:  settingsFile,
		stdin:     stdin,
		cancel:    cancel,
		sessionID: conv.SessionID,
		done:      make(chan struct{}),
		stderr:    stderr,
		started:   r.now(),
	}
	r.processes[id] = rc
	go r.pump(id, rc, stdout)
	r.publishStatus(id, "started")
	return nil
}

func (r *Runner) Send(id, message string) error {
	r.mu.Lock()
	rc := r.processes[id]
	r.mu.Unlock()
	if rc == nil || rc.exited.Load() {
		return ErrNotRunning
	}
	line, err := json.Marshal(map[string]any{
		"type": "user",
		"message": map[string]any{
			"role":    "user",
			"content": []map[string]string{{"type": "text", "text": message}},
		},
	})
	if err != nil {
		return err
	}
	// Set running first: a fast result written back before this returns
	// would otherwise have its idle or limited status overwritten.
	r.setStatus(id, ChatStatusRunning)
	if _, err := rc.stdin.Write(append(line, '\n')); err != nil {
		return fmt.Errorf("write to claude: %w", err)
	}
	return nil
}

// Stop is an operator's stop: it also cancels a scheduled resume and leaves
// the conversation idle, even one the runner marked limited.
func (r *Runner) Stop(id string) error {
	r.CancelResume(id)
	r.stopProcess(id)
	r.forceIdle(id)
	return nil
}

// stopProcess interrupts the conversation's process and waits for it to
// exit, killing it after stopGracePeriod. It leaves a limited status alone.
func (r *Runner) stopProcess(id string) {
	r.mu.Lock()
	rc := r.processes[id]
	r.mu.Unlock()
	if rc == nil {
		return
	}
	rc.stopping.Store(true)
	_ = interruptProcessGroup(rc.cmd)
	select {
	case <-rc.done:
	case <-time.After(stopGracePeriod):
		rc.cancel()
		<-rc.done
	}
}

// StopAll stops every conversation for shutdown and refuses new starts from
// then on. ctx's deadline bounds the wrap-up it first gives conversations in
// a turn; see shutdownWrapup. The processes are listed again after that
// wait, so none started in the meantime outlives serve.
func (r *Runner) StopAll(ctx context.Context) {
	r.shuttingDown.Store(true)
	if ids := r.runningIDs(); len(ids) > 0 {
		r.shutdownWrapup(ctx, ids)
	}
	r.mu.Lock()
	ids := make([]string, 0, len(r.processes))
	for id := range r.processes {
		ids = append(ids, id)
	}
	r.mu.Unlock()
	var wg sync.WaitGroup
	for _, id := range ids {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r.stopProcess(id)
		}()
	}
	wg.Wait()
	r.endShutdownRow(ctx)
}

// KillAll kills every conversation's process group at once, without the
// wrap-up and interrupt grace StopAll gives, for when their commands must
// stop now, and refuses new starts from then on. A later StopAll still
// ends the shutdown.
func (r *Runner) KillAll() {
	r.shuttingDown.Store(true)
	r.mu.Lock()
	rcs := make([]*runningConv, 0, len(r.processes))
	for _, rc := range r.processes {
		rcs = append(rcs, rc)
	}
	r.mu.Unlock()
	for _, rc := range rcs {
		rc.stopping.Store(true)
		rc.cancel()
	}
	for _, rc := range rcs {
		<-rc.done
	}
}

func (r *Runner) pump(id string, rc *runningConv, stdout io.Reader) {
	sc := bufio.NewScanner(stdout)
	sc.Buffer(nil, 16<<20)
	for sc.Scan() {
		r.handleLine(id, rc, sc.Bytes())
	}
	if err := sc.Err(); err != nil {
		slog.Error("reading claude output", "conversation", id, "err", err)
		rc.cancel()
	}
	err := rc.cmd.Wait()
	rc.exited.Store(true)
	r.releaseClaims(id, ReleaseExited)
	r.forgetActivity(id)
	if r.afterExit != nil {
		r.afterExit(id)
	}
	rc.cancel()
	os.Remove(rc.settings)
	if rc.mcpConfig != r.mcpConfig {
		os.Remove(rc.mcpConfig)
	}

	if err != nil && !rc.stopping.Load() {
		msg := rc.stderr.String()
		if msg == "" {
			msg = err.Error()
		}
		r.emit(id, ChatEvent{Kind: ChatKindError, Text: msg, IsError: true})
	}
	if _, err := r.store.Update(id, func(c *Conversation) {
		if c.Health != nil {
			clearStaleHealth(c.Health, time.Now())
		}
	}); err != nil && !errors.Is(err, ErrConversationNotFound) {
		slog.Error("clearing conversation health", "conversation", id, "err", err)
	}
	r.setStatus(id, ChatStatusIdle)

	r.mu.Lock()
	if r.processes[id] == rc {
		delete(r.processes, id)
	}
	r.mu.Unlock()
	r.publishStatus(id, "stopped")
	close(rc.done)
}

func (r *Runner) handleLine(id string, rc *runningConv, line []byte) {
	parsed, err := parseClaudeLine(line)
	if err != nil {
		slog.Debug("skipping unparseable claude line", "conversation", id, "err", err)
		return
	}
	if parsed.sessionID != "" && parsed.sessionID != rc.sessionID {
		rc.sessionID = parsed.sessionID
		sid := parsed.sessionID
		if _, err := r.store.Update(id, func(c *Conversation) { c.SessionID = sid }); err != nil {
			slog.Error("storing session id", "conversation", id, "err", err)
		}
	}
	switch {
	case parsed.model == "":
	case parsed.initModel:
		rc.model = ""
	case parsed.model == rc.model:
		parsed.model = ""
	default:
		rc.model = parsed.model
	}
	r.touch(id)
	if res := parsed.result; res != nil && res.Usage != nil {
		turn := costDelta(rc.lastCost, res.Usage.CostUSD)
		rc.lastCost = res.Usage.CostUSD
		res.Usage.TurnCostUSD = &turn
	}
	rateLimitChanged, stuck := r.observe(id, parsed)
	if rateLimitChanged {
		r.emit(id, ChatEvent{Kind: ChatKindRateLimit, RateLimit: parsed.rateLimit})
	}
	for _, ev := range parsed.events {
		r.emit(id, ev)
	}
	if !rc.toolResulted.Load() && slices.ContainsFunc(parsed.events, func(ev ChatEvent) bool { return ev.Kind == ChatKindToolResult }) {
		defer rc.toolResulted.Store(true)
	}
	if stuck {
		r.releaseClaims(id, ReleaseStuck)
	}
	if parsed.rateLimit != nil {
		hold := ""
		if !rc.readUsage.Load() {
			hold = id
		}
		r.wrapupRateLimit(hold, parsed.rateLimit)
		rc.readUsage.Store(true)
	}
	if parsed.result != nil {
		r.wrapupResult(id, parsed.result)
	}
}

// stuckErrorResults is how many error results in a row mark a conversation
// as stuck, so its intent claims are released before the process exits.
const stuckErrorResults = 3

// observe folds a line's degraded-agent signals into the conversation's
// health and, at the end of a turn, its status. It reports whether the rate
// limit status changed and whether the conversation is now stuck.
func (r *Runner) observe(id string, p parsedLine) (rateLimitChanged, stuck bool) {
	if p.model == "" && p.rateLimit == nil && p.retry == nil && p.refusal == "" && p.fallback == nil && p.result == nil {
		return false, false
	}
	var status string
	var changed bool
	_, err := r.store.Update(id, func(c *Conversation) {
		if c.Health == nil {
			c.Health = &ChatHealth{}
		}
		h := c.Health
		before, beforeStatus := *h, c.Status
		defer func() { changed = c.Status != beforeStatus || !reflect.DeepEqual(before, *h) }()
		if p.model != "" {
			h.Model = p.model
			h.ModelMismatch = modelMismatch(h.RequestedModel, p.model)
			// init names the requested model even while a fallback is in
			// effect, so only a message can show the session moved on.
			if h.Fallback != nil && !p.initModel && p.model != h.Fallback.FallbackModel {
				h.Fallback = nil
			}
		}
		if p.fallback != nil {
			h.Fallback = p.fallback
		}
		if rl := p.rateLimit; rl != nil {
			rateLimitChanged = h.RateLimit == nil || h.RateLimit.Status != rl.Status || h.RateLimit.RateLimitType != rl.RateLimitType
			h.RateLimit = rl
		}
		if p.retry != nil {
			h.APIRetries++
			h.LastRetryError = p.retry.APIError
		}
		if p.refusal != "" {
			h.Refusal = p.refusal
		}
		res := p.result
		if res == nil {
			status = c.Status
			return
		}
		h.APIRetries, h.LastRetryError = 0, ""
		if res.IsError {
			h.ErrorResults++
			h.TerminalReason, h.APIError = res.TerminalReason, res.APIError
		} else {
			h.ErrorResults = 0
			h.TerminalReason, h.APIError, h.Refusal = "", "", ""
			if h.RateLimit != nil && h.RateLimit.Status == "rejected" {
				h.RateLimit = nil
			}
		}
		c.Status = ChatStatusIdle
		if res.APIError == "usage_limit_reached" {
			c.Status = ChatStatusLimited
		}
		status = c.Status
		stuck = (c.Status == ChatStatusLimited && beforeStatus != ChatStatusLimited) || h.ErrorResults == stuckErrorResults
	})
	if err != nil {
		if !errors.Is(err, ErrConversationNotFound) {
			slog.Error("updating conversation health", "conversation", id, "err", err)
		}
		return false, false
	}
	if changed {
		r.publishStatus(id, status)
	}
	return rateLimitChanged, stuck
}

// clearStaleHealth drops signals that describe a process or limit window that
// is over: retries of a turn that no longer runs, and a rate limit whose reset
// time has passed.
func clearStaleHealth(h *ChatHealth, now time.Time) {
	h.APIRetries, h.LastRetryError = 0, ""
	if h.RateLimit != nil && h.RateLimit.ResetsAt > 0 && h.RateLimit.ResetsAt <= now.Unix() {
		h.RateLimit = nil
	}
}

func (r *Runner) emit(id string, ev ChatEvent) {
	emitChatEvent(r.store, r.hub, id, ev)
}

func (r *Runner) setStatus(id, status string) {
	var changed bool
	_, err := r.store.Update(id, func(c *Conversation) {
		if status == ChatStatusIdle && (c.Status == ChatStatusLimited || c.Status == ChatStatusHeld) {
			return
		}
		changed = c.Status != status
		c.Status = status
	})
	if err != nil {
		if !errors.Is(err, ErrConversationNotFound) {
			slog.Error("updating conversation status", "conversation", id, "err", err)
		}
		return
	}
	if changed {
		r.publishStatus(id, status)
	}
}

// forceIdle sets a stopped conversation idle, limited and held included,
// dropping a held message.
func (r *Runner) forceIdle(id string) {
	var changed bool
	_, err := r.store.Update(id, func(c *Conversation) {
		changed = c.Status != ChatStatusIdle
		c.Status = ChatStatusIdle
		c.HeldMessage = ""
	})
	if err != nil {
		if !errors.Is(err, ErrConversationNotFound) {
			slog.Error("updating conversation status", "conversation", id, "err", err)
		}
		return
	}
	if changed {
		r.publishStatus(id, ChatStatusIdle)
	}
}

func (r *Runner) publishStatus(id, status string) {
	publishGlobal(r.hub, "conversation_status", map[string]string{"id": id, "status": status})
}

func publishGlobal(hub *Hub, eventType string, data any) {
	payload, err := json.Marshal(map[string]any{"type": eventType, "data": data})
	if err != nil {
		return
	}
	hub.Publish(globalTopic, payload)
}

func chatTopic(id string) string {
	return "chat:" + id
}

func emitChatEvent(store *ChatStore, hub *Hub, id string, ev ChatEvent) {
	saved, err := store.AppendEvent(id, ev)
	if err != nil {
		slog.Error("appending chat event", "conversation", id, "err", err)
		return
	}
	payload, err := json.Marshal(saved)
	if err != nil {
		return
	}
	hub.Publish(chatTopic(id), payload)
}

type parsedLine struct {
	sessionID string
	model     string
	initModel bool
	fallback  *ChatModelFallback
	rateLimit *ChatRateLimit
	retry     *ChatEvent
	refusal   string
	result    *ChatEvent
	events    []ChatEvent
}

type claudeLine struct {
	Type            string `json:"type"`
	Subtype         string `json:"subtype"`
	SessionID       string `json:"session_id"`
	ParentToolUseID string `json:"parent_tool_use_id"`
	Message         struct {
		Content     json.RawMessage `json:"content"`
		Model       json.RawMessage `json:"model"`
		StopReason  json.RawMessage `json:"stop_reason"`
		StopDetails json.RawMessage `json:"stop_details"`
	} `json:"message"`
	RateLimitInfo  json.RawMessage `json:"rate_limit_info"`
	TerminalReason json.RawMessage `json:"terminal_reason"`
	APIError       json.RawMessage `json:"api_error"`
	APIErrorStatus json.RawMessage `json:"api_error_status"`
	APIErrorType   json.RawMessage `json:"api_error_type"`
	IsError        bool            `json:"is_error"`
	Result         string          `json:"result"`
	DurationMS     int64           `json:"duration_ms"`
	NumTurns       int             `json:"num_turns"`
	TotalCostUSD   float64         `json:"total_cost_usd"`
	Usage          struct {
		InputTokens         int `json:"input_tokens"`
		OutputTokens        int `json:"output_tokens"`
		CacheReadTokens     int `json:"cache_read_input_tokens"`
		CacheCreationTokens int `json:"cache_creation_input_tokens"`
	} `json:"usage"`
}

type claudeBlock struct {
	Type      string          `json:"type"`
	Text      string          `json:"text"`
	Thinking  string          `json:"thinking"`
	ID        string          `json:"id"`
	Name      string          `json:"name"`
	Input     json.RawMessage `json:"input"`
	ToolUseID string          `json:"tool_use_id"`
	Content   json.RawMessage `json:"content"`
	IsError   bool            `json:"is_error"`
}

func parseClaudeLine(line []byte) (parsedLine, error) {
	var l claudeLine
	if err := json.Unmarshal(line, &l); err != nil {
		return parsedLine{}, err
	}
	var out parsedLine
	switch l.Type {
	case "system":
		switch l.Subtype {
		case "init":
			out.sessionID = l.SessionID
			var init struct {
				Model json.RawMessage `json:"model"`
			}
			if json.Unmarshal(line, &init) == nil {
				out.model = rawString(init.Model)
				out.initModel = true
			}
		case "api_retry":
			out.retry = parseAPIRetry(line)
			if out.retry != nil {
				out.events = append(out.events, *out.retry)
			}
		case "model_refusal_fallback":
			out.fallback = parseModelFallback(line)
			if out.fallback != nil {
				out.events = append(out.events, ChatEvent{Kind: ChatKindModelFallback, Text: out.fallback.Reason, Fallback: out.fallback})
			}
		case "informational":
			var n struct {
				Content json.RawMessage `json:"content"`
			}
			if json.Unmarshal(line, &n) == nil {
				if text := rawString(n.Content); text != "" {
					out.events = append(out.events, ChatEvent{Kind: ChatKindNotice, Text: text})
				}
			}
		}
	case "rate_limit_event":
		out.rateLimit = parseRateLimitInfo(l.RateLimitInfo)
	case "assistant", "user":
		if l.Type == "assistant" {
			// A subagent can run on another model than the conversation's.
			if m := rawString(l.Message.Model); m != syntheticModel && l.ParentToolUseID == "" {
				out.model = m
			}
			if rawString(l.Message.StopReason) == "refusal" {
				out.refusal = refusalCategory(l.Message.StopDetails)
			}
		}
		var blocks []claudeBlock
		if json.Unmarshal(l.Message.Content, &blocks) != nil {
			return out, nil
		}
		for _, b := range blocks {
			switch b.Type {
			case "text":
				if l.Type == "assistant" {
					out.events = append(out.events, ChatEvent{Kind: ChatKindText, Text: b.Text})
				}
			case "thinking":
				out.events = append(out.events, ChatEvent{Kind: ChatKindThinking, Text: b.Thinking})
			case "tool_use":
				out.events = append(out.events, ChatEvent{Kind: ChatKindToolUse, ToolID: b.ID, ToolName: b.Name, Input: b.Input})
			case "tool_result":
				out.events = append(out.events, ChatEvent{Kind: ChatKindToolResult, ToolID: b.ToolUseID, Text: flattenContent(b.Content), IsError: b.IsError})
			}
		}
		for i := range out.events {
			out.events[i].ParentToolUseID = l.ParentToolUseID
		}
	case "result":
		out.sessionID = l.SessionID
		ev := ChatEvent{
			Kind:           ChatKindResult,
			Text:           l.Result,
			IsError:        l.IsError,
			TerminalReason: rawString(l.TerminalReason),
			APIError:       rawString(l.APIError),
			APIErrorStatus: rawInt(l.APIErrorStatus),
			APIErrorType:   rawString(l.APIErrorType),
			Usage: &ChatUsage{
				InputTokens:         l.Usage.InputTokens,
				OutputTokens:        l.Usage.OutputTokens,
				CacheReadTokens:     l.Usage.CacheReadTokens,
				CacheCreationTokens: l.Usage.CacheCreationTokens,
				CostUSD:             l.TotalCostUSD,
				DurationMS:          l.DurationMS,
				NumTurns:            l.NumTurns,
			},
		}
		out.result = &ev
		out.events = append(out.events, ev)
	}
	return out, nil
}

// parseRateLimitInfo reads a rate_limit_event's rate_limit_info. Several of
// its fields are undocumented, so a field of an unexpected shape is dropped
// rather than failing the line.
func parseRateLimitInfo(raw json.RawMessage) *ChatRateLimit {
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil {
		return nil
	}
	var rl ChatRateLimit
	if json.Unmarshal(fields["status"], &rl.Status) != nil || rl.Status == "" {
		return nil
	}
	_ = json.Unmarshal(fields["rateLimitType"], &rl.RateLimitType)
	var util float64
	if json.Unmarshal(fields["utilization"], &util) == nil {
		rl.Utilization = &util
	}
	rl.ResetsAt = int64(rawInt(fields["resetsAt"]))
	var windows map[string]json.RawMessage
	if json.Unmarshal(fields["unifiedWindows"], &windows) == nil {
		for name, w := range windows {
			var wf map[string]json.RawMessage
			var cw ChatRateWindow
			if json.Unmarshal(w, &wf) != nil || json.Unmarshal(wf["utilization"], &cw.Utilization) != nil {
				continue
			}
			cw.ResetsAt = int64(rawInt(wf["resetsAt"]))
			_ = json.Unmarshal(wf["status"], &cw.Status)
			if rl.Windows == nil {
				rl.Windows = make(map[string]ChatRateWindow)
			}
			rl.Windows[name] = cw
		}
	}
	return &rl
}

func parseAPIRetry(line []byte) *ChatEvent {
	var r struct {
		Attempt      json.RawMessage `json:"attempt"`
		MaxRetries   json.RawMessage `json:"max_retries"`
		RetryDelayMS json.RawMessage `json:"retry_delay_ms"`
		ErrorStatus  json.RawMessage `json:"error_status"`
		Error        json.RawMessage `json:"error"`
	}
	if json.Unmarshal(line, &r) != nil {
		return nil
	}
	delay := time.Duration(rawInt(r.RetryDelayMS)) * time.Millisecond
	return &ChatEvent{
		Kind:           ChatKindAPIRetry,
		Text:           fmt.Sprintf("API retry %d/%d in %s", rawInt(r.Attempt), rawInt(r.MaxRetries), delay),
		APIError:       rawString(r.Error),
		APIErrorStatus: rawInt(r.ErrorStatus),
	}
}

func parseModelFallback(line []byte) *ChatModelFallback {
	var f struct {
		OriginalModel json.RawMessage `json:"original_model"`
		FallbackModel json.RawMessage `json:"fallback_model"`
		Scope         json.RawMessage `json:"scope"`
		Category      json.RawMessage `json:"api_refusal_category"`
		Content       json.RawMessage `json:"content"`
	}
	if json.Unmarshal(line, &f) != nil {
		return nil
	}
	fb := &ChatModelFallback{
		OriginalModel: rawString(f.OriginalModel),
		FallbackModel: rawString(f.FallbackModel),
		Category:      rawString(f.Category),
		Scope:         rawString(f.Scope),
		Reason:        rawString(f.Content),
	}
	if fb.FallbackModel == "" {
		return nil
	}
	return fb
}

// rawString and rawInt read optional stream-json fields leniently, so a field
// of an unexpected type reads as empty instead of failing the whole line.
func rawString(raw json.RawMessage) string {
	var s string
	if json.Unmarshal(raw, &s) != nil {
		return ""
	}
	return s
}

func rawInt(raw json.RawMessage) int {
	var f float64
	if json.Unmarshal(raw, &f) != nil {
		return 0
	}
	return int(f)
}

func refusalCategory(raw json.RawMessage) string {
	var d struct {
		Category string `json:"category"`
	}
	if json.Unmarshal(raw, &d) == nil && d.Category != "" {
		return d.Category
	}
	return "unspecified"
}

// syntheticModel is the model claude puts on assistant messages it writes
// itself, such as an API error notice.
const syntheticModel = "<synthetic>"

var modelFamilies = map[string]bool{"opus": true, "sonnet": true, "haiku": true, "fable": true, "mythos": true}

// modelMismatch reports whether claude runs a model other than the one
// requested. An alias is compared by family and a full claude- ID by
// equality, ignoring a context suffix such as [1m]. A request it cannot
// resolve, or a model name that is not a claude- ID (as a gateway may
// report), is never flagged.
func modelMismatch(requested, actual string) bool {
	trim := func(m string) string {
		m, _, _ = strings.Cut(strings.ToLower(strings.TrimSpace(m)), "[")
		return m
	}
	req, act := trim(requested), trim(actual)
	rest, ok := strings.CutPrefix(act, "claude-")
	if req == "" || !ok {
		return false
	}
	if modelFamilies[req] {
		family, _, _ := strings.Cut(rest, "-")
		return family != req
	}
	if strings.HasPrefix(req, "claude-") {
		return req != act
	}
	return false
}

func flattenContent(raw json.RawMessage) string {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s
	}
	var parts []struct {
		Text string `json:"text"`
	}
	if json.Unmarshal(raw, &parts) != nil {
		return string(raw)
	}
	var b bytes.Buffer
	for _, p := range parts {
		b.WriteString(p.Text)
	}
	return b.String()
}
