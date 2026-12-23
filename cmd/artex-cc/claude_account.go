package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"
	"text/tabwriter"

	"golang.org/x/term"

	"github.com/SREsAreHumanToo/ARTEX-CC/api"
	"github.com/SREsAreHumanToo/ARTEX-CC/store"
)

const maxAPIKeyInput = 4 << 10

func cmdClaudeAccount(args []string) {
	os.Exit(runClaudeAccount(args, os.Getenv, os.Stdin, os.Stdout, os.Stderr))
}

func claudeAccountUsage(w io.Writer) {
	fmt.Fprintln(w, "usage: artex-cc claude-account <command> [flags]")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "  add LABEL  Add an account: sign in to claude in this terminal, or store a Console API key with --api-key")
	fmt.Fprintln(w, "  list       List the accounts")
	fmt.Fprintln(w, "  status     Check the login of one account, or of all, with claude auth status")
	fmt.Fprintln(w, "  remove ID  Sign an account out and remove it")
}

func runClaudeAccount(args []string, getenv func(string) string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		claudeAccountUsage(stderr)
		return 1
	}
	switch args[0] {
	case "add":
		return claudeAccountAdd(args[1:], getenv, stdin, stdout, stderr)
	case "list":
		return claudeAccountList(args[1:], getenv, stdout, stderr)
	case "status":
		return claudeAccountStatus(args[1:], getenv, stdout, stderr)
	case "remove":
		return claudeAccountRemove(args[1:], getenv, stdout, stderr)
	case "-h", "--help", "help":
		claudeAccountUsage(stderr)
		return 0
	default:
		fmt.Fprintf(stderr, "unknown claude-account command: %s\n", args[0])
		claudeAccountUsage(stderr)
		return 1
	}
}

// parseInterspersed parses flags given before and after positional
// arguments, as in add LABEL --console, and returns the positionals.
func parseInterspersed(fs *flag.FlagSet, args []string, stderr io.Writer) ([]string, int, bool) {
	var pos []string
	for {
		if code, ok := parseFlags(fs, args, stderr); !ok {
			return nil, code, false
		}
		if fs.NArg() == 0 {
			return pos, 0, true
		}
		pos = append(pos, fs.Arg(0))
		args = fs.Args()[1:]
	}
}

type claudeAccountFlags struct {
	dataDir   *string
	claudeBin *string
}

func addClaudeAccountFlags(fs *flag.FlagSet, withBin bool) claudeAccountFlags {
	f := claudeAccountFlags{dataDir: fs.String("data", ".", "data directory of the server that uses the accounts")}
	if withBin {
		f.claudeBin = fs.String("claude-bin", "", "path to the claude CLI binary (or ARTEX_CLAUDE_BIN env, default claude)")
	}
	return f
}

func (f claudeAccountFlags) bin(getenv func(string) string) string {
	if f.claudeBin != nil && *f.claudeBin != "" {
		return *f.claudeBin
	}
	if v := getenv("ARTEX_CLAUDE_BIN"); v != "" {
		return v
	}
	return "claude"
}

func (f claudeAccountFlags) open(getenv func(string) string) (*api.ClaudeAccounts, error) {
	if err := requireDataDir(*f.dataDir); err != nil {
		return nil, err
	}
	keys, err := store.LoadCredentialKeys(getenv)
	if err != nil {
		return nil, err
	}
	return api.NewClaudeAccounts(*f.dataDir, keys), nil
}

func claudeAccountAdd(args []string, getenv func(string) string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("claude-account add", flag.ContinueOnError)
	f := addClaudeAccountFlags(fs, true)
	email := fs.String("email", "", "fill in this email address on the login page")
	console := fs.Bool("console", false, "sign in to an Anthropic Console account (API usage billing) instead of a Claude subscription")
	sso := fs.Bool("sso", false, "sign in with SSO")
	apiKey := fs.Bool("api-key", false, "store a Console API key instead of signing in, read from stdin or prompted for")
	relay := fs.Bool("callback-relay", false, "relay the browser's localhost callback from this machine's other addresses to claude, for a container that publishes the login ports")
	pos, code, ok := parseInterspersed(fs, args, stderr)
	if !ok {
		return code
	}
	if len(pos) != 1 {
		fmt.Fprintln(stderr, "usage: artex-cc claude-account add LABEL [--email X] [--console] [--sso] [--callback-relay] [--api-key] [--data DIR]")
		return 2
	}
	if *apiKey && *relay {
		fmt.Fprintln(stderr, "--api-key does not sign in, so it takes no --callback-relay")
		return 2
	}
	if *apiKey && (*email != "" || *console || *sso) {
		fmt.Fprintln(stderr, "--api-key stores a key and does not sign in, so it takes no --email, --console or --sso")
		return 2
	}
	accounts, err := f.open(getenv)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	bin := f.bin(getenv)
	if *apiKey {
		return addAPIKeyAccount(accounts, bin, pos[0], stdin, stdout, stderr)
	}

	acct, err := accounts.Create(pos[0], api.ClaudeAccountLogin)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	loginArgs := []string{"auth", "login"}
	if *console {
		loginArgs = append(loginArgs, "--console")
	}
	if *sso {
		loginArgs = append(loginArgs, "--sso")
	}
	if *email != "" {
		loginArgs = append(loginArgs, "--email", *email)
	}
	env, err := accounts.Environ(api.WithoutProxyEnv(os.Environ()), acct.ID)
	if err != nil {
		accounts.Remove(acct.ID) //nolint:errcheck
		fmt.Fprintln(stderr, err)
		return 1
	}
	if *relay {
		b, err := api.NewLoginBrowser()
		if err != nil {
			accounts.Remove(acct.ID) //nolint:errcheck
			fmt.Fprintln(stderr, err)
			return 1
		}
		defer b.Close()
		env = append(env, "BROWSER="+b.Path)
		watchCtx, stopWatch := context.WithCancel(context.Background())
		defer stopWatch()
		go relayLoginCallback(watchCtx, b, stderr)
	}
	fmt.Fprintf(stderr, "Signing in to claude for account %s. The login is kept in %s.\n\n", acct.ID, accounts.Dir(acct.ID))
	cmd := exec.Command(bin, loginArgs...) //nolint:gosec // bin is the operator's --claude-bin setting
	cmd.Env = env
	cmd.Stdin, cmd.Stdout, cmd.Stderr = stdin, stdout, stderr
	// Ctrl-C reaches claude through the terminal and a SIGTERM or SIGHUP is
	// passed on; this process stays to remove the account the interrupted
	// login leaves empty.
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	if err = cmd.Start(); err == nil {
		go func() {
			for s := range signals {
				if s != os.Interrupt {
					cmd.Process.Signal(s) //nolint:errcheck
				}
			}
		}()
		err = cmd.Wait()
	}
	signal.Stop(signals)
	close(signals)
	if err != nil {
		accounts.Remove(acct.ID) //nolint:errcheck
		fmt.Fprintf(stderr, "\nclaude auth login failed: %v; account %s removed\n", err, acct.ID)
		return 1
	}
	id := acct.ID
	acct, err = accounts.CheckStatus(context.Background(), bin, id)
	if err != nil || !acct.LoggedIn {
		accounts.Remove(id) //nolint:errcheck
		fmt.Fprintf(stderr, "\nclaude reports no login for account %s (%s); account removed\n", id, statusText(acct))
		return 1
	}
	fmt.Fprintf(stdout, "\nAdded Claude account %s (%s): %s\n", acct.ID, acct.Label, statusText(acct))
	return 0
}

// relayLoginCallback waits for claude to open the authorize URL, starts
// relaying its callback port and prints the URL.
func relayLoginCallback(ctx context.Context, b *api.LoginBrowser, stderr io.Writer) {
	authorize, err := b.WaitURL(ctx)
	if err != nil {
		return
	}
	port, err := api.CallbackPort(authorize)
	if err == nil {
		err = b.Relay(port)
	}
	if err != nil {
		fmt.Fprintf(stderr, "\ncallback relay: %v; paste the code instead\n", err)
		return
	}
	fmt.Fprintf(stderr, "\nOpen this address in a browser on the Docker host (or through ssh -L %d:127.0.0.1:%d to it); the sign-in returns to claude by itself:\n%s\n\n", port, port, authorize)
}

func readAPIKey(stdin io.Reader, stderr io.Writer) (string, error) {
	if f, ok := stdin.(*os.File); ok && term.IsTerminal(int(f.Fd())) {
		fmt.Fprint(stderr, "Anthropic API key (input hidden): ")
		key, err := term.ReadPassword(int(f.Fd()))
		fmt.Fprintln(stderr)
		return string(key), err
	}
	key, err := io.ReadAll(io.LimitReader(stdin, maxAPIKeyInput))
	return string(key), err
}

func addAPIKeyAccount(accounts *api.ClaudeAccounts, bin, label string, stdin io.Reader, stdout, stderr io.Writer) int {
	key, err := readAPIKey(stdin, stderr)
	if err != nil {
		fmt.Fprintf(stderr, "reading the API key: %v\n", err)
		return 1
	}
	acct, err := accounts.Create(label, api.ClaudeAccountAPIKey)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if err := accounts.SetAPIKey(acct.ID, key); err != nil {
		accounts.Remove(acct.ID) //nolint:errcheck
		fmt.Fprintln(stderr, err)
		return 1
	}
	if !accounts.Encrypted() {
		fmt.Fprintln(stderr, "warning: ARTEX_CREDENTIAL_KEY is not set, so the key is stored in plaintext")
	}
	if checked, err := accounts.CheckStatus(context.Background(), bin, acct.ID); err == nil {
		acct = checked
	}
	fmt.Fprintf(stdout, "Added Claude account %s (%s): %s\n", acct.ID, acct.Label, statusText(acct))
	return 0
}

func statusText(a api.ClaudeAccount) string {
	switch {
	case a.CheckedAt == "":
		return "not checked"
	case a.StatusError != "":
		return a.StatusError
	case !a.LoggedIn:
		return "not logged in"
	}
	parts := []string{a.AuthMethod}
	for _, p := range []string{a.SubscriptionType, a.Email, a.OrgName} {
		if p != "" {
			parts = append(parts, p)
		}
	}
	return "logged in, " + strings.Join(parts, ", ")
}

func printClaudeAccounts(w io.Writer, accounts []api.ClaudeAccount) {
	if len(accounts) == 0 {
		fmt.Fprintln(w, "No Claude accounts. Conversations use the host account, the server's own login.")
		return
	}
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tLABEL\tKIND\tSTATUS\tCHECKED")
	for _, a := range accounts {
		checked := a.CheckedAt
		if checked == "" {
			checked = "-"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", a.ID, a.Label, a.Kind, statusText(a), checked)
	}
	tw.Flush()
}

func claudeAccountList(args []string, getenv func(string) string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("claude-account list", flag.ContinueOnError)
	f := addClaudeAccountFlags(fs, false)
	asJSON := fs.Bool("json", false, "print JSON")
	pos, code, ok := parseInterspersed(fs, args, stderr)
	if !ok {
		return code
	}
	if len(pos) > 0 {
		fmt.Fprintf(stderr, "unexpected argument: %s\n", pos[0])
		return 2
	}
	accounts, err := f.open(getenv)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	list, err := accounts.List()
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		enc.Encode(list) //nolint:errcheck
		return 0
	}
	printClaudeAccounts(stdout, list)
	return 0
}

func claudeAccountStatus(args []string, getenv func(string) string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("claude-account status", flag.ContinueOnError)
	f := addClaudeAccountFlags(fs, true)
	pos, code, ok := parseInterspersed(fs, args, stderr)
	if !ok {
		return code
	}
	if len(pos) > 1 {
		fmt.Fprintf(stderr, "unexpected argument: %s\n", pos[1])
		return 2
	}
	accounts, err := f.open(getenv)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	ids := pos
	if len(ids) == 0 {
		list, err := accounts.List()
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		for _, a := range list {
			ids = append(ids, a.ID)
		}
	}
	var checked []api.ClaudeAccount
	for _, id := range ids {
		a, err := accounts.CheckStatus(context.Background(), f.bin(getenv), id)
		if err != nil {
			fmt.Fprintf(stderr, "%s: %v\n", id, err)
			return 1
		}
		checked = append(checked, a)
	}
	printClaudeAccounts(stdout, checked)
	return 0
}

func claudeAccountRemove(args []string, getenv func(string) string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("claude-account remove", flag.ContinueOnError)
	f := addClaudeAccountFlags(fs, true)
	pos, code, ok := parseInterspersed(fs, args, stderr)
	if !ok {
		return code
	}
	if len(pos) != 1 {
		fmt.Fprintln(stderr, "usage: artex-cc claude-account remove ID [--data DIR]")
		return 2
	}
	id := pos[0]
	accounts, err := f.open(getenv)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if _, err := accounts.Get(id); err != nil {
		fmt.Fprintf(stderr, "%s: %v\n", id, err)
		return 1
	}
	if err := api.CheckClaudeAccountRemovable(*f.dataDir, id); err != nil {
		if errors.Is(err, api.ErrClaudeAccountInUse) {
			fmt.Fprintf(stderr, "%s: %v\n", id, err)
			return 1
		}
		fmt.Fprintf(stderr, "%s: checking conversations and settings: %v\n", id, err)
		return 1
	}
	if err := accounts.Logout(context.Background(), f.bin(getenv), id); err != nil {
		fmt.Fprintf(stderr, "warning: claude auth logout failed (%v); removing the account anyway\n", err)
	}
	if err := accounts.Remove(id); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	fmt.Fprintf(stdout, "Removed Claude account %s\n", id)
	return 0
}
