package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"text/tabwriter"

	"github.com/SREsAreHumanToo/ARTEX-CC/api"
	"github.com/SREsAreHumanToo/ARTEX-CC/store"
)

func cmdCredentials(args []string) {
	os.Exit(runCredentials(args, os.Getenv, os.Stdout, os.Stderr))
}

func credentialsUsage(w io.Writer) {
	fmt.Fprintln(w, "usage: artex-cc credentials <command> [flags]")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "  rekey  Encrypt every stored password and Claude account API key with ARTEX_CREDENTIAL_KEY")
}

func runCredentials(args []string, getenv func(string) string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		credentialsUsage(stderr)
		return 1
	}
	switch args[0] {
	case "rekey":
		return credentialsRekey(args[1:], getenv, stdout, stderr)
	case "-h", "--help", "help":
		credentialsUsage(stderr)
		return 0
	default:
		fmt.Fprintf(stderr, "unknown credentials command: %s\n", args[0])
		credentialsUsage(stderr)
		return 1
	}
}

func credentialsRekey(args []string, getenv func(string) string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("credentials rekey", flag.ContinueOnError)
	pg := pgDSN(fs)
	dataDir := fs.String("data", ".", "data directory of the server, holding the API keys of its Claude accounts")
	dryRun := fs.Bool("dry-run", false, "count what would be re-encrypted without changing anything")
	if code, ok := parseFlags(fs, args, stderr); !ok {
		return code
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "unexpected argument: %s\n", fs.Arg(0))
		return 2
	}
	keys, err := store.LoadCredentialKeys(getenv)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if keys.Current == nil {
		fmt.Fprintln(stderr, "ARTEX_CREDENTIAL_KEY is not set: set it to the key to encrypt with")
		return 1
	}
	if err := requireDataDir(*dataDir); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	dsn := *pg
	if dsn == "" {
		dsn = getenv("ARTEX_PG")
	}
	if dsn == "" {
		fmt.Fprintln(stderr, "--pg or ARTEX_PG is required")
		return 1
	}
	ctx := context.Background()
	s, err := store.OpenExisting(ctx, dsn)
	if errors.Is(err, store.ErrSchemaMismatch) {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if err != nil {
		fmt.Fprintf(stderr, "failed to open store: %v\n", err)
		return 1
	}
	defer s.Close()
	s.SetCredentialKeys(keys)
	accounts := api.NewClaudeAccounts(*dataDir, keys)
	if !*dryRun {
		release, err := s.LockRekey(ctx)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		defer release()
	}

	apiKeys, err := accounts.StoredAPIKeys()
	if err != nil {
		fmt.Fprintf(stderr, "reading the Claude account API keys: %v\n", err)
		return 1
	}
	copied, err := s.CopiedSecrets(ctx, apiKeys)
	if err != nil {
		fmt.Fprintf(stderr, "reading the stored credentials: %v\n", err)
		return 1
	}
	passwords, err := s.RekeyCredentials(ctx, copied, *dryRun)
	if err != nil {
		fmt.Fprintf(stderr, "stopped before the last stored credential: %v\nNothing is lost: run the command again with the same keys to continue.\n", err)
		return 1
	}
	accountKeys, err := accounts.RekeyAPIKeys(copied, *dryRun)
	if err != nil {
		fmt.Fprintf(stderr, "reading the Claude account API keys: %v\n", err)
		return 1
	}

	fmt.Fprintf(stdout, "ARTEX_CREDENTIAL_KEY has key id %s.\n", store.CredentialKeyID(keys.Current))
	if keys.Previous != nil {
		fmt.Fprintf(stdout, "ARTEX_CREDENTIAL_KEY_PREVIOUS has key id %s.\n", store.CredentialKeyID(keys.Previous))
	}
	_, err = os.Stat(accounts.Dir(""))
	noAccounts := errors.Is(err, os.ErrNotExist)
	if noAccounts {
		fmt.Fprintf(stdout, "%s does not exist, so no API keys were checked.\n\n", accounts.Dir(""))
	} else {
		fmt.Fprintf(stdout, "Claude account API keys are those in %s.\n\n", accounts.Dir(""))
	}
	tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "FOUND\tPASSWORDS\tAPI KEYS")
	fmt.Fprintf(tw, "encrypted with ARTEX_CREDENTIAL_KEY\t%d\t%d\n", passwords.Current, accountKeys.Current)
	fmt.Fprintf(tw, "encrypted with ARTEX_CREDENTIAL_KEY, old format\t%d\t%d\n", passwords.OldFormat, accountKeys.OldFormat)
	fmt.Fprintf(tw, "encrypted with ARTEX_CREDENTIAL_KEY_PREVIOUS\t%d\t%d\n", passwords.PreviousKey, accountKeys.PreviousKey)
	fmt.Fprintf(tw, "plaintext\t%d\t%d\n", passwords.Plaintext, accountKeys.Plaintext)
	fmt.Fprintf(tw, "cannot be re-encrypted\t%d\t%d\n", len(passwords.Problems), len(accountKeys.Problems))
	tw.Flush()
	fmt.Fprintln(stdout)

	previous := passwords.PreviousKey + accountKeys.PreviousKey
	stale := previous + passwords.OldFormat + accountKeys.OldFormat + passwords.Plaintext + accountKeys.Plaintext
	if *dryRun {
		fmt.Fprintf(stdout, "Dry run: nothing was changed. %d to re-encrypt.\n", stale)
	} else {
		fmt.Fprintf(stdout, "Re-encrypted %d.\n", stale)
	}
	problems := append(passwords.Problems, accountKeys.Problems...)
	// Only an earlier version writes the old format, and it cannot have used a
	// key generated for this rotation.
	swapped := keys.Previous != nil && previous == 0 && passwords.OldFormat+accountKeys.OldFormat > 0
	if swapped {
		fmt.Fprintln(stdout, "The two variables look swapped: an earlier version used ARTEX_CREDENTIAL_KEY, and nothing is encrypted with ARTEX_CREDENTIAL_KEY_PREVIOUS. ARTEX_CREDENTIAL_KEY must be the new key.")
	}
	if keys.Previous != nil && previous == 0 && !swapped && passwords.Current+accountKeys.Current > 0 {
		// A finished rotation and swapped keys look the same from here.
		fmt.Fprintln(stdout, "Nothing is encrypted with ARTEX_CREDENTIAL_KEY_PREVIOUS. That is right after a rotation, but if the first run with these keys said so too, the two variables are swapped: do not unset or discard either key.")
	}
	if len(problems) == 0 {
		switch {
		case keys.Previous == nil || swapped || *dryRun && stale > 0:
		case noAccounts:
			fmt.Fprintf(stdout, "No password in this database needs ARTEX_CREDENTIAL_KEY_PREVIOUS now, but API keys may. If %s is not the data directory of serve, run this again with the right --data before you unset it.\n", filepath.Dir(accounts.Dir("")))
		default:
			fmt.Fprintf(stdout, "Nothing in this database or in %s needs ARTEX_CREDENTIAL_KEY_PREVIOUS now. Any other data directory that uses this key needs its own run.\n", accounts.Dir(""))
		}
		return 0
	}
	for _, p := range problems {
		fmt.Fprintln(stderr, p)
	}
	fmt.Fprintf(stderr, "%d left unchanged. Keep every key you have until these are solved.\n", len(problems))
	return 1
}
