package api

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// maxMentionText bounds the command mentions rewrites.
const maxMentionText = 64 << 10

// textPrograms are the programs that open no connection and start no other
// program, whatever their arguments, each with the options it may be given.
// The patterns leave out what names a file to write or, for printf, a variable
// to set. A glob may expand to such an option, so these take none.
var textPrograms = func() map[string]*regexp.Regexp {
	out := map[string]*regexp.Regexp{
		"printf": regexp.MustCompile(`^(?:[^-]|$)`),
		"sort":   regexp.MustCompile(`^(?:[^-].*|-[bdfghinruVz]+|-k[0-9.,]+)$`),
		"uniq":   regexp.MustCompile(`^-[cdiu]+$`),
	}
	for _, name := range []string{"cat", "cd", "cut", "echo", "egrep", "fgrep", "grep", "head", "jq", "ls", "pwd", "tail", "tr", "true", "wc"} {
		out[name] = anyArgument
	}
	return out
}()

var anyArgument = regexp.MustCompile(``)

var (
	mentionOutput = regexp.MustCompile(`^(?:\./)?[A-Za-z0-9_][A-Za-z0-9_-]*(?:[./][A-Za-z0-9_][A-Za-z0-9_-]*)*$`)
	mentionFD     = regexp.MustCompile(`^[0-9]$`)

	sshFlags   = regexp.MustCompile(`^-(?:[qTtnvC46]+|p[0-9]+)$`)
	sshValue   = regexp.MustCompile(`^[A-Za-z0-9_./~][A-Za-z0-9_./~-]*$`)
	sshSetting = regexp.MustCompile(`^(?i:StrictHostKeyChecking|UserKnownHostsFile|GlobalKnownHostsFile|ConnectTimeout|ConnectionAttempts|ServerAliveInterval|ServerAliveCountMax|BatchMode|LogLevel|NumberOfPasswordPrompts|PasswordAuthentication|PubkeyAuthentication|KbdInteractiveAuthentication|PreferredAuthentications|IdentitiesOnly)=[A-Za-z0-9/,._-]+$`)
	sshTarget  = regexp.MustCompile(`^(?:[A-Za-z0-9._-]+@)?([A-Za-z0-9][A-Za-z0-9.-]*)$`)
	// remoteLoopback matches a loopback address or name on its own, not one
	// that starts or ends a longer name.
	remoteLoopback = regexp.MustCompile(`(^|[^\w.:%\\\x{80}-\x{10ffff}-])(127(?:\.[0-9]{1,3}){3}|localhost|\[::1\])($|[^\w.%@\\\x{80}-\x{10ffff}-])`)
)

// mention is a part of a command line that no program it runs connects to, or
// loopback that ssh resolves on its destination, with what stands in for it.
type mention struct {
	start, end int
	text       string
}

// mentionScan finds the mentions of one command line. It knows few programs
// and options, and gives up on a command that holds anything else.
type mentionScan struct {
	c     *shellCommand
	line  string
	found []mention
	// hosts are the ssh destinations, dirs the arguments of cd, and writes is
	// set when a command writes a file.
	hosts, dirs []string
	writes      bool
}

type mentionWord struct {
	text       string
	glob       bool
	start, end int
}

// mentions reads c's command line, or reports false when it holds anything
// but plainly written commands on the list.
func (c *shellCommand) mentions() (*mentionScan, bool) {
	if len(c.cmd) > maxMentionText || functionDef.MatchString(c.cmd) {
		return nil, false
	}
	segs, err := c.cache.parse(c.cmd, false)
	if err != nil {
		return nil, false
	}
	m := &mentionScan{c: c, line: c.cmd}
	if slices.ContainsFunc(segs, func(seg segment) bool { return !m.segment(seg) }) || len(m.hosts) > 0 && m.configured() {
		return nil, false
	}
	// A destination the gate does not take for a host, such as a name without
	// a dot, is not known to be in scope.
	bare := func(h string) string { return strings.ToLower(strings.TrimSuffix(h, ".")) }
	if slices.ContainsFunc(m.hosts, func(h string) bool {
		return !slices.ContainsFunc(c.targets(), func(t string) bool { return bare(t) == bare(h) })
	}) {
		return nil, false
	}
	// A file written after a cd to such a directory may be a config file.
	if m.writes && slices.ContainsFunc(m.dirs, func(d string) bool { return !m.plainPath(d) }) {
		return nil, false
	}
	return m, true
}

// rewritten is the command line with each mention replaced.
func (m *mentionScan) rewritten() string {
	slices.SortFunc(m.found, func(a, b mention) int { return a.start - b.start })
	var b strings.Builder
	at := 0
	for _, f := range m.found {
		b.WriteString(m.line[at:f.start])
		b.WriteString(f.text)
		at = f.end
	}
	b.WriteString(m.line[at:])
	return b.String()
}

func (m *mentionScan) segment(seg segment) bool {
	words, notes, ok := m.words(seg)
	if !ok || len(words) == 0 {
		return false
	}
	prog, args := words[0], words[1:]
	if m.line[prog.start:prog.end] != prog.text {
		return false
	}
	if options := textPrograms[prog.text]; options != nil {
		return notes && m.textProgram(prog.text, args, options, seg.bodies)
	}
	if prog.text == "sshpass" && len(args) > 2 && args[0].text == "-p" && args[2].text == "ssh" {
		prog, args = args[2], args[3:]
	}
	return prog.text == "ssh" && seg.feed == -1 && len(seg.bodies) == 0 && m.sshCommand(args)
}

// words is seg's literal words past its redirections, and whether it writes to
// notes only. It fails on an expansion, on input but a heredoc, and on output
// anywhere but to a plain relative path.
func (m *mentionScan) words(seg segment) (words []mentionWord, notes, ok bool) {
	if seg.subst || seg.list || seg.limited != "" || len(seg.substs) > 0 || len(seg.raw) != len(seg.spans) {
		return nil, false, false
	}
	notes = true
	for i := 0; i < len(seg.raw); i++ {
		if op := strings.TrimLeft(seg.raw[i], "0123456789"); op != "" && strings.ContainsRune("<>", rune(op[0])) || strings.HasPrefix(op, "&>") {
			name := redirectOp(op)
			to := op[len(name):]
			if to == "" && i+1 < len(seg.raw) {
				i++
				to = seg.raw[i]
			}
			switch {
			case name == "<<", name == "<<-", name == ">&" && mentionFD.MatchString(to):
			case (name == ">" || name == ">>" || name == "&>") && m.output(to):
				notes = notes && (to == "/dev/null" || strings.HasSuffix(to, ".md"))
			default:
				return nil, false, false
			}
			continue
		}
		s, err := m.c.cache.parse(seg.raw[i], false)
		if err != nil || len(s) != 1 || len(s[0].words) != 1 || len(s[0].raw) != 1 || s[0].limited != "" {
			return nil, false, false
		}
		flags := s[0].flags[s[0].words[0]]
		if flags&wordExpands != 0 {
			return nil, false, false
		}
		words = append(words, mentionWord{unmarked(s[0].words[0]), flags != 0, seg.spans[i][0], seg.spans[i][1]})
	}
	return words, notes, true
}

// output reports whether a command may write to to.
func (m *mentionScan) output(to string) bool {
	if to == "/dev/null" {
		return true
	}
	m.writes = true
	return m.plainPath(to)
}

// plainPath reports whether path is a relative one that leads through no link
// and no name with a leading dot, so it is no config file.
func (m *mentionScan) plainPath(path string) bool {
	if !mentionOutput.MatchString(path) {
		return false
	}
	for p := filepath.Clean(path); p != "."; p = filepath.Dir(p) {
		for _, f := range append(m.c.elsewhere(p), m.c.ws.path(p)) {
			if st, err := statAs(m.c.ws, f, os.Lstat); err == nil && st.Mode()&os.ModeSymlink != 0 {
				return false
			}
		}
	}
	return true
}

func (m *mentionScan) textProgram(name string, args []mentionWord, options *regexp.Regexp, bodies []heredocBody) bool {
	for _, a := range args {
		if !options.MatchString(a.text) || a.glob && options != anyArgument {
			return false
		}
		if name == "cd" {
			m.dirs = append(m.dirs, a.text)
		}
		if !a.glob && !strings.HasPrefix(a.text, "-") {
			m.found = append(m.found, mention{a.start, a.end, "x"})
		}
	}
	for _, b := range bodies {
		if name != "cat" || !b.quoted && strings.ContainsAny(m.line[b.start:b.end], "$`\\") {
			return false
		}
		m.found = append(m.found, mention{b.start, b.end, "x\n"})
	}
	return true
}

// sshCommand puts the destination in the place of loopback in the command ssh
// runs there. Nothing may change where ssh connects or what else it runs, so
// it takes only options known not to, before the destination or after it.
func (m *mentionScan) sshCommand(args []mentionWord) bool {
	i := 0
	for ; i < len(args) && strings.HasPrefix(args[i].text, "-"); i++ {
		a := args[i].text
		if sshFlags.MatchString(a) {
			continue
		}
		if i++; i == len(args) {
			return false
		}
		switch v := args[i].text; {
		case (a == "-i" || a == "-p" || a == "-l") && sshValue.MatchString(v):
		case a == "-o" && sshSetting.MatchString(v):
		default:
			return false
		}
	}
	if i+1 >= len(args) || strings.HasPrefix(args[i+1].text, "-") {
		return false
	}
	to := sshTarget.FindStringSubmatch(args[i].text)
	if to == nil {
		return false
	}
	m.hosts = append(m.hosts, to[1])
	for _, a := range args[i+1:] {
		if a.glob {
			// It may expand to an option.
			return false
		}
		raw := m.line[a.start:a.end]
		// Matches share the character between them, so one pass can miss every
		// second one.
		text := remoteLoopback.ReplaceAllString(raw, "${1}"+to[1]+"${3}")
		if text = remoteLoopback.ReplaceAllString(text, "${1}"+to[1]+"${3}"); text != raw {
			m.found = append(m.found, mention{a.start, a.end, text})
		}
	}
	return true
}

// configured reports whether a home the command may have holds an ssh config,
// which can send ssh elsewhere or have it run a command here.
func (m *mentionScan) configured() bool {
	return slices.ContainsFunc(m.c.commandHomes(), func(h string) bool { return m.c.present(filepath.Join(h, ".ssh", "config")) })
}

// commandHomes are the directories a program c runs may take for its home.
func (c *shellCommand) commandHomes() []string {
	homes := []string{c.ws.home(), c.ws.Cwd, c.ws.Root}
	if !c.ws.Drop {
		h, _ := os.UserHomeDir()
		homes = append(homes, h)
	}
	slices.Sort(homes)
	return slices.DeleteFunc(slices.Compact(homes), func(h string) bool { return h == "" })
}
