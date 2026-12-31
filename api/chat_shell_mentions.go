package api

import (
	"bytes"
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"github.com/SREsAreHumanToo/ARTEX-CC/traffic"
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

// curlOptions are the curl options that change neither where it connects nor
// what else it reads, by the kind of value they take. An abbreviated option,
// or one that may follow a redirect or name another host, a proxy or a config
// file, is not among them.
var curlOptions = func() map[string]curlValue {
	out := map[string]curlValue{"-H": curlHeader, "--header": curlHeader, "-X": curlMethod, "--request": curlMethod}
	for kind, names := range map[curlValue]string{
		curlNone: "-s -S -i -I -k -v -g -f -G -N -0 -4 -6 --silent --show-error --include --head --insecure --verbose --globoff --fail --get " +
			"--compressed --http1.0 --http1.1 --http2 --no-buffer --path-as-is --ipv4 --ipv6",
		curlOther:  "-m -w -u --max-time --connect-timeout --retry --write-out --user",
		curlOutput: "-o -c -D --output --cookie-jar --dump-header",
		curlLine:   "-A -e -b --user-agent --referer --cookie",
		curlData:   "-d --data --data-raw --data-binary --data-ascii --data-urlencode --json -F --form --form-string",
	} {
		for _, name := range strings.Fields(names) {
			out[name] = kind
		}
	}
	return out
}()

type curlValue int

const (
	curlUnknown curlValue = iota
	curlNone
	curlOther
	curlOutput
	curlMethod
	curlHeader
	curlLine
	curlData
)

var (
	// sentHeader matches a header a server reads as data. Host is none, since
	// a proxy may connect by it, nor are those that frame, upgrade or route a
	// request.
	sentHeader = regexp.MustCompile(`^(?i:(?:X-[A-Za-z0-9-]+|Origin|Referer|User-Agent|Forwarded|Client-IP|True-Client-IP|CF-Connecting-IP|Cookie|Authorization|Content-Type|Accept(?:-(?:Language|Encoding))?|Cache-Control|Metadata(?:-Flavor)?|SOAPAction|Access-Control-Request-(?:Method|Headers)))[:;]`)
	sentMethod = regexp.MustCompile(`^(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)$`)
	// plainURL is a URL that every client reads alike, up to its query.
	plainURL  = regexp.MustCompile(`^((?i:https?)://[A-Za-z0-9.-]+(?::[0-9]{1,5})?(?:(?:/[A-Za-z0-9._~%/+,;=:&-]*)?$|/[A-Za-z0-9._~%/+,;=:&-]*\?))`)
	localWord = regexp.MustCompile(`\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9_][A-Za-z0-9_.-]*`)
	// localBefore and localAfter match what may stand around such a word.
	localBefore   = regexp.MustCompile(`(?:^|[\s=,;&|"'()\[{<>]|(?:^|[^\w./])//)$`)
	localAfter    = regexp.MustCompile(`^(?::(?:6553[0-5]|655[0-2][0-9]|65[0-4][0-9]{2}|6[0-4][0-9]{3}|[1-5]?[0-9]{1,4}))?(?:$|[ \t/&]|["'\]}>](?:$|[\s,;:)\]}>&<|/?#])|(?:</[\w:.-]+>\s*)+$|[,;|)](?:$|[ \t"'\]}&]))`)
	bracketed     = regexp.MustCompile(`\[[0-9A-Fa-f:.]+\]`)
	agentVersion  = regexp.MustCompile(`((?:^|[\s(;])(?:Chrome|HeadlessChrome|Chromium|CriOS|Edge?|EdgA|OPR|Vivaldi|YaBrowser|SamsungBrowser|Electron)/)[0-9]+(?:\.[0-9]+){3}($|[\s);,])`)
	otherHostMark = regexp.MustCompile(`(?i)[@\\]|%(?:25)*(?:40|5c)|&(?:#|[a-z][a-z0-9]*;)`)
)

// metadataNames are the names cloud metadata services have on every machine.
var metadataNames = []string{"instance-data.ec2.internal", "metadata.google.internal"}

// mention is a part of a command line that no program it runs connects to, or
// loopback that ssh resolves on its destination, with what stands in for it.
// sent is set for text curl sends to its host, and option when that is in the
// curl command itself: prefix is then what is kept before it in the word. value
// is the text itself, or the body of a heredoc. agent is set for a User-Agent.
type mention struct {
	start, end    int
	text          string
	sent, body    bool
	option        bool
	agent         bool
	prefix, value string
}

// word is m with value in place of its own, and the versions of a User-Agent,
// such as Chrome/120.0.0.0, cut short, since they read like addresses.
func (m mention) word(value string) string {
	if m.agent {
		value = agentVersion.ReplaceAllString(agentVersion.ReplaceAllString(value, "${1}1${2}"), "${1}1${2}")
	}
	if m.body {
		return value
	}
	return shellQuote(m.prefix + value)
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
	// urls are the hosts of the curl URLs.
	urls []string
	// passed is set when text may reach curl by a pipe or a file, and joined
	// when curl puts two values together without a mark between them.
	passed, joined bool
	// links counts the paths plainPath looked at.
	links int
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
	if slices.ContainsFunc(segs, func(seg segment) bool { return !m.segment(seg) }) || pipedGroup(c.cmd, segs) || m.configured() {
		return nil, false
	}
	// A destination the gate does not take for a host, such as a name without
	// a dot, is not known to be in scope.
	bare := func(h string) string { return strings.ToLower(strings.TrimSuffix(h, ".")) }
	if slices.ContainsFunc(slices.Concat(m.hosts, m.urls), func(h string) bool {
		return !slices.ContainsFunc(c.targets(), func(t string) bool { return bare(t) == bare(h) })
	}) {
		return nil, false
	}
	if m.writes && !m.knownDirs() {
		return nil, false
	}
	slices.SortFunc(m.found, func(a, b mention) int { return a.start - b.start })
	for i := range m.found {
		f := &m.found[i]
		f.sent = f.sent || len(m.urls) > 0 && m.passed && f.value != ""
	}
	return m, true
}

// pipedGroup reports whether line, parsed as segs, holds a pipe and a subshell:
// a segment's feed does not tell which of a subshell's commands read the pipe.
func pipedGroup(line string, segs []segment) bool {
	rest := []byte(line)
	piped := false
	for _, s := range segs {
		piped = piped || s.feed != -1
		for _, w := range s.spans {
			clear(rest[w[0]:w[1]])
		}
		for _, b := range s.bodies {
			clear(rest[b.start:b.end])
		}
	}
	return piped && bytes.IndexByte(rest, '(') >= 0
}

// knownDirs reports whether the gate knows every directory the command may
// write in, and none is one that holds config files.
func (m *mentionScan) knownDirs() bool {
	start, err := filepath.Rel(m.c.ws.Root, m.c.ws.Cwd)
	return err == nil && (start == "." || !strings.Contains("/"+start, "/.")) && !m.c.full && !m.c.lost &&
		!slices.ContainsFunc(m.dirs, func(d string) bool { return !m.plainPath(d) })
}

// doubt reports whether curl may send its values put together otherwise than
// they are written, as text from a pipe, a file or a second --json.
func (m *mentionScan) doubt() bool {
	return m.joined || m.passed && slices.ContainsFunc(m.found, func(f mention) bool { return f.sent && !f.option })
}

func (m *mentionScan) sends() bool {
	return slices.ContainsFunc(m.found, func(f mention) bool { return f.sent })
}

// mentioned is what a command sends to hosts it connects to, to, that names
// other hosts outside the scope. ask is set when one of them may be another
// machine than the reader or its cloud, so the operator has to approve it.
type mentioned struct {
	hosts, to []string
	ask       bool
}

// check runs the gate again on the command without its mentions, with refused
// as its scope check. It returns those of left, the targets outside the scope,
// that the command may connect to, and what curl sends when none is left.
func (m *mentionScan) check(ctx context.Context, left []refusal, refused func(shellCommand) ([]refusal, error)) ([]refusal, mentioned, error) {
	again := func(line string) (out []refusal, ok bool, err error) {
		sc := newShellCommand(ctx, line, m.c.ws)
		if sc.err != nil {
			return nil, false, sc.err
		}
		if sc.denial() != "" || len(sc.targets()) > maxScopeTargets {
			return nil, false, nil
		}
		if msg, err := sc.secondReading(); msg != "" || err != nil {
			return nil, false, err
		}
		out, err = refused(sc)
		if m.sends() {
			out = slices.DeleteFunc(out, func(r refusal) bool { return stray(r.target, sc.targets()) })
		}
		return out, err == nil, err
	}
	out, ok, err := again(m.unsent(""))
	if ok {
		left = out
	}
	if !ok || len(left) == 0 || !m.sends() {
		return left, mentioned{}, err
	}
	out, ok, err = again(m.allText())
	if !ok {
		return left, mentioned{}, err
	}
	if len(out) > 0 {
		return out, mentioned{}, nil
	}
	sent := mentioned{to: slices.Compact(slices.Sorted(slices.Values(m.urls)))}
	// The card lists the hosts the operator decides on first.
	for _, own := range []bool{false, true} {
		for _, r := range left {
			if ownHost(r.target) == own {
				sent.hosts = append(sent.hosts, r.target)
			}
		}
	}
	out, ok, err = again(m.unsent(sent.to[0]))
	if err != nil {
		return left, mentioned{}, err
	}
	sent.ask = !ok || len(out) > 0 || m.doubt() || slices.ContainsFunc(sent.hosts, func(h string) bool { return !ownHost(h) })
	return nil, sent, nil
}

// stray reports whether target is one of targets with a part of the text after
// it, which the gate takes for a part of the name where it reads a command
// without its quotes, as in {"u":"http://a.htb","b":1}.
func stray(target string, targets []string) bool {
	i := strings.IndexAny(target, ",]")
	return i > 0 && !strings.ContainsAny(target[i:], ".:") && slices.Contains(targets, target[:i])
}

// allText is the command line with each mention replaced.
func (m *mentionScan) allText() string { return m.rewritten(func(f mention) string { return f.text }) }

// unsent is the command line with the mentions replaced that curl does not
// send, and User-Agent versions. With to, the host it sends the others to, the
// addresses in them that certainly mean that host itself or its cloud are
// replaced by it.
func (m *mentionScan) unsent(to string) string {
	return m.rewritten(func(f mention) string {
		switch {
		case !f.sent:
			return f.text
		case to != "":
			return f.word(replaceLocal(f.value, to))
		case f.agent:
			return f.word(f.value)
		}
		return m.line[f.start:f.end]
	})
}

func (m *mentionScan) rewritten(text func(mention) string) string {
	var b strings.Builder
	at := 0
	for _, f := range m.found {
		b.WriteString(m.line[at:f.start])
		b.WriteString(text(f))
		at = f.end
	}
	b.WriteString(m.line[at:])
	return b.String()
}

func (m *mentionScan) segment(seg segment) bool {
	words, writes, notes, ok := m.words(seg)
	if !ok || len(words) == 0 {
		return false
	}
	prog, args := words[0], words[1:]
	if m.line[prog.start:prog.end] != prog.text {
		return false
	}
	if options := textPrograms[prog.text]; options != nil {
		m.passed = m.passed || writes
		return notes && m.textProgram(prog.text, args, options, seg.bodies)
	}
	if slices.ContainsFunc(args, func(a mentionWord) bool { return a.glob }) {
		// It may expand to an option, or to more words.
		return false
	}
	if prog.text == "sshpass" && len(args) > 2 && args[0].text == "-p" && args[2].text == "ssh" {
		prog, args = args[2], args[3:]
	}
	if prog.text == "curl" {
		m.passed = m.passed || seg.feed != -1
		return len(seg.bodies) == 0 && m.curlCommand(args)
	}
	return prog.text == "ssh" && seg.feed == -1 && len(seg.bodies) == 0 && m.sshCommand(args)
}

// words is seg's literal words past its redirections, whether it writes to a
// file, and whether it writes to notes only. It fails on an expansion, on
// input but a heredoc, and on output anywhere but to a plain relative path.
func (m *mentionScan) words(seg segment) (words []mentionWord, writes, notes, ok bool) {
	if seg.subst || seg.limited != "" || len(seg.substs) > 0 || len(seg.raw) != len(seg.spans) {
		return nil, false, false, false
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
				writes = writes || to != "/dev/null"
				notes = notes && (to == "/dev/null" || strings.HasSuffix(to, ".md"))
			default:
				return nil, false, false, false
			}
			continue
		}
		s, err := m.c.cache.parse(seg.raw[i], false)
		if err != nil || len(s) != 1 || len(s[0].words) != 1 || len(s[0].raw) != 1 || s[0].limited != "" {
			return nil, false, false, false
		}
		flags := s[0].flags[s[0].words[0]]
		if flags&wordExpands != 0 {
			return nil, false, false, false
		}
		words = append(words, mentionWord{unmarked(s[0].words[0]), flags != 0, seg.spans[i][0], seg.spans[i][1]})
	}
	return words, writes, notes, true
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
// and no name with a leading dot, so it is no config file. It fails past
// maxLookups for the command.
func (m *mentionScan) plainPath(path string) bool {
	if !mentionOutput.MatchString(path) {
		return false
	}
	for p := filepath.Clean(path); p != "."; p = filepath.Dir(p) {
		for _, f := range append(m.c.elsewhere(p), m.c.ws.path(p)) {
			if m.links++; m.links > maxLookups || m.c.ctx.Err() != nil {
				return false
			}
			if st, err := statAs(m.c.ws, f, os.Lstat); err == nil && st.Mode()&os.ModeSymlink != 0 {
				return false
			}
		}
	}
	return true
}

func (m *mentionScan) textProgram(name string, args []mentionWord, options *regexp.Regexp, bodies []heredocBody) bool {
	if name == "cd" && len(args) == 0 {
		m.dirs = append(m.dirs, "~")
	}
	for _, a := range args {
		if !options.MatchString(a.text) || a.glob && options != anyArgument {
			return false
		}
		if name == "cd" {
			m.dirs = append(m.dirs, a.text)
		}
		if !a.glob && !strings.HasPrefix(a.text, "-") {
			m.found = append(m.found, mention{start: a.start, end: a.end, text: "x", value: a.text})
		}
	}
	for _, b := range bodies {
		if name != "cat" || !b.quoted && strings.ContainsAny(m.line[b.start:b.end], "$`\\") {
			return false
		}
		m.found = append(m.found, mention{start: b.start, end: b.end, text: "x\n", body: true, value: m.line[b.start:b.end]})
	}
	return true
}

// curlCommand finds what curl sends to the host of its URLs: the values of
// headers, cookies and data, and the URLs' queries.
func (m *mentionScan) curlCommand(args []mentionWord) bool {
	send := func(w mentionWord, prefix, value string, agent bool) {
		f := mention{start: w.start, end: w.end, sent: true, option: true, agent: agent, prefix: prefix, value: value}
		f.text = f.word("x")
		m.found = append(m.found, f)
	}
	json, urls := false, len(m.urls)
	expands, globoff := false, false
	for i := 0; i < len(args); i++ {
		a := args[i]
		flag, prefix, value := a.text, "", ""
		switch {
		case strings.HasPrefix(flag, "--"):
		case strings.HasPrefix(flag, "-"):
			at := 1
			for at < len(flag)-1 && curlOptions["-"+flag[at:at+1]] == curlNone {
				at++
			}
			if at == len(flag) {
				return false
			}
			globoff = globoff || strings.Contains(flag[:at], "g")
			flag, prefix, value = "-"+flag[at:at+1], flag[:at+1], flag[at+1:]
		default:
			url := plainURL.FindString(flag)
			if url == "" || strings.ContainsFunc(flag, unicode.IsControl) {
				return false
			}
			expands = expands || curlExpands(flag)
			host, port, _ := urlHostPort(flag)
			if m.c.ws.ownProxy(host, port) {
				return false
			}
			if a, ok := parseIPv4(host); ok {
				host = a.String()
			}
			m.urls = append(m.urls, host)
			if url != flag {
				send(a, url, flag[len(url):], false)
			}
			continue
		}
		kind := curlOptions[flag]
		if kind == curlNone && value == "" {
			globoff = globoff || flag == "-g" || flag == "--globoff"
			continue
		}
		if value == "" {
			if i++; i == len(args) {
				return false
			}
			a, prefix, value = args[i], "", args[i].text
		}
		breaks := strings.ContainsAny(value, "\n\t")
		if strings.ContainsFunc(value, func(r rune) bool { return unicode.IsControl(r) && r != '\n' && r != '\t' }) {
			return false
		}
		switch kind {
		case curlOther:
			// The text of -w may be more than text.
			if strings.Contains(value, "%output{") || strings.HasPrefix(value, "@") {
				return false
			}
		case curlOutput:
			if value != "-" && !m.output(value) {
				return false
			}
		case curlMethod:
			if !sentMethod.MatchString(value) {
				return false
			}
		case curlHeader:
			name := sentHeader.FindString(value)
			if name == "" || breaks {
				return false
			}
			send(a, prefix+name, value[len(name):], strings.EqualFold(name, "User-Agent:"))
		case curlLine:
			if breaks {
				return false
			}
			send(a, prefix, value, flag == "-A" || flag == "--user-agent")
		case curlData:
			// curl adds one --json right after another.
			m.joined = m.joined || flag == "--json" && json
			json = json || flag == "--json"
			send(a, prefix, value, false)
		default:
			return false
		}
	}
	return len(m.urls) > urls && (globoff || !expands)
}

// curlExpands reports whether curl, without -g, may make several URLs of url,
// which holds a set or a range. An IPv6 address in brackets is neither.
func curlExpands(url string) bool {
	return strings.ContainsAny(bracketed.ReplaceAllStringFunc(url, func(b string) string {
		if a, err := netip.ParseAddr(b[1 : len(b)-1]); err != nil || !a.Is6() {
			return b
		}
		return ""
	}), "{}[]")
}

// replaceLocal is s, text sent to host to, with to in place of the addresses
// and names that can only mean the host that reads them or its cloud: loopback,
// link-local and metadata services. It keeps one that is not plainly on its
// own, one with an octal part, which some readers take for decimal, and all of
// them where an @ or a backslash may have the reader take another host.
func replaceLocal(s, to string) string {
	if otherHostMark.MatchString(s) {
		return s
	}
	var b strings.Builder
	at := 0
	for _, loc := range localWord.FindAllStringIndex(s, -1) {
		word := s[loc[0]:loc[1]]
		if !localBefore.MatchString(s[max(0, loc[0]-3):loc[0]]) || !localAfter.MatchString(s[loc[1]:]) || octalPart(word) || !ownHost(word) {
			continue
		}
		b.WriteString(s[at:loc[0]])
		b.WriteString(to)
		at = loc[1]
	}
	b.WriteString(s[at:])
	return b.String()
}

// ownHost reports whether host, a target or a word, is an address or a name
// that every machine takes for itself or for its own cloud.
func ownHost(host string) bool {
	if a, ok := hostAddr(host); ok {
		a = a.Unmap()
		return a.IsLoopback() || traffic.LinkLocalOrMetadata(a.WithZone(""))
	}
	return host == "localhost" || slices.Contains(metadataNames, host)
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
		raw := m.line[a.start:a.end]
		// Matches share the character between them, so one pass can miss every
		// second one.
		text := remoteLoopback.ReplaceAllString(raw, "${1}"+to[1]+"${3}")
		if text = remoteLoopback.ReplaceAllString(text, "${1}"+to[1]+"${3}"); text != raw {
			m.found = append(m.found, mention{start: a.start, end: a.end, text: text})
		}
	}
	return true
}

// configured reports whether a home the command may have holds a config that
// can send ssh or curl elsewhere, have ssh run a command here, or have curl
// follow a redirect.
func (m *mentionScan) configured() bool {
	var files []string
	homes := m.c.commandHomes()
	if len(m.hosts) > 0 {
		for _, h := range homes {
			files = append(files, filepath.Join(h, ".ssh", "config"))
		}
	}
	if len(m.urls) > 0 {
		for _, h := range homes {
			files = append(files, filepath.Join(h, ".curlrc"), filepath.Join(h, ".config", "curlrc"))
		}
		if dir := os.Getenv("CURL_HOME"); dir != "" && !m.c.ws.Drop {
			files = append(files, filepath.Join(dir, ".curlrc"))
		}
		if dir := os.Getenv("XDG_CONFIG_HOME"); dir != "" && !m.c.ws.Drop {
			files = append(files, filepath.Join(dir, "curlrc"))
		}
	}
	return slices.ContainsFunc(files, m.c.present)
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
