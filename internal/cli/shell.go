// Package cli implements the command line. It knows nothing about
// the system itself: every command is an API call, so it works the same on the
// console and from remote.
package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/routedbits/axion/internal/client"
	"github.com/routedbits/axion/internal/config"
)

// ErrExit is returned when the user leaves the shell.
var ErrExit = errors.New("exit")

// Opener opens a file.
type Opener func(name string) (io.ReadCloser, error)

// Shell runs commands.
type Shell struct {
	Client *client.Client
	Out    io.Writer
	User   string
	Host   string
	// Confirm asks a yes/no question.
	Confirm func(question string) bool
	// ReadBlock reads lines until end of input, for "load".
	ReadBlock func() (string, error)
	// Open opens a system image. It is nil for users who have no business with
	// the files of the router.
	Open Opener
	// In is the input of a command without terminal, or nil.
	In io.Reader

	screen *screen // nil without a terminal
	whole  bool    // tables are as wide as they are, for "| match"
	plain  bool    // no colors
	json   bool    // data instead of text
	once   bool    // live displays draw a single frame
	paging bool    // stop when the screen is full

	patience time.Duration // with requests for an overview, shorter in tests

	configuring bool
	deadline    time.Time     // of a commit that is not confirmed yet
	path        []string      // edit level
	unlock      func()        // ends the lock on the configuration, nil without one
	edited      bool          // the candidate, since the last commit of this session
	unlocked    chan struct{} // closed when it has ended
}

// command is a node of the command tree.
type command struct {
	name, help string
	sub        []*command
	run        func(s *Shell, ctx context.Context, args []string) error
	// data means that the command can print JSON. It does so with Shell.show.
	data bool
	// ready tells whether the arguments suffice; nil if none are needed.
	ready func(args []string) bool
	// options are only for help, complete offers them too.
	options options
	// complete lists candidates for the word after args.
	complete func(s *Shell, ctx context.Context, args []string) []config.Candidate
}

// Prompt returns the prompt, including the edit level.
func (s *Shell) Prompt() string {
	if !s.configuring {
		return fmt.Sprintf("%s@%s> ", s.User, s.Host)
	}
	pending := ""
	if !s.deadline.IsZero() {
		pending = s.paint(yellow, "[rollback in "+duration(time.Until(s.deadline))+", \"commit\" keeps the changes]") + "\n"
	}
	return pending + fmt.Sprintf("[%s]\n%s@%s# ", strings.Join(append([]string{"edit"}, s.path...), " "), s.User, s.Host)
}

func (s *Shell) commands() []*command {
	if s.configuring {
		return configCommands
	}
	return operationalCommands
}

// lookup finds a command by unique prefix.
func lookup(cmds []*command, word string) (*command, error) {
	var found []*command
	for _, c := range cmds {
		if c.name == word {
			return c, nil
		}
		if strings.HasPrefix(c.name, word) {
			found = append(found, c)
		}
	}
	switch len(found) {
	case 0:
		return nil, fmt.Errorf("unknown command: %s", word)
	case 1:
		return found[0], nil
	}
	var names []string
	for _, c := range found {
		names = append(names, c.name)
	}
	return nil, fmt.Errorf("%s is ambiguous: %s", word, strings.Join(names, ", "))
}

var errMissing = errors.New("missing command")

// resolve walks the command tree and returns the command with its arguments.
func resolve(cmds []*command, words []string) (*command, []string, error) {
	if len(words) == 0 {
		return nil, nil, errMissing
	}
	c, err := lookup(cmds, words[0])
	if err != nil {
		return nil, nil, err
	}
	rest := words[1:]
	if len(c.sub) > 0 && len(rest) > 0 {
		sub, args, err := resolve(c.sub, rest)
		if err == nil || c.run == nil {
			return sub, args, err
		}
	}
	if c.run == nil {
		return nil, nil, fmt.Errorf("incomplete command: %s", strings.Join(words, " "))
	}
	return c, rest, nil
}

// Run executes one command line.
func (s *Shell) Run(ctx context.Context, line string) error {
	words, err := config.Words(line)
	if err != nil {
		return err
	}
	if len(words) == 0 {
		return nil
	}
	if s.pages(words) {
		return s.paged(ctx, strings.Join(words, " "), func() error { return s.pipe(ctx, words) })
	}
	return s.pipe(ctx, words)
}

// pipe runs a command with everything behind it, the last part first.
func (s *Shell) pipe(ctx context.Context, words []string) error {
	last := -1
	for i, w := range words {
		if w == "|" {
			last = i
		}
	}
	if last < 0 || last+1 == len(words) {
		return s.exec(ctx, words)
	}
	command, args := words[:last], words[last+2:]
	switch pipeName(words[last+1]) {
	case "match":
		return s.match(ctx, command, args)
	case "no-more":
		if len(args) > 0 {
			return errors.New("usage: ... | no-more")
		}
		return s.pipe(ctx, command)
	case "refresh":
		interval, err := seconds(args, 2)
		if err != nil {
			return err
		}
		return s.live(ctx, interval, func(ctx context.Context) error { return s.pipe(ctx, command) }, nil)
	case "display":
		if len(args) == 1 && args[0] == "request" {
			return s.requests(ctx, command)
		}
		if len(args) == 1 && args[0] == "json" {
			c, plain, err := resolve(s.commands(), command)
			if err == nil && s.configuring && c.name == "run" {
				c, plain, err = resolve(operationalCommands, plain)
			}
			if errors.Is(err, errMissing) {
				return err
			}
			if err == nil && c.data {
				s.json = true
				defer func() { s.json = false }()
				return c.run(s, ctx, plain)
			}
		}
	}
	return s.exec(ctx, words)
}

// pipes are what may follow a command after "|". Commands that have more know it
// themselves.
var pipes = []config.Candidate{
	{Word: "display", Help: "Show the output in another format, or the API request"},
	{Word: "match", Help: "Show only lines that contain a text"},
	{Word: "no-more", Help: "Show the output without pausing"},
	{Word: "refresh", Help: "Repeat the command until q is pressed"},
}

var more = config.Candidate{Word: "|", Help: "Filter or format the output"}

// pipeName completes the name of a pipe if it is unique.
func pipeName(word string) string {
	name := word
	for _, p := range pipes {
		if word != "" && strings.HasPrefix(p.Word, word) {
			name = p.Word // they all start with another letter
		}
	}
	return name
}

// completePipe lists what may follow the "|" behind a command.
func (s *Shell) completePipe(command, args []string) []config.Candidate {
	c, plain, err := resolve(s.commands(), command)
	configuring := s.configuring
	if err == nil && configuring && c.name == "run" {
		c, plain, err = resolve(operationalCommands, plain)
		configuring = false
	}
	if err != nil {
		return nil
	}
	shows := c.name == "configuration" || configuring && c.name == "show" // the configuration
	if len(args) == 0 {
		out := slices.Clone(pipes)
		if configuring && c.name == "show" && len(plain) == 0 {
			out = append([]config.Candidate{{Word: "compare", Help: "Show changes compared with the active or an earlier configuration"}}, out...)
		}
		return out
	}
	name := pipeName(args[0])
	if len(args) > 1 {
		if len(args) == 2 {
			return []config.Candidate{enter("Run the command"), more}
		}
		return nil
	}
	switch name {
	case "no-more":
		return []config.Candidate{enter("Run the command")}
	case "match":
		return []config.Candidate{{Word: "<text>", Help: "Text, not case-sensitive"}}
	case "refresh":
		return []config.Candidate{{Word: "<seconds>", Help: "Seconds, 1 to 60"}, enter("Repeat every 2 seconds")}
	case "compare":
		return []config.Candidate{{Word: "<number>", Help: "Number of an earlier configuration, see: run show system commit"}, enter("Compare with the active configuration")}
	case "display":
		var out []config.Candidate
		if c.data || shows {
			out = append(out, config.Candidate{Word: "json", Help: "JSON format"})
		}
		out = append(out, config.Candidate{Word: "request", Help: "API request of this command; the command is not run"})
		if shows {
			out = append(out, config.Candidate{Word: "set", Help: "Set commands"})
		}
		return out
	}
	return nil
}

// requests prints what a command sends to the API. It gets as far as it can
// without changing anything.
func (s *Shell) requests(ctx context.Context, command []string) error {
	quiet, out := *s, s.Out
	quiet.Out, quiet.once, quiet.Confirm = io.Discard, true, func(string) bool { return true }
	last := ""
	quiet.Client = s.Client.Note(func(r client.Request) {
		text := r.Method + " " + r.Path + "\n"
		switch b := r.Body.(type) {
		case nil:
		case io.Reader:
			text += "<the input as it is>\n"
		default:
			var j strings.Builder
			e := json.NewEncoder(&j)
			e.SetIndent("", "  ")
			e.SetEscapeHTML(false)
			if e.Encode(b) == nil {
				text += j.String()
			}
		}
		if text != last { // it may ask again, for a display
			_, _ = io.WriteString(out, text)
		}
		last = text
	})
	err := quiet.pipe(ctx, command)
	if err == nil && last == "" {
		return errors.New("this command sends nothing to the API")
	}
	if errors.Is(err, client.ErrNotSent) || errors.Is(err, ErrExit) {
		return nil
	}
	return err
}

// show prints data as JSON if the user wants that, and as text otherwise.
func (s *Shell) show(data any, text func()) error {
	if !s.json {
		text()
		return nil
	}
	e := json.NewEncoder(s.Out)
	e.SetIndent("", "  ")
	e.SetEscapeHTML(false)
	return e.Encode(data)
}

// seconds parses an optional refresh interval.
func seconds(args []string, def int) (time.Duration, error) {
	if len(args) == 0 {
		return time.Duration(def) * time.Second, nil
	}
	n, err := strconv.Atoi(args[0])
	if err != nil || len(args) > 1 || n < 1 || n > 60 {
		return 0, errors.New("the interval must be from 1 to 60 seconds")
	}
	return time.Duration(n) * time.Second, nil
}

func (s *Shell) exec(ctx context.Context, words []string) error {
	c, args, err := resolve(s.commands(), words)
	if err != nil {
		if s.configuring && len(words) > 0 {
			if _, unknown := lookup(configCommands, words[0]); unknown != nil {
				if _, _, elsewhere := resolve(operationalCommands, words); elsewhere == nil {
					return fmt.Errorf("%s is not a command of configuration mode, use: run %s", words[0], strings.Join(words, " "))
				}
			}
		}
		return err
	}
	return c.run(s, ctx, args)
}

// match runs a command and prints only the lines that contain a text.
func (s *Shell) match(ctx context.Context, words, pattern []string) error {
	if len(pattern) != 1 {
		return errors.New("usage: ... | match <text>")
	}
	out := s.Out
	defer func() { s.Out = out }()
	m := &matcher{out: out, text: strings.ToLower(pattern[0])}
	defer m.end()
	s.Out, s.plain, s.whole = m, true, true
	defer func() { s.plain, s.whole = false, false }()
	return s.pipe(ctx, words)
}

const maxLine = 64 << 10

// matcher passes on lines that contain a text, in lower case.
type matcher struct {
	out  io.Writer
	text string
	line []byte // so far
}

func (m *matcher) Write(b []byte) (int, error) {
	for l := range bytes.Lines(b) {
		m.line = append(m.line, l...)
		if l[len(l)-1] == '\n' || len(m.line) > maxLine {
			m.end()
		}
	}
	return len(b), nil
}

// end decides about what is there of the last line.
func (m *matcher) end() {
	if len(m.line) > 0 && strings.Contains(strings.ToLower(string(m.line)), m.text) {
		_, _ = m.out.Write(m.line)
	}
	m.line = m.line[:0]
}

func (s *Shell) printf(format string, a ...any) { _, _ = fmt.Fprintf(s.Out, format, a...) }

// Complete lists what may come next. partial is the word being typed.
func (s *Shell) Complete(ctx context.Context, line string) (cands []config.Candidate, partial string) {
	words, err := config.Words(line)
	if err != nil {
		return nil, ""
	}
	if len(words) > 0 && !strings.HasSuffix(line, " ") {
		partial = words[len(words)-1]
		words = words[:len(words)-1]
	}
	for _, c := range s.candidates(ctx, words) {
		if strings.HasPrefix(c.Word, partial) || strings.HasPrefix(c.Word, "<") {
			cands = append(cands, c)
		}
	}
	return cands, partial
}

// enter says that a command is complete.
func enter(help string) config.Candidate { return config.Candidate{Word: "<enter>", Help: help} }

func atLeast(n int) func([]string) bool {
	return func(args []string) bool { return len(args) >= n }
}

// runs tells whether a command can be run with these arguments.
func (c *command) runs(args []string) bool {
	if c == nil || c.run == nil || c.ready != nil && !c.ready(args) || c.complete == nil && len(args) > 0 {
		return false
	}
	if n := len(args); n > 0 {
		if o, err := c.options.find(args[n-1]); err == nil && o.value != "" && (n == 1 || !c.options.waits(args[n-2])) {
			return false // its value is missing
		}
	}
	return true
}

func (s *Shell) candidates(ctx context.Context, words []string) []config.Candidate {
	for i := len(words) - 1; i >= 0; i-- {
		if words[i] == "|" {
			return s.completePipe(words[:i], words[i+1:])
		}
	}
	cmds := s.commands()
	var c *command
	for len(words) > 0 && len(cmds) > 0 {
		next, err := lookup(cmds, words[0])
		if err != nil {
			break
		}
		c, cmds, words = next, next.sub, words[1:]
	}
	var out []config.Candidate
	runs := c.runs(words)
	if runs && c.name != "set" {
		out = append(out, enter(c.help))
	}
	if len(words) == 0 {
		for _, sub := range cmds {
			out = append(out, config.Candidate{Word: sub.name, Help: sub.help})
		}
	}
	if c != nil && c.complete != nil {
		out = append(out, c.complete(s, ctx, words)...)
	}
	if runs && c.name == "set" && len(out) == 0 { // nothing can follow
		out = append(out, enter(c.help))
	}
	if runs && (c.data || c.name == "show" || c.name == "configuration") {
		out = append(out, more)
	}
	return out
}

// TabComplete extends a line as far as its completion is unambiguous. If
// nothing can be added it returns the candidates to show.
func (s *Shell) TabComplete(ctx context.Context, line string) (string, []config.Candidate) {
	cands, partial := s.Complete(ctx, line)
	var words []string
	for _, c := range cands {
		if !strings.HasPrefix(c.Word, "<") && (c.Word != "|" || partial == "|") {
			words = append(words, c.Word)
		}
	}
	if len(words) == 0 || partial == "" && slices.ContainsFunc(cands, func(c config.Candidate) bool { return c.Word == "<enter>" }) {
		return line, cands // it is complete, what else there is should not come unasked
	}
	common := words[0]
	for _, w := range words[1:] {
		for !strings.HasPrefix(w, common) {
			common = common[:len(common)-1]
		}
	}
	line += common[len(partial):]
	if len(words) == 1 {
		return line + " ", nil
	}
	if common == partial {
		return line, cands
	}
	return line, nil
}

// Help formats candidates for display.
func Help(cands []config.Candidate) string {
	var b strings.Builder
	b.WriteString("Possible completions:\n")
	for _, c := range cands {
		fmt.Fprintf(&b, "  %-24s %s\n", c.Word, c.Help)
	}
	return b.String()
}

// completePath completes a configuration path below prefix.
func (s *Shell) completePath(ctx context.Context, prefix, args []string) []config.Candidate {
	// Completion is a convenience: without an answer there is none.
	out, _ := client.Get[[]config.Candidate](ctx, s.Client, "/v1/config/complete", url.Values{"path": slices.Concat(prefix, args)})
	return out
}
