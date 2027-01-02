package cli

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/routedbits/axion/internal/api"
	"github.com/routedbits/axion/internal/auth"
	"github.com/routedbits/axion/internal/certs"
	"github.com/routedbits/axion/internal/client"
	"github.com/routedbits/axion/internal/config"
	"github.com/routedbits/axion/internal/outbound"
)

var configCommands []*command

func init() { // breaks the initialization cycle between commands and Shell
	here := func(s *Shell, ctx context.Context, args []string) []config.Candidate {
		return s.completePath(ctx, s.path, args)
	}
	configCommands = []*command{
		{name: "commit", help: "Activate the changes", run: runCommit, ready: func(args []string) bool { return len(args) == 0 || args[len(args)-1] != "comment" }, complete: completeCommit},
		{name: "copy", help: "Copy a named statement: copy <path> to <path>", run: runTransfer("copy"), ready: transferReady, complete: completeTransfer},
		{name: "delete", help: "Delete a statement", run: editOp("delete"), ready: atLeast(1), complete: here},
		{name: "edit", help: "Change to a level of the hierarchy", run: runEdit, ready: atLeast(1), complete: here},
		{name: "exit", help: "Go up one level, or leave configuration mode at the top level", run: noArgs(runExit), sub: []*command{
			{name: "discard", help: "Discard uncommitted changes, including those of other users, and leave configuration mode", run: noArgs(func(s *Shell, ctx context.Context) error { return s.leave(ctx, func(string) bool { return true }) })},
		}},
		{name: "help", help: "Show the manual", run: help, complete: completeHelp},
		{name: "insert", help: "Change the order: insert <path> before|after <name>", run: runInsert, ready: func(args []string) bool {
			n := len(args)
			return n >= 4 && (args[n-2] == "before" || args[n-2] == "after")
		}, complete: here},
		{name: "load", help: "Load a configuration from the terminal or a URL", sub: []*command{
			{name: "backup-key", help: "Load an SSH private key for a git backup, in OpenSSH format", run: runLoadBackupKey, ready: atLeast(1), complete: completeNew("backup")},
			{name: "certificate", help: "Load a certificate chain and its private key, in PEM format", run: runLoadCertificate, ready: atLeast(1), complete: completeCertificate},
			{name: "certificate-authority", help: "Load certificates of a private CA, in PEM format", run: runLoadAuthority, ready: atLeast(1), complete: completeNew("certificate-authority")},
			{name: "merge", help: "Merge a configuration into the candidate, from the terminal or a URL", run: runLoad("text", "merge"), options: loadOptions, complete: completeLoad},
			{name: "replace", help: "Replace the candidate, from the terminal or a URL", run: runLoad("text", "replace"), options: loadOptions, complete: completeLoad},
			{name: "set", help: "Load set and delete commands, from the terminal or a URL", run: runLoad("set", "merge"), options: loadOptions, complete: completeLoad},
		}},
		{name: "rename", help: "Rename a statement and all references to it: rename <path> to <path>", run: runTransfer("rename"), ready: transferReady, complete: completeTransfer},
		{name: "rollback", help: "Load an earlier configuration into the candidate (0: active configuration)", run: runRollback, complete: completeCommits},
		{name: "run", help: "Run an operational mode command, such as: run show interfaces", run: runOperational, ready: func([]string) bool { return false }, complete: func(s *Shell, ctx context.Context, args []string) []config.Candidate {
			defer func() { s.configuring = true }()
			s.configuring = false
			return s.candidates(ctx, args)
		}},
		{name: "set", help: "Add or change a statement", run: editOp("set"), ready: atLeast(1), complete: here},
		{name: "show", help: "Show the candidate configuration (| compare: only the changes)", run: runShow, complete: here},
		{name: "top", help: "Go to the top level", run: noArgs(func(s *Shell, _ context.Context) error { s.path = nil; return nil })},
		{name: "up", help: "Go up one level", run: noArgs(runUp)},
	}
}

func (s *Shell) abs(args []string) []string { return slices.Concat(s.path, args) }

func editOp(op string) func(*Shell, context.Context, []string) error {
	return func(s *Shell, ctx context.Context, args []string) error {
		path := s.abs(args)
		if op == "delete" && len(path) == 0 && !s.Confirm("Delete the entire configuration?") {
			return nil
		}
		return s.changed(s.Client.Edit(ctx, api.Operation{Op: op, Path: path}))
	}
}

func runInsert(s *Shell, ctx context.Context, args []string) error {
	n := len(args)
	if n < 4 || args[n-2] != "before" && args[n-2] != "after" {
		return errors.New("usage: insert <path> before|after <name>")
	}
	return s.changed(s.Client.Edit(ctx, api.Operation{Op: args[n-2], Path: s.abs(args[:n-2]), Ref: args[n-1]}))
}

func runEdit(s *Shell, ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New("usage: edit <path>")
	}
	path := s.abs(args)
	if !slices.ContainsFunc(s.completePath(ctx, path, nil), func(c config.Candidate) bool { return !strings.HasPrefix(c.Word, "<") }) {
		return errors.New("there is no such level")
	}
	s.path = path
	return nil
}

func runUp(s *Shell, ctx context.Context) error {
	// A list entry takes two words. A path that ends in a list without a key
	// completes to a value hint.
	n := len(s.path) - 1
	if n < 0 {
		return errors.New("already at the top")
	}
	if n > 0 && slices.ContainsFunc(s.completePath(ctx, s.path[:n], nil), func(c config.Candidate) bool {
		return strings.HasPrefix(c.Word, "<") || c.Help == "configured "+s.path[n-1]
	}) {
		n--
	}
	s.path = s.path[:n]
	return nil
}

func runExit(s *Shell, ctx context.Context) error {
	if len(s.path) > 0 {
		return runUp(s, ctx)
	}
	return s.leave(ctx, s.Confirm)
}

// changed notes that this session has changed the candidate, if it worked.
func (s *Shell) changed(err error) error {
	s.edited = s.edited || err == nil
	return err
}

const changesOfOthers = "The candidate has changes of somebody else that are not committed. They are kept.\n"

// leave ends configuration mode. Changes that are not committed would be
// activated by the next commit of anybody, so they are discarded, unless the
// user, who is asked with confirm, wants to stay. Whoever changed nothing leaves those of others alone.
func (s *Shell) leave(ctx context.Context, confirm func(string) bool) error {
	diff, err := s.Client.Diff(ctx, "running", "candidate")
	switch lost := s.unlock != nil && !s.holdsLock(); {
	case err != nil:
		return err
	case diff == "" || lost:
	case !s.edited:
		s.printf(changesOfOthers)
	default:
		question := "Your changes are not committed. Discard them and leave?"
		if s.unlock == nil {
			question = "The candidate has changes that are not committed, by you and maybe by others. Discard all of them and leave?"
		}
		if !confirm(question) {
			return nil
		}
		switch err := s.Client.Rollback(ctx, 0); {
		case client.IsLocked(err):
			// Whoever has the lock found a candidate without changes, so these are theirs.
			s.printf(changesOfOthers)
		case err != nil:
			return err
		default:
			s.printf("The changes are discarded.\n")
		}
	}
	s.release(ctx)
	s.configuring, s.edited, s.path = false, false, nil
	return nil
}

func runShow(s *Shell, ctx context.Context, args []string) error {
	if i := slices.Index(args, "|"); i >= 0 && i+1 < len(args) && strings.HasPrefix("compare", args[i+1]) {
		from := "running"
		switch rest := args[i+2:]; {
		case i > 0 || len(rest) > 1:
			return errors.New("usage: show | compare [<rollback number>]")
		case len(rest) == 1:
			from = rest[0]
		}
		out, err := s.Client.Diff(ctx, from, "candidate")
		s.printf("%s", s.paintDiff(out))
		return err
	}
	path, format, err := display(args)
	if err != nil {
		return err
	}
	if path = s.abs(path); format == "set" {
		path = nil // available for the whole configuration only
	}
	return s.printConfig(ctx, "candidate", format, path)
}

func runRollback(s *Shell, ctx context.Context, args []string) error {
	id := 0
	if len(args) > 0 {
		var err error
		if id, err = strconv.Atoi(args[0]); err != nil || len(args) > 1 {
			return errors.New("usage: rollback [<number>]")
		}
	}
	if err := s.changed(s.Client.Rollback(ctx, id)); err != nil {
		return err
	}
	if id == 0 { // nothing is left of what this session has changed
		s.edited = false
	}
	s.printf("load complete\n")
	return nil
}

func completeCommit(_ *Shell, _ context.Context, args []string) []config.Candidate {
	if len(args) > 0 && args[len(args)-1] == "confirmed" {
		return []config.Candidate{{Word: "<minutes>", Help: "Minutes until the rollback (default: 10)"}}
	}
	if len(args) > 0 && args[len(args)-1] == "comment" {
		return []config.Candidate{{Word: "<text>", Help: "Text for the commit history"}}
	}
	return []config.Candidate{
		{Word: "and-quit", Help: "Leave configuration mode after the commit"},
		{Word: "check", Help: "Check the candidate without activating it"},
		{Word: "comment", Help: "Comment for the commit history"},
		{Word: "confirmed", Help: "Roll back automatically unless confirmed by a second commit"},
	}
}

func runCommit(s *Shell, ctx context.Context, args []string) error {
	var req api.CommitRequest
	check, quit := false, false
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "check":
			check = true
		case "and-quit":
			quit = true
		case "comment":
			if i++; i == len(args) {
				return errors.New("usage: commit comment <text>")
			}
			req.Comment = args[i]
		case "confirmed":
			req.ConfirmMinutes = 10
			if i+1 < len(args) {
				if n, err := strconv.Atoi(args[i+1]); err == nil {
					if n < 1 {
						return errors.New("the time to confirm must be at least a minute")
					}
					req.ConfirmMinutes = n
					i++
				}
			}
		default:
			return fmt.Errorf("unexpected argument: %s", args[i])
		}
	}
	if check {
		if err := s.Client.Do(ctx, http.MethodPost, "/v1/config/check", nil, nil, nil); err != nil {
			return err
		}
		s.printf("configuration check succeeds\n")
		return nil
	}
	if err := s.Client.Commit(ctx, req); err != nil {
		return err
	}
	s.edited = false
	s.printf("commit complete\n")
	if req.ConfirmMinutes > 0 {
		s.printf("It will be rolled back in %d minutes unless you commit again.\n", req.ConfirmMinutes)
	}
	if quit {
		return s.leave(ctx, s.Confirm)
	}
	return nil
}

var loadOptions = options{{name: "sha256", value: "<checksum>", help: "Expected SHA-256 checksum of the file, required for http"}}

var completeLoad = loadOptions.after(hint("<url>", "URL to download, https or http (default: read from the terminal)"))

func runLoad(format, mode string) func(*Shell, context.Context, []string) error {
	return func(s *Shell, ctx context.Context, args []string) error {
		o, from, err := loadOptions.parse(args, 1)
		if err != nil {
			return err
		}
		if len(from) > 0 {
			if err := s.changed(s.Client.Do(ctx, http.MethodPost, "/v1/config/candidate/fetch", nil, api.ConfigFetchRequest{URL: from[0], SHA256: o["sha256"], Format: format, Mode: mode}, nil)); err != nil {
				return err
			}
			s.printf("load complete\n")
			return nil
		} else if len(o) > 0 {
			return errors.New("usage: load merge|replace|set [<url> [sha256 <checksum>]]")
		}
		s.printf("[Type ^D at a new line to end input]\n")
		in, err := s.ReadBlock()
		if err != nil {
			return err
		}
		if err := s.changed(s.Client.Load(ctx, format, mode, strings.NewReader(in))); err != nil {
			return err
		}
		s.printf("load complete\n")
		return nil
	}
}

func runLoadCertificate(s *Shell, ctx context.Context, args []string) error {
	if len(args) != 1 {
		return errors.New("usage: load certificate <name>")
	}
	s.printf("[Paste the certificate, its intermediate ones and the private key. Type ^D at a new line to end input]\n")
	in, err := s.ReadBlock()
	if err != nil {
		return err
	}
	chain, key, err := certs.Split(in)
	if err != nil {
		return err
	}
	pair, err := certs.Pair(chain, key)
	if err != nil {
		return err
	}
	path := []string{"system", "certificate", args[0]}
	set := func(name, value string) api.Operation {
		return api.Operation{Op: "set", Path: append(slices.Clone(path), name, value)}
	}
	var ops []api.Operation
	if old, err := client.Get[string](ctx, s.Client, "/v1/config", url.Values{"source": {"candidate"}, "path": append(slices.Clone(path), "acme")}); err == nil && old != "" {
		ops = append(ops, api.Operation{Op: "delete", Path: append(slices.Clone(path), "acme")})
	}
	if err := s.changed(s.Client.Edit(ctx, append(ops, set("chain", chain), set("private-key", key))...)); err != nil {
		return err
	}
	leaf := pair.Leaf
	names := leaf.DNSNames
	for _, ip := range leaf.IPAddresses {
		names = append(names, ip.String())
	}
	if len(names) == 0 {
		names = []string{leaf.Subject.String()} // for a client, which needs no others
	}
	s.printf("Certificate for %s\nIssued by %s, valid until %s\nload complete\n", strings.Join(names, " "), leaf.Issuer, leaf.NotAfter.Format(time.DateOnly))
	if time.Now().After(leaf.NotAfter) {
		s.printf("Warning: this certificate has expired\n")
	}
	return nil
}

func runLoadAuthority(s *Shell, ctx context.Context, args []string) error {
	if len(args) != 1 {
		return errors.New("usage: load certificate-authority <name>")
	}
	s.printf("[Paste one or more certificates of the authority. Type ^D at a new line to end input]\n")
	in, err := s.ReadBlock()
	if err != nil {
		return err
	}
	l, err := outbound.ParseAuthority(in)
	if err != nil {
		return err
	}
	if err := s.changed(s.Client.Edit(ctx, api.Operation{Op: "set", Path: []string{"system", "certificate-authority", args[0], "chain", in}})); err != nil {
		return err
	}
	for _, c := range l {
		s.printf("Authority %s, valid until %s\nSHA-256 %s\n", outbound.Subject(c), c.NotAfter.Format(time.DateOnly), outbound.Fingerprint(c))
		if time.Now().After(c.NotAfter) {
			s.printf("Warning: this certificate has expired\n")
		}
	}
	s.printf("load complete\n")
	return nil
}

// completeNew also knows entries of a list that are not committed yet.
func completeNew(list string) func(*Shell, context.Context, []string) []config.Candidate {
	return func(s *Shell, ctx context.Context, args []string) []config.Candidate {
		if len(args) > 0 {
			return nil
		}
		return s.completePath(ctx, []string{"system", list}, nil)
	}
}

func runLoadBackupKey(s *Shell, ctx context.Context, args []string) error {
	if len(args) != 1 {
		return errors.New("usage: load backup-key <name of the backup>")
	}
	path := []string{"system", "backup", args[0]}
	if _, err := client.Get[string](ctx, s.Client, "/v1/config", url.Values{"source": {"candidate"}, "path": path}); err != nil {
		return fmt.Errorf("system backup %s: %w", args[0], err)
	}
	s.printf("[Paste the private key. Type ^D at a new line to end input]\n")
	in, err := s.ReadBlock()
	if err != nil {
		return err
	}
	text, err := auth.CheckPrivateKey(in)
	if err != nil {
		return err
	}
	key, err := ssh.ParsePrivateKey([]byte(text))
	if err != nil {
		return err
	}
	if err := s.changed(s.Client.Edit(ctx, api.Operation{Op: "set", Path: append(path, "private-key", text)})); err != nil {
		return err
	}
	s.printf("Public key: %sload complete\n", ssh.MarshalAuthorizedKey(key.PublicKey()))
	return nil
}

func runOperational(s *Shell, ctx context.Context, args []string) error {
	path := s.path
	s.configuring = false
	defer func() { s.configuring, s.path = true, path }()
	return s.exec(ctx, args)
}
