package cli

import (
	"context"
	"errors"
	"slices"
	"strings"

	"github.com/routedbits/axion/internal/api"
	"github.com/routedbits/axion/internal/config"
)

// parties splits the arguments of rename and copy. to is relative to the current level, or
// only the last statement with another name. Something may be called "to" itself, but both
// sides end with the same kind of thing.
func parties(args []string) (from, to []string, ok bool) {
	for i := len(args) - 3; i >= 2; i-- {
		if args[i] != "to" {
			continue
		}
		same := args[i-2] == args[len(args)-2]
		if !ok || same {
			from, to, ok = args[:i], args[i+1:], true
		}
		if same {
			break
		}
	}
	return from, to, ok
}

func transferReady(args []string) bool {
	_, _, ok := parties(args)
	return ok
}

func runTransfer(op string) func(*Shell, context.Context, []string) error {
	return func(s *Shell, ctx context.Context, args []string) error {
		from, to, ok := parties(args)
		if !ok {
			return errors.New("usage: " + op + " <path> to <path>, such as: " + op + " policy-options prefix-list A to prefix-list B")
		}
		path := s.abs(from)
		if list := from[len(from)-2]; len(to) == 2 && to[0] == list {
			to = slices.Concat(path[:len(path)-2], to)
		} else {
			to = s.abs(to)
		}
		if op == "copy" {
			return s.changed(s.Client.Edit(ctx, api.Operation{Op: op, Path: path, To: to}))
		}
		references, err := s.Client.Rename(ctx, path, to)
		if err := s.changed(err); err != nil {
			return err
		}
		if len(references) > 0 {
			s.printf("Changed as well:\n  %s\n", strings.Join(references, "\n  "))
		}
		return nil
	}
}

func completeTransfer(s *Shell, ctx context.Context, args []string) []config.Candidate {
	i := len(args) - 1
	for i >= 2 && args[i] != "to" {
		i--
	}
	if i < 2 {
		out := s.completePath(ctx, s.path, args)
		// Behind a name, there are statements to go on with.
		if n := len(args); n >= 2 && slices.ContainsFunc(s.completePath(ctx, s.path, args[:n-1]), func(c config.Candidate) bool { return c.Help == "configured "+args[n-2] }) {
			out = append(out, config.Candidate{Word: "to", Help: "The new name or place follows"})
		}
		return out
	}
	from, to := args[:i], args[i+1:]
	list := from[i-2]
	switch {
	case len(to) == 0:
		out := s.completePath(ctx, s.path, nil)
		return append([]config.Candidate{{Word: list, Help: "Another name at the same place"}}, slices.DeleteFunc(out, func(c config.Candidate) bool { return c.Word == list })...)
	case len(to) == 1 && to[0] == list:
		// Names that exist cannot be taken.
		return slices.DeleteFunc(s.completePath(ctx, s.abs(from[:i-2]), to), func(c config.Candidate) bool { return c.Help == "configured "+list })
	}
	return s.completePath(ctx, s.path, to)
}
