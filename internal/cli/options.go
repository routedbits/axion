package cli

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/routedbits/axion/internal/config"
	"github.com/routedbits/axion/internal/vrf"
)

type completion = func(*Shell, context.Context, []string) []config.Candidate

// option is an optional part of a command: a keyword, usually with a value.
type option struct {
	name, help string
	alias      string   // another word for it
	value      string   // placeholder; empty for keywords without value
	choices    []string // possible values, if there are only a few
	dynamic    completion
}

type options []option

func (o options) find(word string) (option, error) {
	var found []option
	for _, x := range o {
		if x.name == word || x.alias == word && word != "" {
			return x, nil
		}
		if strings.HasPrefix(x.name, word) || strings.HasPrefix(x.alias, word) {
			found = append(found, x)
		}
	}
	if len(found) > 1 { // who has another word for it can be shortened with that
		found = slices.DeleteFunc(found, func(x option) bool { return x.alias != "" })
	}
	if len(found) != 1 {
		return option{}, fmt.Errorf("unexpected argument: %s", word)
	}
	return found[0], nil
}

// has tells whether an option is there with its value.
func (o options) has(args []string, name string) bool {
	values, _, err := o.parse(args, 1)
	return err == nil && values[name] != ""
}

// waits tells whether a word is an option that needs a value.
func (o options) waits(word string) bool {
	x, err := o.find(word)
	return err == nil && x.value != ""
}

// isValue tells whether a word is neither an option nor the start of one.
func (o options) isValue(word string) bool {
	_, err := o.find(word)
	return err != nil
}

// parse separates options from other arguments, of which there may be up to a
// maximum. An option can only be shortened after another one. Keywords without value get themselves as value.
func (o options) parse(args []string, maxPlain int) (values map[string]string, plain []string, err error) {
	values = map[string]string{}
	for len(args) > 0 {
		x, err := o.find(args[0])
		if len(plain) < maxPlain && (err != nil || len(values) == 0 && x.name != args[0] && x.alias != args[0]) {
			plain, args = append(plain, args[0]), args[1:]
			continue
		}
		if err != nil {
			return nil, nil, err
		}
		if _, twice := values[x.name]; twice {
			return nil, nil, fmt.Errorf("%s is given twice", x.name)
		}
		if x.value == "" {
			values[x.name], args = x.name, args[1:]
			continue
		}
		if len(args) < 2 || args[1] == "" {
			return nil, nil, fmt.Errorf("%s needs a value: %s", x.name, x.value)
		}
		if len(x.choices) > 0 && !slices.Contains(x.choices, args[1]) {
			return nil, nil, fmt.Errorf("%s must be one of %s", x.name, strings.Join(x.choices, ", "))
		}
		values[x.name], args = args[1], args[2:]
		if x.name == instanceOption.name && values[x.name] == vrf.Default {
			values[x.name] = "" // for the API
		}
	}
	return values, plain, nil
}

// number reads a numeric option.
func number(values map[string]string, name string, def, lowest, highest int) (int, error) {
	v, ok := values[name]
	if !ok {
		return def, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < lowest || n > highest {
		return 0, fmt.Errorf("%s must be from %d to %d", name, lowest, highest)
	}
	return n, nil
}

// completer offers a first argument, if first is not nil, and the options that
// are not used yet.
func (o options) completer(first completion) completion {
	return func(s *Shell, ctx context.Context, args []string) []config.Candidate {
		if n := len(args); n > 0 {
			if x, err := o.find(args[n-1]); err == nil && x.value != "" {
				return x.values(s, ctx)
			}
		}
		var out []config.Candidate
		if first != nil && len(args) == 0 {
			out = first(s, ctx, args)
		}
		for _, x := range o {
			if !slices.Contains(args, x.name) {
				out = append(out, config.Candidate{Word: x.name, Help: x.help})
			}
		}
		return out
	}
}

// after offers the options once the required first argument is there.
func (o options) after(first completion) completion {
	rest := o.completer(nil)
	return func(s *Shell, ctx context.Context, args []string) []config.Candidate {
		if len(args) == 0 {
			return first(s, ctx, args)
		}
		return rest(s, ctx, args)
	}
}

func (x option) values(s *Shell, ctx context.Context) (out []config.Candidate) {
	if x.dynamic != nil {
		return x.dynamic(s, ctx, nil)
	}
	for _, c := range x.choices {
		out = append(out, config.Candidate{Word: c, Help: x.help})
	}
	if len(out) == 0 {
		out = []config.Candidate{{Word: x.value, Help: x.help}}
	}
	return out
}

// "vrf" is shorter to type, and what many are used to.
var instanceOption = option{name: "instance", alias: "vrf", value: "<instance>", help: `Routing instance, or "vrf" for short`, dynamic: func(s *Shell, ctx context.Context, _ []string) []config.Candidate {
	return s.completePath(ctx, []string{"routing-instances"}, nil)
}}
