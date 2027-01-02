package cli

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/routedbits/axion/internal/api"
)

var (
	errTooLong    = errors.New("the configuration is too long")
	errUnfinished = errors.New("the connection ended before the text did, so none of it is used")
)

// Script runs the commands in r, one per line, until one of them fails. Lines
// after "load" up to one with a single dot, or to the end, are what is loaded.
// Empty lines and those that start with # are ignored.
func (s *Shell) Script(ctx context.Context, r io.Reader) error {
	defer s.release(ctx)
	in := bufio.NewScanner(r)
	in.Buffer(nil, 1<<20)
	n := 0
	s.ReadBlock = func() (string, error) {
		var b strings.Builder
		for in.Scan() {
			n++
			if in.Text() == "." {
				break
			}
			if b.WriteString(in.Text() + "\n"); b.Len() > api.MaxConfig {
				return "", errTooLong
			}
		}
		return b.String(), in.Err()
	}
	for in.Scan() {
		n++
		line := strings.TrimSpace(in.Text())
		if line == "" || line[0] == '#' {
			continue
		}
		switch err := s.Run(ctx, line); {
		case errors.Is(err, ErrExit):
			return nil
		case err != nil:
			return fmt.Errorf("line %d: %s: %w", n, line, err)
		}
	}
	return in.Err()
}
