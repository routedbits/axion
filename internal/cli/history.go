package cli

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/routedbits/axion/internal/api"
	"github.com/routedbits/axion/internal/backup"
	"github.com/routedbits/axion/internal/client"
	"github.com/routedbits/axion/internal/config"
)

// Difference is what the commands here print as JSON.
type Difference struct {
	Commit *api.Commit `json:"commit,omitempty"`
	From   string      `json:"from"`
	To     string      `json:"to"`
	Diff   string      `json:"diff"`
}

func (s *Shell) history(ctx context.Context) ([]api.Commit, error) {
	return client.Get[[]api.Commit](ctx, s.Client, "/v1/config/history", nil)
}

func showCommits(s *Shell, ctx context.Context, args []string) error {
	l, err := s.history(ctx)
	if err != nil {
		return err
	}
	if len(args) == 0 {
		return s.show(l, func() {
			s.table(func(row func(...any)) {
				for _, c := range l {
					row(c.ID, c.Time.Format(time.DateTime), c.User, c.Comment)
				}
			})
		})
	}
	id, err := strconv.Atoi(args[0])
	if err != nil || len(args) > 1 {
		return errors.New("usage: show system commit [<number>]")
	}
	if id < 0 || id >= len(l) {
		return fmt.Errorf("there is no commit %d, see: show system commit", id)
	}
	d := Difference{Commit: &l[id], From: strconv.Itoa(id + 1), To: strconv.Itoa(id)}
	oldest := id == len(l)-1
	if !oldest {
		if d.Diff, err = s.Client.Diff(ctx, d.From, d.To); err != nil {
			return err
		}
	} else {
		d.From = ""
	}
	return s.show(d, func() {
		s.printf("Commit %d, %s by %s\n", id, d.Commit.Time.Format(time.DateTime), d.Commit.User)
		if d.Commit.Comment != "" {
			s.printf("%s\n", d.Commit.Comment)
		}
		s.printf("\n")
		if oldest {
			s.printf("This is the oldest commit that is kept, there is nothing to compare it with.\n")
			return
		}
		s.printDiff(d.Diff)
	})
}

func showRollback(s *Shell, ctx context.Context, args []string) error {
	d := Difference{From: "running", To: "0"}
	switch {
	case len(args) == 0:
	case len(args) == 1:
		d.To = args[0]
	case len(args) == 3 && args[0] == "compare":
		d.From, d.To = args[1], args[2]
	default:
		d.To = ""
	}
	_, err1 := strconv.Atoi(d.To)
	if _, err2 := strconv.Atoi(d.From); err1 != nil || err2 != nil && d.From != "running" {
		return errors.New("usage: show system rollback [<number>], or: show system rollback compare <from> <to>")
	}
	var err error
	if d.Diff, err = s.Client.Diff(ctx, d.From, d.To); err != nil {
		return err
	}
	return s.show(d, func() { s.printDiff(d.Diff) })
}

func (s *Shell) printDiff(diff string) {
	if diff == "" {
		s.printf("No differences.\n")
		return
	}
	s.printf("%s", s.paintDiff(diff))
}

func (s *Shell) paintDiff(diff string) string {
	lines := strings.SplitAfter(diff, "\n")
	for i, l := range lines {
		text := strings.TrimSuffix(l, "\n")
		switch {
		case strings.HasPrefix(l, "+"):
			lines[i] = s.paint(green, text) + "\n"
		case strings.HasPrefix(l, "-"):
			lines[i] = s.paint(red, text) + "\n"
		}
	}
	return strings.Join(lines, "")
}

// completeCommits offers the commits with their dates.
func completeCommits(s *Shell, ctx context.Context, args []string) (out []config.Candidate) {
	if len(args) > 0 {
		return nil
	}
	l, _ := s.history(ctx) // only a convenience
	for _, c := range l {
		out = append(out, config.Candidate{Word: strconv.Itoa(c.ID), Help: strings.TrimSpace(c.Time.Format(time.DateTime) + "  " + c.User + "  " + c.Comment)})
	}
	return out
}

func completeRollback(s *Shell, ctx context.Context, args []string) []config.Candidate {
	switch {
	case len(args) == 0:
		return append(completeCommits(s, ctx, nil), config.Candidate{Word: "compare", Help: "Two commits with each other"})
	case args[0] == "compare" && len(args) < 3:
		return completeCommits(s, ctx, nil)
	}
	return nil
}

func showBackup(s *Shell, ctx context.Context) error {
	l, err := client.Get[[]backup.Status](ctx, s.Client, "/v1/system/backup", nil)
	if err != nil {
		return err
	}
	return s.show(l, func() {
		s.table(func(row func(...any)) {
			row("Backup", "State", "Pushed", optional(3, "Commit"), optional(2, "Branch"), optional(1, "Directory"), "Repository")
			for _, b := range l {
				state, pushed, commit := s.paint(green, "up to date"), "-", "-"
				switch {
				case b.Error != "":
					state = s.paint(red, "failed")
				case b.Waiting+b.WaitingFiles > 0:
					state = "waiting"
				}
				if !b.Pushed.IsZero() {
					pushed, commit = b.Pushed.Format(time.DateTime), b.Commit[:min(12, len(b.Commit))]
				}
				row(b.Name, state, pushed, commit, b.Branch, b.Directory, b.URL)
			}
		})
		for _, b := range l {
			if b.PublicKey != "" {
				s.printf("\n%s: key of this router, allow it to write to the repository:\n%s\n", b.Name, b.PublicKey)
			}
			if b.Error != "" {
				s.printf("\n")
				s.paragraph(fmt.Sprintf("%s: %s", b.Name, b.Error))
				s.printf("Next attempt at %s.\n", b.NextAttempt.Format(time.DateTime))
			}
		}
	})
}

func pushBackup(s *Shell, ctx context.Context, args []string) error {
	if len(args) != 1 && (len(args) != 2 || args[1] != "adopt") {
		return errors.New("usage: request system backup push <name> [adopt]")
	}
	q := url.Values{}
	if len(args) == 2 {
		q.Set("adopt", "true")
	}
	if err := s.Client.Do(ctx, http.MethodPost, "/v1/system/backup/"+url.PathEscape(args[0])+"/push", q, nil, nil); err != nil {
		return err
	}
	s.printf("Started. See: show system backup\n")
	return nil
}

func completeBackup(s *Shell, ctx context.Context, args []string) (out []config.Candidate) {
	if len(args) == 1 {
		return []config.Candidate{{Word: "adopt", Help: "Replace what somebody else has put into the directory of this router"}}
	}
	if len(args) > 1 {
		return nil
	}
	l, _ := client.Get[[]backup.Status](ctx, s.Client, "/v1/system/backup", nil) // only a convenience
	for _, b := range l {
		out = append(out, config.Candidate{Word: b.Name, Help: b.URL})
	}
	return out
}
