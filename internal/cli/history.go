package cli

import (
	"cmp"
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
			s.list([]field{{name: "Commit", right: true}, {name: "Time", rank: 2}, {name: "User"}, {name: "Comment", rank: 1, shorten: cutEnd}}, each(l, func(c api.Commit) []string {
				return []string{strconv.Itoa(c.ID), utc(c.Time), cmp.Or(c.User, none), cmp.Or(c.Comment, none)}
			}))
		})
	}
	id, err := strconv.Atoi(args[0])
	if err != nil || len(args) > 1 {
		return errors.New("usage: show system commit [<number>]")
	}
	if id < 0 || id >= len(l) {
		return fmt.Errorf("there is no commit %d", id)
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
		s.printf("Commit %d, %s by %s\n", id, utc(d.Commit.Time), d.Commit.User)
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

func showBackup() *command {
	state := func(s *Shell, b backup.Status) string {
		switch {
		case b.Error != "":
			return s.paint(red, "failed")
		case b.Waiting+b.WaitingFiles > 0:
			return "waiting"
		}
		return s.paint(green, "up to date")
	}
	return entries(command{name: "backup", help: "Copies of the configuration in git repositories; one of them with its key and last error"}, "/v1/system/backup", func(b backup.Status) string { return b.Name },
		func(s *Shell, l []backup.Status) {
			s.sorted([]field{{name: "Backup"}, {name: "State"}, {name: "Pushed", rank: 4}, {name: "Repository", rank: 1, shorten: cutEnd}, {name: "Branch", rank: 5}, {name: "Directory", rank: 5}, {name: "Commit", rank: 6}}, each(l, func(b backup.Status) []string {
				return []string{b.Name, state(s, b), cmp.Or(utc(b.Pushed), none), b.URL, cmp.Or(b.Branch, none), cmp.Or(b.Directory, none), cmp.Or(b.Commit, none)}
			}))
		}, func(s *Shell, b backup.Status) {
			s.facts([][2]string{{"State", state(s, b)}, {"Repository", b.URL}, {"Branch", b.Branch}, {"Directory", b.Directory}, {"Pushed", utc(b.Pushed)}, {"Commit", b.Commit},
				{"Commits waiting", strconv.Itoa(b.Waiting)}, {"Files waiting", strconv.Itoa(b.WaitingFiles)}, {"Last error", b.Error}, {"Next attempt", utc(b.NextAttempt)}})
			if b.PublicKey != "" { // on one line on any terminal, as people copy it
				s.printf("  Public key:%s%s\n", strings.Repeat(" ", width("Commits waiting")-width("Public key")+gap), b.PublicKey)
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
	s.printf("Started.\n")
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
