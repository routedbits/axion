package packages

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// Notices says where the source of a package has copyright notices, see
// build/licenses/notices.txt.
type Notices struct {
	Origin string
	texts  []string
	files  *regexp.Regexp
}

// ReadNotices reads which packages have notices to collect.
func ReadNotices(licenses string) (out []Notices, err error) {
	file := filepath.Join(licenses, "notices.txt")
	b, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	for line := range strings.Lines(string(b)) {
		f := strings.Fields(line)
		if len(f) == 0 || f[0][0] == '#' {
			continue
		}
		if len(f) != 3 {
			return nil, fmt.Errorf("%s: cannot read %q", file, line)
		}
		files, err := regexp.Compile(f[2])
		if err != nil {
			return nil, fmt.Errorf("%s: %w", file, err)
		}
		out = append(out, Notices{f[0], strings.Split(f[1], ","), files})
	}
	return out, nil
}

// File is where the notices are.
func (n Notices) File(licenses string) string { return filepath.Join(licenses, "notices", n.Origin) }

// Title is the first line of the file, which says what it is for.
func (n Notices) Title(version string) string {
	upstream, _, _ := strings.Cut(version, "-r")
	return "From the source of " + n.Origin + " " + upstream + ":\n"
}

// Collect returns the license of a package and all notices in its files. The source is
// in a directory as Recipes.Fetch leaves it.
func (n Notices) Collect(ctx context.Context, dir, version string) ([]byte, error) {
	archives, err := filepath.Glob(filepath.Join(dir, "*.tar.*"))
	if err != nil {
		return nil, err
	}
	if len(archives) != 1 {
		return nil, fmt.Errorf("%s has %d archives, not one", dir, len(archives))
	}
	tmp, err := os.MkdirTemp("", "notices")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(tmp) }()
	if out, err := exec.CommandContext(ctx, "tar", "-xf", archives[0], "-C", tmp).CombinedOutput(); err != nil {
		return nil, fmt.Errorf("%s: %w\n%s", archives[0], err, out)
	}
	top, err := filepath.Glob(filepath.Join(tmp, "*"))
	if err != nil {
		return nil, err
	}
	if len(top) != 1 {
		return nil, fmt.Errorf("%s has %d directories, not one", archives[0], len(top))
	}
	out := bytes.NewBufferString(n.Title(version))
	for _, t := range n.texts {
		if t == "-" {
			continue
		}
		b, err := os.ReadFile(filepath.Join(top[0], t))
		if err != nil {
			return nil, err
		}
		fmt.Fprintf(out, "\n%s\n", strings.TrimSpace(string(b)))
	}
	var all notices
	source := os.DirFS(top[0])
	err = fs.WalkDir(source, ".", func(file string, d fs.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() || !isSource.MatchString(file) || !n.files.MatchString(file) {
			return err
		}
		b, err := fs.ReadFile(source, file)
		all.add(string(b))
		return err
	})
	if err == nil && len(all) == 0 {
		err = errors.New("no notices")
	}
	if err != nil {
		return nil, fmt.Errorf("%s: %w", n.Origin, err)
	}
	all.write(out)
	return out.Bytes(), nil
}

var (
	isSource  = regexp.MustCompile(`\.[chlyS]$`)
	comment   = regexp.MustCompile(`(?s)/\*.*?\*/|(?m:^[ \t]*//[^\n]*\n)+`)
	frame     = regexp.MustCompile(`^[ \t]*(/\*+-?|//+|\*+/|\*)?|[ \t]*\*+/[ \t]*$`)
	copyright = regexp.MustCompile(`(?i)copyright.*[0-9]{4}|copyright (\(c\)|©)|\(c\) [0-9]{4}|©`)
	grant     = regexp.MustCompile(`(?i)` + strings.ReplaceAll(`permission to (use|copy),? (copy|modify|this|and|or)|permission is (hereby )?granted|permitted provided|unrestricted use|without fee|free software`, " ", `[\s*/]+`))
	revision  = regexp.MustCompile(`^(from: )?(@\(#\)|\$[A-Za-z]+:.*\$$)`)
	sentence  = regexp.MustCompile(`(?i)^(redistribution|permission|this |the (author|above|following|software)|licensed|all rights|see |distributed|you |for )`)
	legal     = regexp.MustCompile(`(?i)permi|redistribut|licen[cs]|warrant|liab|condition|derived|contribut|credit|public domain|rights reserved`)
)

// notice is who has the copyright of files under the same conditions.
type notice struct {
	holders    []string
	conditions string
}

type notices []*notice

// add takes the comments of a file that have a copyright, or give a permission: some
// authors do so without a line about the copyright.
func (l *notices) add(source string) {
	for _, c := range comment.FindAllString(source, -1) {
		has := copyright.MatchString(c)
		if !has && !grant.MatchString(c) {
			continue
		}
		var holders, rest []string
		inHolder := false
		for line := range strings.Lines(c) {
			line = strings.TrimRight(frame.ReplaceAllString(strings.TrimRight(line, "\r\n"), ""), " \t")
			text := strings.Join(strings.Fields(line), " ")
			switch {
			case revision.MatchString(text): // would keep the same terms apart
			case copyright.MatchString(text):
				holders, inHolder = append(holders, text), true
			case inHolder && text != "" && !sentence.MatchString(text):
				holders[len(holders)-1] += " " + text
			default:
				inHolder = false
				rest = append(rest, line)
			}
		}
		// What the file is for is not a part of it.
		paragraphs := strings.Split(strings.Join(rest, "\n"), "\n\n")
		for has && len(paragraphs) > 0 && !legal.MatchString(paragraphs[0]) {
			paragraphs = paragraphs[1:]
		}
		for has && len(paragraphs) > 0 && !legal.MatchString(paragraphs[len(paragraphs)-1]) {
			paragraphs = paragraphs[:len(paragraphs)-1]
		}
		conditions := strings.Trim(strings.Join(paragraphs, "\n\n"), "\n")
		same := func(n *notice) bool { return slices.Equal(strings.Fields(n.conditions), strings.Fields(conditions)) }
		i := slices.IndexFunc(*l, same)
		if i < 0 {
			i = len(*l)
			*l = append(*l, &notice{conditions: conditions})
		}
		(*l)[i].holders = append((*l)[i].holders, holders...)
	}
}

func (l notices) write(b *bytes.Buffer) {
	for _, n := range l {
		slices.Sort(n.holders)
		fmt.Fprint(b, "\n--------\n")
		if len(n.holders) > 0 {
			fmt.Fprintf(b, "\n%s\n", strings.Join(slices.Compact(n.holders), "\n"))
		}
		if n.conditions != "" {
			fmt.Fprintf(b, "\n%s\n", n.conditions)
		}
	}
}
