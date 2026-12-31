package supervise

import (
	"context"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"log/slog"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func fast(t *testing.T) (*Supervisor, *atomic.Int32) {
	var exits atomic.Int32
	return &Supervisor{Log: slog.New(slog.DiscardHandler), Exit: func() { exits.Add(1) },
		firstPause: time.Millisecond, grace: 50 * time.Millisecond, busyLimit: 50 * time.Millisecond}, &exits
}

func wait(t *testing.T, what string, f func() bool) {
	t.Helper()
	for range 500 {
		if f() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("timeout: ", what)
}

func block(ctx context.Context) error { <-ctx.Done(); return nil }

// TestFailures: whatever a part does wrong, it runs again and the others go on.
func TestFailures(t *testing.T) {
	for name, fail := range map[string]func(context.Context) error{
		"panic":          func(context.Context) error { panic("broken") },
		"error":          func(context.Context) error { return errors.New("broken") },
		"ends":           Loop(func(context.Context) {}),
		"hangs":          func(ctx context.Context) error { defer Busy(ctx)(); return block(ctx) },
		"panic in child": func(context.Context) error { return <-Result("child", func() error { panic("broken") }) },
	} {
		t.Run(name, func(t *testing.T) {
			s, exits := fast(t)
			var other, calls, again atomic.Int32
			s.Again = func() { again.Add(1) }
			s.Go(t.Context(), Part{Name: "other", Run: func(ctx context.Context) error { other.Add(1); return block(ctx) }})
			h := s.Go(t.Context(), Part{Name: "part", Run: func(ctx context.Context) error {
				if calls.Add(1) <= 3 {
					return fail(ctx)
				}
				return block(ctx)
			}})
			wait(t, "the part runs again", func() bool { return calls.Load() == 4 })
			l := s.Status()
			if len(l) != 2 || l[0].Restarts != 0 || l[1].Name != "part" || l[1].Restarts != 3 || l[1].Error == "" || l[1].Since.IsZero() {
				t.Errorf("status: %+v", l)
			}
			if again.Load() != 3 {
				t.Errorf("told %d times that work may be half done", again.Load())
			}
			if other.Load() != 1 || exits.Load() != 0 {
				t.Errorf("others were disturbed: %d starts, %d exits", other.Load(), exits.Load())
			}
			h.Stop()
			if l := s.Status(); len(l) != 1 {
				t.Errorf("still there: %+v", l)
			}
		})
	}
}

// TestCannotBeStopped: the last resort is to start the daemon again.
func TestCannotBeStopped(t *testing.T) {
	for name, busy := range map[string]bool{"hangs": true, "removed": false} {
		t.Run(name, func(t *testing.T) {
			s, exits := fast(t)
			release, stopped := make(chan struct{}), make(chan struct{})
			h := s.Go(t.Context(), Part{Name: "part", Run: func(ctx context.Context) error {
				if busy {
					defer Busy(ctx)()
				}
				<-release
				return nil
			}})
			go func() {
				if !busy {
					h.Stop()
				}
				close(stopped)
			}()
			wait(t, "exit", func() bool { return exits.Load() == 1 })
			close(release)
			<-stopped
			h.Stop()
		})
	}
}

func TestWaitingIsNotHanging(t *testing.T) {
	s, _ := fast(t)
	var calls atomic.Int32
	s.Go(t.Context(), Part{Name: "part", Run: func(ctx context.Context) error {
		calls.Add(1)
		Busy(ctx)()
		return block(ctx)
	}})
	time.Sleep(200 * time.Millisecond)
	if calls.Load() != 1 {
		t.Error("a part that has nothing to do was restarted")
	}
}

func TestRestart(t *testing.T) {
	s, _ := fast(t)
	var calls, once atomic.Int32
	s.Go(t.Context(), Part{Name: "part", Run: func(ctx context.Context) error { calls.Add(1); return block(ctx) }})
	s.Go(t.Context(), Part{Name: "once", Run: func(context.Context) error { once.Add(1); return nil }})
	wait(t, "done", func() bool { return s.Status()[0].Done })
	if !s.Restart("part") || !s.Restart("once") || s.Restart("bogus") {
		t.Error("wrong answers")
	}
	wait(t, "both run again", func() bool { return calls.Load() == 2 && once.Load() == 2 })
}

func TestWithoutSupervisor(t *testing.T) {
	var s *Supervisor
	ran := make(chan struct{})
	s.Go(t.Context(), Part{Name: "x", Run: func(context.Context) error { close(ran); return nil }}).Stop()
	<-ran
	if s.Status() != nil || s.Restart("x") {
		t.Error("nil knows parts")
	}
	Busy(t.Context())()
}

// TestEverythingIsSupervised finds goroutines that would end the daemon with a panic.
// Those that the daemon cannot do without say so in a comment.
func TestEverythingIsSupervised(t *testing.T) {
	const excuse = "// essential:"
	for _, root := range []string{"../../internal", "../../cmd"} {
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") ||
				strings.Contains(filepath.ToSlash(path), "internal/supervise/") {
				return err
			}
			files := token.NewFileSet()
			f, err := parser.ParseFile(files, path, nil, parser.ParseComments)
			if err != nil {
				return err
			}
			excused := map[int]bool{}
			for _, c := range f.Comments {
				if strings.HasPrefix(c.List[0].Text, excuse) {
					excused[files.Position(c.End()).Line] = true
				}
			}
			ast.Inspect(f, func(n ast.Node) bool {
				if n == nil {
					return false
				}
				bare := false
				switch x := n.(type) {
				case *ast.GoStmt:
					bare = true
				case *ast.CallExpr: // of a sync.WaitGroup
					sel, ok := x.Fun.(*ast.SelectorExpr)
					bare = ok && sel.Sel.Name == "Go" && len(x.Args) == 1
				}
				if at := files.Position(n.Pos()); bare && !excused[at.Line] && !excused[at.Line-1] {
					t.Errorf("%s:%d: use internal/supervise instead, or say with %q why the daemon must end if this fails", path, at.Line, excuse)
				}
				return true
			})
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}
