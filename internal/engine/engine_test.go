package engine

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/routedbits/axion/internal/config"
	"github.com/routedbits/axion/internal/schema"
)

// fakeFeature is a system whose whole state is one string.
type fakeFeature struct {
	name    string
	state   string
	applies int
	fail    map[string]error // by value
	check   error
	during  func(v string) // is called by Apply
}

func (f *fakeFeature) Name() string { return f.name }
func (f *fakeFeature) Schema() []*schema.Node {
	return []*schema.Node{{Name: f.name, Help: "h", Kind: schema.Leaf, Type: schema.Text}}
}
func (f *fakeFeature) Validate(c *config.Node) []error {
	if c.Str(f.name) == "invalid" {
		return []error{errors.New(f.name + " is invalid")}
	}
	return nil
}
func (f *fakeFeature) Check(context.Context, *config.Node) error { return f.check }
func (f *fakeFeature) Apply(ctx context.Context, c *config.Node) error {
	f.applies++
	v := c.Str(f.name)
	if f.during != nil {
		f.during(v)
	}
	if v == "hangs" {
		<-ctx.Done()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := f.fail[v]; err != nil {
		return err
	}
	f.state = v
	return nil
}

type fixture struct {
	*Engine
	t     *testing.T
	a, b  *fakeFeature
	store DirStore
	fire  func() // the armed confirm timer
}

func newFixture(t *testing.T, store DirStore) *fixture {
	t.Helper()
	f := &fixture{t: t, store: store,
		a: &fakeFeature{name: "a", fail: map[string]error{}},
		b: &fakeFeature{name: "b", fail: map[string]error{}}}
	e, err := New(store, slog.New(slog.DiscardHandler), f.a, f.b)
	if err != nil {
		t.Fatal(err)
	}
	e.Now = func() time.Time { return time.Unix(1000, 0) }
	e.After = func(_ time.Duration, fn func()) func() {
		f.fire = fn
		return func() {}
	}
	f.Engine = e
	if err := e.Boot(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	return f
}

func setup(t *testing.T) *fixture { return newFixture(t, DirStore{t.TempDir(), 5}) }

func (f *fixture) set(name, value string) {
	f.t.Helper()
	if err := f.Edit("", func(c *config.Node) error { return c.Set([]string{name, value}) }); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fixture) commit(o CommitOptions) {
	f.t.Helper()
	if err := f.Commit(context.Background(), o); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fixture) wantState(a, b string) {
	f.t.Helper()
	if f.a.state != a || f.b.state != b {
		f.t.Errorf("system is a=%q b=%q, want a=%q b=%q", f.a.state, f.b.state, a, b)
	}
	if r := f.Running(); r.Str("a") != a || r.Str("b") != b {
		f.t.Errorf("running is %q, want a=%q b=%q", config.Text(r, config.Options{}), a, b)
	}
}

func TestCommitAppliesAndSurvivesRestart(t *testing.T) {
	f := setup(t)
	f.set("a", "1")
	f.wantState("", "")
	f.commit(CommitOptions{User: "jo", Comment: "first"})
	f.wantState("1", "")

	again := newFixture(t, f.store)
	again.wantState("1", "")
	h, err := again.History()
	if err != nil || len(h) != 1 || h[0].User != "jo" || h[0].Comment != "first" {
		t.Errorf("history = %+v, %v", h, err)
	}
}

func TestFailedApplyRestoresPreviousState(t *testing.T) {
	f := setup(t)
	f.set("a", "1")
	f.commit(CommitOptions{})
	f.set("a", "2")
	f.set("b", "boom")
	f.b.fail["boom"] = errors.New("kernel said no")
	err := f.Commit(context.Background(), CommitOptions{})
	if err == nil || !strings.Contains(err.Error(), "b: kernel said no") {
		t.Errorf("err = %v", err)
	}
	f.wantState("1", "")
	if c, _ := f.Candidate(); c.Str("a") != "2" {
		t.Error("the user's candidate was lost")
	}
	if h, _ := f.History(); len(h) != 1 {
		t.Errorf("failed commit was recorded: %+v", h)
	}
}

// TestTimeoutRestoresPreviousState: a commit that has used up its time does not leave the system
// half configured.
func TestTimeoutRestoresPreviousState(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := setup(t)
		f.set("a", "1")
		f.commit(CommitOptions{})
		f.set("a", "2")
		f.set("b", "hangs")
		err := f.Commit(t.Context(), CommitOptions{})
		if !errors.Is(err, context.DeadlineExceeded) || strings.Contains(err.Error(), "restoring") {
			t.Errorf("err = %v", err)
		}
		f.wantState("1", "")
	})
}

// TestRunningDoesNotWait: the daemon is asked all the time whether it still works, and restarted if
// it does not answer. A commit that takes long must not look like that.
func TestRunningDoesNotWait(t *testing.T) {
	f := setup(t)
	f.set("a", "1")
	f.commit(CommitOptions{})
	began, end, done := make(chan bool), make(chan bool), make(chan error, 1)
	f.a.during = func(string) { close(began); <-end }
	f.set("a", "2")
	go func() { done <- f.Commit(context.Background(), CommitOptions{}) }()
	<-began
	got := make(chan string, 1)
	go func() { got <- f.Running().Str("a") }()
	select {
	case v := <-got:
		if v != "1" {
			t.Errorf("a is %q before the commit is over", v)
		}
	case <-time.After(5 * time.Second):
		t.Error("waits for the commit")
	}
	close(end)
	if err := <-done; err != nil {
		t.Error(err)
	}
	f.wantState("2", "")
}

func TestFailedRestoreIsReported(t *testing.T) {
	f := setup(t)
	f.set("b", "x")
	f.b.fail["x"] = errors.New("cause")
	f.b.fail[""] = errors.New("restore failed")
	err := f.Commit(context.Background(), CommitOptions{})
	if err == nil || !strings.Contains(err.Error(), "cause") || !strings.Contains(err.Error(), "restore failed") {
		t.Errorf("err = %v", err)
	}
}

func TestInvalidCandidateTouchesNothing(t *testing.T) {
	f := setup(t)
	before := f.a.applies
	f.set("a", "invalid")
	if err := f.Commit(context.Background(), CommitOptions{}); !errors.Is(err, ErrInvalid) {
		t.Errorf("err = %v", err)
	}
	f.set("a", "ok")
	f.b.check = errors.New("dry run failed")
	if err := f.Check(context.Background()); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "dry run") {
		t.Errorf("err = %v", err)
	}
	if f.a.applies != before {
		t.Error("Apply was called")
	}
}

func TestSaveFailureRestoresPreviousState(t *testing.T) {
	f := setup(t)
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	f.Engine.store = DirStore{filepath.Join(file, "sub"), 5}
	f.set("a", "1")
	if err := f.Commit(context.Background(), CommitOptions{}); err == nil {
		t.Fatal("commit succeeded without being saved")
	}
	f.wantState("", "")
}

func TestUnconfirmedCommitRollsBack(t *testing.T) {
	f := setup(t)
	f.set("a", "1")
	f.commit(CommitOptions{})
	f.set("a", "2")
	f.commit(CommitOptions{Confirm: time.Minute})
	f.wantState("2", "")
	if got := f.PendingUntil(); !got.Equal(time.Unix(1060, 0)) {
		t.Errorf("deadline %v", got)
	}
	// A power cut now must also come back with the old configuration.
	newFixture(t, f.store).wantState("1", "")

	f.fire()
	f.wantState("1", "")
	if c, _ := f.Candidate(); c.Str("a") != "1" {
		t.Error("candidate still holds the rejected change")
	}
	if !f.PendingUntil().IsZero() {
		t.Error("still pending")
	}
}

func TestSecondCommitConfirms(t *testing.T) {
	f := setup(t)
	f.set("a", "2")
	f.commit(CommitOptions{Confirm: time.Minute})
	late := f.fire
	f.commit(CommitOptions{User: "jo"})
	late() // lost the race against the confirmation
	f.wantState("2", "")
	newFixture(t, f.store).wantState("2", "")
}

func TestRepeatedConfirmedCommitsReturnToTheLastGoodState(t *testing.T) {
	f := setup(t)
	f.set("a", "good")
	f.commit(CommitOptions{})
	for _, v := range []string{"try1", "try2"} {
		f.set("a", v)
		f.commit(CommitOptions{Confirm: time.Minute})
	}
	f.fire()
	f.wantState("good", "")
}

func TestCommitDetectsForeignChanges(t *testing.T) {
	f := setup(t)
	f.set("a", "1")
	_, rev := f.Candidate()
	f.set("b", "someone else")
	if err := f.Commit(context.Background(), CommitOptions{Revision: rev}); !errors.Is(err, ErrConflict) {
		t.Errorf("err = %v", err)
	}
	_, rev = f.Candidate()
	f.commit(CommitOptions{Revision: rev})
}

func TestRollback(t *testing.T) {
	f := setup(t)
	if err := f.Rollback("", 0); err != nil {
		t.Errorf("rollback 0 on a fresh system: %v", err)
	}
	for _, v := range []string{"1", "2", "3"} {
		f.set("a", v)
		f.commit(CommitOptions{})
	}
	if err := f.Rollback("", 2); err != nil {
		t.Fatal(err)
	}
	f.wantState("3", "") // not before the commit
	f.commit(CommitOptions{})
	f.wantState("1", "")
	for _, n := range []int{-1, 99} {
		if err := f.Rollback("", n); !errors.Is(err, ErrNoCommit) {
			t.Errorf("rollback %d: %v", n, err)
		}
	}
}

func TestFailedEditLeavesCandidate(t *testing.T) {
	f := setup(t)
	_, before := f.Candidate()
	err := f.Edit("", func(c *config.Node) error {
		return errors.Join(c.Set([]string{"a", "half"}), c.Set([]string{"bogus"}))
	})
	c, after := f.Candidate()
	if err == nil || c.Has("a") || before != after {
		t.Errorf("err=%v candidate=%v revision %d -> %d", err, c.Children, before, after)
	}
}

func TestHistoryIsBoundedAndSkipsNoOps(t *testing.T) {
	f := setup(t)
	for _, v := range []string{"1", "2", "3", "4", "5", "6", "7"} {
		f.set("a", v)
		f.commit(CommitOptions{})
		f.commit(CommitOptions{})
	}
	h, err := f.History()
	if err != nil || len(h) != 5 || h[0].Seq != 7 || h[4].Seq != 3 {
		t.Errorf("history = %+v, %v", h, err)
	}
}

func TestBootFallsBackToOlderCommit(t *testing.T) {
	f := setup(t)
	f.set("a", "good")
	f.commit(CommitOptions{})
	for i, body := range []string{`{"seq":2,"config":"a invalid;"}`, `{"seq":3,"config":"bogus;"}`, `{trunc`} {
		name := filepath.Join(f.store.Dir, "commit-0000000000000000000"+string(rune('2'+i))+".json")
		if err := os.WriteFile(name, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	e, err := New(f.store, slog.New(slog.DiscardHandler), f.a, f.b)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.Boot(context.Background(), false); err == nil {
		t.Error("damage was not reported")
	}
	if got := e.Running().Str("a"); got != "good" {
		t.Errorf("running a=%q", got)
	}
	// The newest file is damaged, which is no reason to try another version, but the one before is.
	if u := e.Unused(); u == nil || !u.Time.IsZero() || u.Active.Unix() != 1000 {
		t.Errorf("unused: %+v", u)
	}
	if err := e.Usable(); err == nil || !strings.Contains(err.Error(), `unknown statement "bogus"`) {
		t.Errorf("usable: %v", err)
	}
	if got, _ := e.At(0); got.Str("a") != "" {
		t.Errorf("the unused commit was replaced: %q", got.Str("a"))
	}
	if err := e.Commit(t.Context(), CommitOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := e.Usable(); err != nil || e.Unused() != nil || e.store.Newest() != 5 {
		t.Errorf("after a commit: %v, %+v, number %d", err, e.Unused(), e.store.Newest())
	}
}

// TestUsable: a damaged file alone says nothing about the version, and no commit is none that is unused.
func TestUsable(t *testing.T) {
	f := setup(t)
	if err := f.Usable(); err != nil || f.Unused() != nil {
		t.Errorf("without commits: %v, %+v", err, f.Unused())
	}
	f.set("a", "good")
	f.commit(CommitOptions{})
	if err := os.WriteFile(f.store.file(7), []byte("{trunc"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := f.Usable(); err != nil {
		t.Errorf("with a damaged file: %v", err)
	}
	// One without a configuration of its own is damaged as well, and no reason to leave.
	if err := os.WriteFile(f.store.file(8), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := f.Usable(); err != nil {
		t.Errorf("with an empty file: %v", err)
	}
	// The same configuration again makes an end of it.
	if err := f.Boot(t.Context(), false); err == nil || f.Unused() == nil {
		t.Errorf("damage was not reported: %v", err)
	}
	f.commit(CommitOptions{})
	if f.Unused() != nil || f.store.Newest() != 9 {
		t.Errorf("after the same commit: %+v, number %d", f.Unused(), f.store.Newest())
	}
	if err := f.Boot(t.Context(), true); err != nil && !strings.Contains(err.Error(), "commit-") || f.Unused() != nil {
		t.Errorf("recovery: %v, %+v", err, f.Unused())
	}
}

func TestBootContinuesPastFailingFeature(t *testing.T) {
	f := setup(t)
	f.set("a", "1")
	f.set("b", "2")
	f.commit(CommitOptions{})
	a := &fakeFeature{name: "a", fail: map[string]error{"1": errors.New("no such device")}}
	b := &fakeFeature{name: "b"}
	e, err := New(f.store, slog.New(slog.DiscardHandler), a, b)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.Boot(context.Background(), false); err == nil || !strings.Contains(err.Error(), "a: no such device") {
		t.Errorf("err = %v", err)
	}
	if b.state != "2" {
		t.Error("b was not configured")
	}
}

func TestRecoveryIgnoresTheConfigurationButKeepsIt(t *testing.T) {
	f := setup(t)
	f.set("a", "locked out")
	f.commit(CommitOptions{})
	if err := f.Boot(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	f.wantState("", "")
	if err := f.Rollback("", 0); err != nil {
		t.Fatal(err)
	}
	if c, _ := f.Candidate(); c.Str("a") != "locked out" {
		t.Error("the old configuration is gone")
	}
}

func TestDefaultTimerFires(t *testing.T) {
	e, err := New(DirStore{t.TempDir(), 5}, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	stop := e.After(time.Millisecond, func() { close(done) })
	<-done
	stop()
}

func TestNewRejectsClashingFeatures(t *testing.T) {
	a := &fakeFeature{name: "a"}
	if _, err := New(DirStore{}, nil, a, a); err == nil {
		t.Error("accepted")
	}
}

func TestParseFormats(t *testing.T) {
	f := setup(t)
	for format, in := range map[string]string{"": "a 1;", "text": "a 1;", "set": "set a 1", "json": `{"a":"1"}`} {
		n, _ := f.Candidate()
		if err := Parse(n, format, in); err != nil || n.Str("a") != "1" {
			t.Errorf("%s: %v", format, err)
		}
	}
	if err := Parse(f.Running(), "xml", ""); err == nil {
		t.Error("xml accepted")
	}
}

func TestSeed(t *testing.T) {
	store := DirStore{t.TempDir(), 5}
	f := newFixture(t, store)
	for _, bad := range []string{"a {", "a invalid;"} {
		if err := f.Seed(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	for _, text := range []string{"a first;", "a second;"} { // the second one is too late
		if err := f.Seed(text); err != nil {
			t.Fatal(err)
		}
	}
	f.wantState("", "") // only Boot applies it
	newFixture(t, store).wantState("first", "")
}

func TestReapply(t *testing.T) {
	f := setup(t)
	f.set("a", "1")
	f.set("b", "2")
	f.commit(CommitOptions{})
	f.set("a", "candidate")
	f.a.state, f.b.state = "changed", "changed"
	if err := f.Reapply(context.Background()); err != nil {
		t.Fatal(err)
	}
	f.wantState("1", "2")
	f.b.state = "changed"
	f.a.fail["1"] = errors.New("kernel said no")
	if err := f.Reapply(context.Background()); err == nil || !strings.Contains(err.Error(), "a: kernel said no") {
		t.Errorf("err = %v", err)
	}
	f.wantState("1", "2") // b was still repaired
	f.b.state = "changed"
	if err := f.ReapplyFeature(context.Background(), "b"); err != nil { // the problem of a does not matter
		t.Error(err)
	}
	f.wantState("1", "2")
	if err := f.ReapplyFeature(context.Background(), "c"); err == nil {
		t.Error("no error for an unknown feature")
	}
}
