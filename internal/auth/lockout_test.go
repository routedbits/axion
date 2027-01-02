package auth

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/routedbits/axion/internal/config"
	"github.com/routedbits/axion/internal/schema"
	"github.com/routedbits/axion/internal/testutil"
)

func guarded(t *testing.T, settings string) (*Authenticator, *time.Time) {
	t.Helper()
	hash, err := HashPassword("correct horse")
	if err != nil {
		t.Fatal(err)
	}
	c := testutil.Config(t, []*schema.Node{{Name: "system", Help: "h", Children: []*schema.Node{{Name: "login", Help: "h", Children: []*schema.Node{
		LockoutSchema(),
		{Name: "user", Help: "h", Kind: schema.List, Type: schema.Name, Children: []*schema.Node{
			{Name: "class", Help: "h", Kind: schema.Leaf, Type: schema.Text},
			{Name: "authentication", Help: "h", Children: []*schema.Node{{Name: "encrypted-password", Help: "h", Kind: schema.Leaf, Type: schema.Text}}},
		}},
	}}}}}, fmt.Sprintf(`system { login { %s user jo { class operator; authentication { encrypted-password "%s"; } } } }`, settings, hash))
	a := New(func() *config.Node { return c })
	a.FailDelay = 0
	now := time.Unix(1767000000, 0)
	a.Now = func() time.Time { return now }
	return a, &now
}

func TestLockedOutUntil(t *testing.T) {
	e := LockedOutError{time.Date(2027, 1, 2, 5, 4, 5, 0, time.FixedZone("", 7200))}
	if !strings.HasSuffix(e.Error(), "after 2027-01-02 03:04:05 UTC") {
		t.Error(e)
	}
}

func TestLockout(t *testing.T) {
	a, now := guarded(t, "lockout { attempts 3; minutes 5; exempt 192.0.2.0/24; }")
	try := func(from, password string) error {
		_, _, _, err := a.Login(API, from, "jo", password)
		return err
	}
	var locked LockedOutError
	for i := range 3 {
		if err := try("198.51.100.1:1000", "wrong"); !errors.Is(err, ErrDenied) {
			t.Fatalf("attempt %d: %v", i, err)
		}
	}
	if err := try("198.51.100.1:2000", "correct horse"); !errors.As(err, &locked) || !locked.Until.Equal(now.Add(5*time.Minute)) {
		t.Errorf("not locked out: %v", err)
	}
	if err := try("198.51.100.2:1000", "correct horse"); err != nil {
		t.Errorf("somebody else is locked out: %v", err)
	}
	if l, total := a.Sources(); len(l) != 1 || l[0].Source != "198.51.100.1" || l[0].Failures != 3 || l[0].LockedUntil.IsZero() || l[0].Attempt != (Attempt{API, "jo"}) || total != 3 {
		t.Errorf("sources %+v, %d", l, total)
	}
	// Trying in vain does not make it longer.
	*now = now.Add(5*time.Minute + time.Second)
	if err := try("198.51.100.1:1000", "correct horse"); err != nil {
		t.Errorf("still locked out: %v", err)
	}

	// Exempt networks and the console never are.
	for _, from := range []string{"192.0.2.7:1", "@", "", "[::ffff:192.0.2.7]:1"} {
		for range 5 {
			_ = try(from, "wrong")
		}
		if err := try(from, "correct horse"); err != nil {
			t.Errorf("%q: %v", from, err)
		}
	}
	// A good login forgets the failures before, but not those of others: a user
	// must not get more attempts at the password of somebody else.
	a.Record("198.51.100.4:1", Attempt{API, "admin"}, false)
	a.Record("198.51.100.4:1", Attempt{API, "jo"}, false)
	a.Record("198.51.100.4:1", Attempt{API, "jo"}, true)
	if !a.Record("198.51.100.4:1", Attempt{API, "admin"}, false) {
		t.Error("the login of a user made room for more attempts at another one")
	}
	for range 3 {
		_ = try("198.51.100.3:1", "wrong")
		_ = try("198.51.100.3:1", "wrong")
		if err := try("198.51.100.3:1", "correct horse"); err != nil {
			t.Error(err)
		}
	}
}

func TestLockoutOfIPv6Networks(t *testing.T) {
	a, _ := guarded(t, "")
	for i := range defaultAttempts {
		a.Record(fmt.Sprintf("[2001:db8:0:1::%d]:1", i+1), Attempt{Service: SSH}, false)
	}
	if a.Admit("[2001:db8:0:1::ffff]:1") == nil {
		t.Error("another address of the same network gets in")
	}
	if err := a.Admit("[2001:db8:0:2::1]:1"); err != nil {
		t.Errorf("another network: %v", err)
	}
	if found, err := a.Forgive("2001:db8:0:1::/64"); !found || err != nil || a.Admit("[2001:db8:0:1::1]:1") != nil {
		t.Errorf("not forgiven: %v, %v", found, err)
	}
	if found, err := a.Forgive("2001:db8:0:1::9"); found || err != nil {
		t.Errorf("%v, %v", found, err)
	}
	if _, err := a.Forgive("nonsense"); err == nil {
		t.Error("nonsense accepted")
	}
	// What a stranger sends must not control the terminal of the operator.
	a.Record("198.51.100.1:1", Attempt{SSH, "\x1b[2Jroot" + strings.Repeat("x", 100)}, false)
	if l, _ := a.Sources(); len(l) != 1 || l[0].User != "?[2Jroot"+strings.Repeat("x", 24)+"..." {
		t.Errorf("sources %+v", l)
	}
	if found, _ := a.Forgive(""); !found {
		t.Error("nothing to forgive")
	}
	if l, _ := a.Sources(); len(l) != 0 {
		t.Errorf("left: %+v", l)
	}
}

func TestLockoutHoldsAgainstManyAtOnce(t *testing.T) {
	a, now := guarded(t, "lockout { attempts 2; }")
	var wg sync.WaitGroup
	var mu sync.Mutex
	checked := 0
	for range 20 {
		wg.Go(func() {
			if _, _, _, err := a.Login(API, "198.51.100.1:1", "jo", "wrong"); errors.Is(err, ErrDenied) {
				mu.Lock()
				checked++
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	if checked != 2 {
		t.Errorf("%d passwords were checked, want 2", checked)
	}
	// An attacker with many addresses cannot use up the memory, or make the
	// router forget somebody who has just been locked out.
	for i := range maxSources + 500 {
		*now = now.Add(time.Millisecond)
		a.Record(fmt.Sprintf("10.%d.%d.1:1", i/256, i%256), Attempt{Service: SSH}, false)
		if i == maxSources {
			a.Record("198.51.100.9:1", Attempt{Service: SSH}, false)
			a.Record("198.51.100.9:1", Attempt{Service: SSH}, false)
		}
	}
	if len(a.failed) > maxSources {
		t.Errorf("%d sources", len(a.failed))
	}
	if a.Admit("198.51.100.9:1") == nil {
		t.Error("a recent source was forgotten")
	}
}

// A single source with many connections must not delay others by more than one
// check.
func TestLoginsOfOneSourceTakeTurns(t *testing.T) {
	a, _ := guarded(t, "lockout { attempts 1000; }")
	a.login.Lock() // as if a check took forever
	var wg sync.WaitGroup
	for range 6 {
		wg.Go(func() { _, _, _, _ = a.Login(API, "198.51.100.1:1", "jo", "wrong") })
	}
	waiting := func(source string) (queued, first bool) {
		a.mu.Lock()
		defer a.mu.Unlock()
		p, _ := SourceOf(source)
		t := a.turns[p]
		if t == nil {
			return false, false
		}
		if first = t.TryLock(); first {
			t.Unlock()
		}
		return true, first
	}
	for i := 0; ; i++ {
		if queued, free := waiting("198.51.100.1:1"); queued && !free {
			break
		}
		if i > 1000 {
			t.Fatal("nobody waits")
		}
		time.Sleep(time.Millisecond)
	}
	order := make(chan error, 1)
	wg.Go(func() {
		_, _, _, err := a.Login(API, "198.51.100.2:1", "jo", "correct horse")
		_, total := a.Sources()
		if err == nil && total > 3 {
			err = fmt.Errorf("%d logins of another source came first", total)
		}
		order <- err
	})
	time.Sleep(20 * time.Millisecond) // it is in the queue
	a.login.Unlock()
	if err := <-order; err != nil {
		t.Error(err)
	}
	wg.Wait()
	if len(a.turns) != 0 {
		t.Errorf("left over: %v", a.turns)
	}
}
