package auth

import (
	"errors"
	"time"
)

// Link is a connection whose client has logged in once and can open several
// sessions. If one of them is ended, all of it must end: it could open another.
type Link struct {
	user string
	from string
	gone chan struct{}
	over bool
	by   string // who has ended it
}

// Gone is closed when somebody has ended the login.
func (l *Link) Gone() <-chan struct{} { return l.gone }

// Join notes a connection, until Leave.
func (a *Authenticator) Join(user, from string) *Link {
	l := &Link{user: user, from: from, gone: make(chan struct{})}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.links[l] = true
	return l
}

// Leave forgets a connection that has ended.
func (a *Authenticator) Leave(l *Link) {
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.links, l)
}

// ending is what is left of a session that somebody has ended, to tell its user.
type ending struct {
	by string
	at time.Time
}

// memory is how long that is known.
const memory = time.Minute

// EndedError is returned for sessions that somebody else has ended.
type EndedError struct{ By string }

func (e EndedError) Error() string { return "logged out by " + e.By }

// Errors of End.
var (
	ErrNoLogin = errors.New("there is no such login")
	ErrOwn     = errors.New("this is your own login")
)

// End ends the login with this ID or, if it is 0, all logins of a user but the one
// that token belongs to. by is who wants that. It returns the logins that have ended, and
// connections without a session as logins without an ID.
func (a *Authenticator) End(token, by string, id uint64, user string) ([]Login, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	now, own := a.Now(), HashToken(token)
	for k, e := range a.ended {
		if now.Sub(e.at) > memory {
			delete(a.ended, k)
		}
	}
	links := map[*Link]bool{}
	hashes := map[string]bool{}
	mine := a.sessions[own].link // nil without one
	for k, s := range a.sessions {
		switch {
		case now.After(s.expires):
		case id == 0 && s.user == user && k != own && (mine == nil || s.link != mine), id != 0 && s.id == id:
			if k == own || mine != nil && s.link == mine {
				return nil, ErrOwn
			}
			hashes[k] = true
			if s.link != nil {
				links[s.link] = true
			}
		}
	}
	if id == 0 { // also those without a session
		for l := range a.links {
			if l.user == user && l != mine && !l.over {
				links[l] = true
			}
		}
	}
	if len(hashes) == 0 && len(links) == 0 {
		return nil, ErrNoLogin
	}
	out := []Login{}
	used := map[*Link]bool{}
	for k, s := range a.sessions {
		if hashes[k] || s.link != nil && links[s.link] {
			out = append(out, Login{ID: s.id, User: s.user, Origin: s.origin, Since: s.opened, LastUsed: s.used})
			used[s.link] = true
			a.ended[k] = ending{by, now}
			a.drop(k)
		}
	}
	for l := range links {
		if !l.over {
			if !used[l] {
				out = append(out, Login{User: l.user, Origin: Origin{SSH, l.from}})
			}
			l.over, l.by = true, by
			close(l.gone)
		}
	}
	return out, nil
}

// Gone returns a channel that is closed when the session with this token ends, or nil
// if there is none.
func (a *Authenticator) Gone(token string) <-chan struct{} {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.sessions[HashToken(token)].gone
}

// drop removes a session. The caller has the lock.
func (a *Authenticator) drop(hash string) {
	if s, ok := a.sessions[hash]; ok {
		close(s.gone)
		delete(a.sessions, hash)
	}
}
