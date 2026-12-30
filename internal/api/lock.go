package api

import (
	"context"
	"net/http"

	"github.com/routedbits/axion/internal/engine"
)

// lockHeader proves that a request comes from the holder of the lock.
const lockHeader = "Axion-Lock"

// lock holds the lock for as long as the request lasts, so that no client can
// leave it behind.
func (s *Server) lock(_ http.ResponseWriter, r *http.Request) (any, error) {
	from := r.RemoteAddr
	if r.Context().Value(localKey) != nil {
		from = "console or SSH"
	}
	l, err := s.Engine.Lock(identity(r).User, from)
	if err != nil {
		return nil, err
	}
	v := lines(func(ctx context.Context, emit func(any) error) error {
		if err := emit(Lock{l.ID, l.User, l.From, l.Since}); err != nil {
			return err
		}
		select {
		case <-l.Done:
			return engine.ErrLockLost
		case <-ctx.Done():
			return nil
		}
	})
	v.end = func() { s.Engine.Unlock(l.ID) }
	return v, nil
}

func (s *Server) lockStatus(http.ResponseWriter, *http.Request) (any, error) {
	l := s.Engine.Locked()
	if l == nil {
		return LockStatus{}, nil
	}
	return LockStatus{&Lock{User: l.User, From: l.From, Since: l.Since}}, nil // the ID is a secret
}

func (s *Server) unlock(_ http.ResponseWriter, r *http.Request) (any, error) {
	if id := r.Header.Get(lockHeader); id != "" {
		s.Engine.Unlock(id) // never that of somebody else
		return nil, nil
	}
	return nil, s.Engine.ClearLock(identity(r).User)
}
