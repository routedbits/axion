package api

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/routedbits/axion/internal/auth"
	"github.com/routedbits/axion/internal/bird"
	"github.com/routedbits/axion/internal/config"
	"github.com/routedbits/axion/internal/dns"
	"github.com/routedbits/axion/internal/engine"
	"github.com/routedbits/axion/internal/features/interfaces"
	"github.com/routedbits/axion/internal/features/system"
	"github.com/routedbits/axion/internal/health"
	"github.com/routedbits/axion/internal/image"
	"github.com/routedbits/axion/internal/logs"
	"github.com/routedbits/axion/internal/metrics"
	"github.com/routedbits/axion/internal/netif"
	"github.com/routedbits/axion/internal/outbound"
	"github.com/routedbits/axion/internal/probe"
	"github.com/routedbits/axion/internal/schema"
)

const (
	maxJSON  = 1 << 20
	maxLogin = 4 << 10
	// MaxConfig is the size of the largest configuration that is accepted.
	MaxConfig        = 8 << 20
	defaultRoutes    = 1000
	maxConfirm       = 24 * 60 // minutes
	uploadTimeout    = 30 * time.Minute
	maxWait          = time.Minute // for the end of a login; less than the time for an answer
	contentTypePlain = "text/plain; charset=utf-8"
)

// Server implements the API.
type Server struct {
	// LastResorts, if set, returns the default routes of the container runtime.
	LastResorts func() []netif.DefaultRoute
	Engine      *engine.Engine
	Auth        *auth.Authenticator
	Status      Status
	Routing     Routing
	Firewall    Firewall
	NAT         NAT
	NAT64       NAT64
	Platform    Platform
	Health      Health
	Memory      Memory
	Maintenance Maintenance
	Clock       Clock
	CPU         CPU
	Gateways    Gateways
	DHCPRelay   DHCPRelay
	LLDP        LLDP
	DNS         DNS
	VRRP        VRRP
	BMP         BMP
	SFlow       SFlow
	SpeedServer SpeedServer
	Guest       Guest
	DHCP        DHCP
	Log         *slog.Logger
	Logs        *logs.Buffer
	// Probe examines the path to a destination, see package probe.
	Probe func(ctx context.Context, o probe.Options, emit func(probe.Result) error) error
	// SearchMTU finds the largest packet that reaches a destination.
	SearchMTU func(ctx context.Context, o probe.Options, emit func(probe.Result) error) (probe.PathMTU, error)
	Resolver  *net.Resolver
	// Download reads a small file from another machine, see package outbound.
	Download func(ctx context.Context, address, sha256 string, limit int64) ([]byte, error)
	// Collect gathers metrics.
	Collect      func(ctx context.Context) *metrics.Set
	Certificates Certificates
	Backups      Backups
	DynamicDNS   DynamicDNS
	// Authorities lists the certificates of private authorities.
	Authorities func() []outbound.AuthorityStatus
	// Fingerprint identifies the TLS certificate.
	Fingerprint string
	// SSHFingerprint identifies the SSH host key.
	SSHFingerprint string
	// RevokeInterval is how often the rights of open streams are checked, 0
	// for the default.
	RevokeInterval time.Duration

	streams, expensive, configs, lookups, waiting quota
}

type ctxKey int

const (
	localKey ctxKey = iota
	identityKey
	connKey
	lookupKey
)

// Local marks requests that arrive on the console socket.
func Local(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), localKey, true)))
	})
}

// failure is an error with an HTTP status.
type failure struct {
	status int
	err    error
}

func (f failure) Error() string { return f.err.Error() }
func (f failure) Unwrap() error { return f.err }

func badRequest(err error) error { return failure{http.StatusBadRequest, err} }

func statusOf(err error) int {
	var f failure
	var tooLarge *http.MaxBytesError
	var lockedOut auth.LockedOutError
	var locked engine.LockedError
	var content dns.ContentError
	switch {
	case errors.As(err, &tooLarge):
		return http.StatusRequestEntityTooLarge
	case errors.As(err, &f):
		return f.status
	case errors.As(err, &lockedOut):
		return http.StatusTooManyRequests
	case errors.Is(err, auth.ErrNoLogin):
		return http.StatusNotFound
	case errors.Is(err, auth.ErrOwn):
		return http.StatusBadRequest
	case errors.Is(err, auth.ErrDenied):
		return http.StatusUnauthorized
	case errors.As(err, &locked):
		return http.StatusLocked
	case errors.Is(err, engine.ErrConflict), errors.Is(err, engine.ErrLockLost), errors.Is(err, engine.ErrPending), errors.Is(err, engine.ErrNoLock), errors.Is(err, engine.ErrChanged):
		return http.StatusConflict
	case errors.Is(err, dns.ErrInUse), errors.Is(err, dns.ErrOnlyEarlier):
		return http.StatusConflict
	case errors.Is(err, dns.ErrUnknown), errors.Is(err, dns.ErrNothing), errors.Is(err, dns.ErrNoRecords):
		return http.StatusNotFound
	case errors.Is(err, engine.ErrInvalid), errors.As(err, &content):
		return http.StatusUnprocessableEntity
	case errors.Is(err, health.ErrUnknown), errors.Is(err, engine.ErrNoCommit), errors.Is(err, config.ErrNotFound):
		return http.StatusNotFound
	}
	return http.StatusInternalServerError
}

func reply(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v) // the client is gone if this fails
}

func body[T any](w http.ResponseWriter, r *http.Request) (v T, err error) {
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxJSON))
	d.DisallowUnknownFields()
	if err := d.Decode(&v); err != nil {
		return v, badRequest(fmt.Errorf("request body: %w", err))
	}
	return v, nil
}

func identity(r *http.Request) auth.Identity {
	id, _ := r.Context().Value(identityKey).(auth.Identity)
	return id
}

func bearer(r *http.Request) string {
	t, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	return t
}

// Whoever has the console before the first user exists owns the system. That is
// not for logins that have become invalid: SSH sessions use the socket, too.
func (s *Server) authenticate(r *http.Request) (auth.Identity, error) {
	if r.Context().Value(localKey) != nil && bearer(r) == "" && !s.Auth.HasUsers() {
		return auth.Identity{User: "root", Class: auth.SuperUser}, nil
	}
	if r.URL.Path == "/v1/session" {
		// Sessions of the command line ask for this by themselves while nobody types.
		return s.Auth.Look(bearer(r))
	}
	return s.Auth.Token(bearer(r))
}

// handler answers a request with a value to encode, or an error.
type handler func(w http.ResponseWriter, r *http.Request) (any, error)

// awaitEnd waits until the login of a request ends, but not for long. Without a session,
// or if too many wait already, it returns at once and the client asks again later.
func (s *Server) awaitEnd(r *http.Request) error {
	gone := s.Auth.Gone(bearer(r))
	if user := identity(r).User; gone != nil && s.waiting.take(user) {
		defer s.waiting.give(user)
		select {
		case <-gone:
		case <-time.After(maxWait):
		case <-r.Context().Done():
		}
	}
	_, err := s.Auth.Look(bearer(r))
	var ended auth.EndedError
	switch {
	case errors.As(err, &ended):
		return failure{http.StatusUnauthorized, err}
	case err != nil && bearer(r) != "":
		return failure{http.StatusUnauthorized, errors.New("authentication required")}
	}
	return nil
}

// text is a value that is sent as it is.
type text struct{ contentType, body string }

// configs are the requests for a configuration, which may be large. They do not wait
// for the expensive ones, because nobody can repair anything without them.
var configs = map[string]bool{
	"GET /v1/config":      true,
	"GET /v1/config/diff": true,
}

// expensive are the requests that take much memory or time for a short question.
var expensive = map[string]bool{
	"GET /v1/routes":           true,
	"GET /v1/rpki/prefixes":    true,
	"GET /v1/nat/translations": true,
	"GET /v1/nat64":            true,
	"GET /v1/nat64/clients":    true,
	"GET /v1/system/software":  true,
	"GET /v1/config/history":   true,
	"GET /v1/system/processes": true,

	"GET /v1/dns/zones/{server}/{zone}": true,
	"PUT /v1/dns/zones/{server}/{zone}": true,

	"POST /v1/config/candidate/fetch": true,
}

func (s *Server) route(mux *http.ServeMux, pattern string, need auth.Class, h handler) {
	mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		var v any
		var costs *quota
		switch {
		case expensive[pattern]:
			costs = &s.expensive
		case configs[pattern]:
			costs = &s.configs
		}
		done := func() {}
		defer func() { done() }() // when the answer has been sent
		err := func() (err error) {
			if need > auth.None {
				id, err := s.authenticate(r)
				if err != nil {
					var ended auth.EndedError
					if errors.As(err, &ended) {
						return failure{http.StatusUnauthorized, ended}
					}
					return failure{http.StatusUnauthorized, errors.New("authentication required")}
				}
				if id.Class < need {
					return failure{http.StatusForbidden, fmt.Errorf("class %s may not do this", id.Class)}
				}
				trust(r.Context())
				r = r.WithContext(context.WithValue(r.Context(), identityKey, id))
				if pattern == "GET /v1/routes" {
					// Before the next one: a name server that is slow must not keep others
					// from asking for routes.
					if r, err = s.lookUp(r, id.User); err != nil {
						return err
					}
				}
				if costs != nil {
					if err := costs.wait(r.Context(), id.User); err != nil {
						return err
					}
					done = func() { costs.give(id.User) }
				}
				if r.Method != http.MethodGet {
					s.Log.Info("request", "user", id.User, "method", r.Method, "path", r.URL.Path, "from", r.RemoteAddr)
				}
			}
			v, err = h(w, r)
			return err
		}()
		if err != nil {
			reply(w, statusOf(err), Error{err.Error()})
			return
		}
		switch v := v.(type) {
		case nil:
			w.WriteHeader(http.StatusNoContent)
		case stream:
			s.stream(w, r, v)
		case text:
			w.Header().Set("Content-Type", v.contentType)
			_, _ = io.WriteString(w, v.body)
		default:
			reply(w, http.StatusOK, v)
		}
	})
}

// Handler returns the API.
func (s *Server) Handler() http.Handler {
	s.streams.perUser, s.streams.total = 8, 32
	s.expensive.perUser, s.expensive.total = 2, 4
	s.configs.perUser, s.configs.total = 2, 8
	s.lookups.perUser, s.lookups.total = 4, 16
	s.waiting.perUser, s.waiting.total = 16, 64
	mux := http.NewServeMux()
	s.route(mux, "POST /v1/login", auth.None, s.login)
	s.route(mux, "GET /v1/banner", auth.None, func(http.ResponseWriter, *http.Request) (any, error) {
		return Banner{system.Message(s.Engine.Running(), "banner")}, nil
	})
	s.route(mux, "POST /v1/logout", auth.ReadOnly, func(_ http.ResponseWriter, r *http.Request) (any, error) {
		if r.URL.Query().Get("reason") == "idle" {
			for _, l := range s.Auth.Logins(bearer(r)) {
				if l.Own {
					s.Log.Info("logged out, as no key was pressed", "user", l.User, "service", l.Service, "from", l.From)
				}
			}
		}
		s.Auth.Logout(bearer(r))
		return nil, nil
	})
	s.route(mux, "GET /v1/session", auth.ReadOnly, func(_ http.ResponseWriter, r *http.Request) (any, error) {
		if r.URL.Query().Get("wait") == "true" {
			if err := s.awaitEnd(r); err != nil {
				return nil, err
			}
		}
		id := identity(r)
		return s.session(id, ""), nil
	})

	s.route(mux, "GET /v1/users", auth.ReadOnly, func(_ http.ResponseWriter, r *http.Request) (any, error) {
		l := s.Auth.Logins(bearer(r))
		if id := identity(r); bearer(r) == "" { // without a login, as there are no users yet
			l = append(l, auth.Login{User: id.User, Class: id.Class.String(), Origin: auth.Origin{Service: auth.Console}, Own: true})
		}
		return l, nil
	})
	s.route(mux, "POST /v1/users/logout", auth.SuperUser, func(w http.ResponseWriter, r *http.Request) (any, error) {
		req, err := body[LogoutRequest](w, r)
		if err != nil {
			return nil, err
		}
		if (req.ID == 0) == (req.User == "") {
			return nil, badRequest(errors.New("either the ID of a login or a user is needed"))
		}
		by := identity(r).User
		l, err := s.Auth.End(bearer(r), by, req.ID, req.User)
		if err != nil {
			return nil, err
		}
		for _, x := range l {
			s.Log.Warn("logged out by another user", "user", x.User, "service", x.Service, "from", x.From, "by", by)
		}
		return LogoutResult{len(l)}, nil
	})

	s.route(mux, "GET /v1/config", auth.ReadOnly, s.getConfig)
	s.route(mux, "GET /v1/config/diff", auth.ReadOnly, s.diff)
	s.route(mux, "GET /v1/config/history", auth.ReadOnly, s.history)
	s.route(mux, "GET /v1/config/complete", auth.ReadOnly, func(_ http.ResponseWriter, r *http.Request) (any, error) {
		c, _ := s.Engine.Candidate()
		return append([]config.Candidate{}, config.Complete(c, r.URL.Query()["path"])...), nil
	})
	s.route(mux, "GET /v1/config/schema", auth.ReadOnly, func(_ http.ResponseWriter, r *http.Request) (any, error) {
		c, _ := s.Engine.Candidate()
		return append([]schema.Description{}, schema.Describe(c.Schema, r.URL.Query()["path"])...), nil
	})
	s.route(mux, "PATCH /v1/config/candidate", auth.SuperUser, s.edit)
	s.route(mux, "PUT /v1/config/candidate", auth.SuperUser, s.load)
	s.route(mux, "POST /v1/config/candidate/fetch", auth.SuperUser, s.loadFrom)
	s.route(mux, "POST /v1/config/check", auth.SuperUser, func(_ http.ResponseWriter, r *http.Request) (any, error) {
		return nil, s.Engine.Check(r.Context())
	})
	s.route(mux, "GET /v1/config/lock", auth.ReadOnly, s.lockStatus)
	s.route(mux, "POST /v1/config/lock", auth.SuperUser, s.lock)
	s.route(mux, "DELETE /v1/config/lock", auth.SuperUser, s.unlock)
	s.route(mux, "POST /v1/config/commit", auth.SuperUser, s.commit)
	s.route(mux, "POST /v1/config/rollback", auth.SuperUser, func(w http.ResponseWriter, r *http.Request) (any, error) {
		req, err := body[RollbackRequest](w, r)
		if err != nil {
			return nil, err
		}
		return nil, s.Engine.Rollback(r.Header.Get(lockHeader), req.ID)
	})

	s.route(mux, "GET /v1/interfaces", auth.ReadOnly, func(http.ResponseWriter, *http.Request) (any, error) {
		links, err := s.Status.Links()
		out := make([]Interface, 0, len(links))
		for _, l := range visible(links) {
			i := Interface{Link: l}
			if c := interfaces.Find(s.Engine.Running(), l.Name); c != nil {
				i.Description = c.Str("description")
			}
			out = append(out, i)
		}
		return out, err
	})
	s.route(mux, "GET /v1/wireguard", auth.ReadOnly, func(http.ResponseWriter, *http.Request) (any, error) {
		return s.tunnels()
	})
	s.route(mux, "POST /v1/wireguard/keypair", auth.ReadOnly, func(http.ResponseWriter, *http.Request) (any, error) {
		private, public, err := netif.GenerateKey()
		return KeyPair{private, public}, err
	})
	s.route(mux, "GET /v1/bgp/sessions", auth.ReadOnly, func(_ http.ResponseWriter, r *http.Request) (any, error) {
		return s.Routing.Sessions(r.Context())
	})
	s.route(mux, "GET /v1/routes", auth.ReadOnly, s.routes)
	s.route(mux, "GET /v1/rpki/prefixes", auth.ReadOnly, s.origins)
	s.route(mux, "GET /v1/firewall/filters", auth.ReadOnly, func(_ http.ResponseWriter, r *http.Request) (any, error) {
		return s.Firewall.Filters(r.Context())
	})

	s.route(mux, "GET /v1/system", auth.ReadOnly, func(http.ResponseWriter, *http.Request) (any, error) {
		info, err := s.Platform.Info()
		info.TLSFingerprint, info.SSHFingerprint = s.Fingerprint, s.SSHFingerprint
		info.CommitDeadline, info.Unused = s.Engine.PendingUntil(), s.Engine.Unused()
		return info, err
	})
	s.route(mux, "GET /v1/system/hardware", auth.ReadOnly, func(_ http.ResponseWriter, r *http.Request) (any, error) {
		return s.Platform.Hardware(identity(r).Class >= auth.Operator)
	})
	s.route(mux, "POST /v1/system/reboot", auth.Operator, func(http.ResponseWriter, *http.Request) (any, error) {
		return nil, s.Platform.Reboot()
	})
	s.route(mux, "POST /v1/system/poweroff", auth.Operator, func(http.ResponseWriter, *http.Request) (any, error) {
		return nil, s.Platform.PowerOff()
	})
	s.route(mux, "POST /v1/system/api-token", auth.SuperUser, func(http.ResponseWriter, *http.Request) (any, error) {
		t := auth.NewToken()
		return APIToken{t, auth.HashToken(t)}, nil
	})
	s.route(mux, "GET /v1/system/disks", auth.Operator, func(http.ResponseWriter, *http.Request) (any, error) {
		return s.Platform.Disks()
	})
	s.route(mux, "POST /v1/system/install", auth.SuperUser, func(w http.ResponseWriter, r *http.Request) (any, error) {
		req, err := body[InstallRequest](w, r)
		if err != nil {
			return nil, err
		}
		return s.Platform.Install(context.WithoutCancel(r.Context()), req.Disk)
	})
	s.route(mux, "GET /v1/system/software", auth.ReadOnly, func(http.ResponseWriter, *http.Request) (any, error) {
		return s.Platform.Slots()
	})
	s.route(mux, "PUT /v1/system/software", auth.SuperUser, func(w http.ResponseWriter, r *http.Request) (any, error) {
		c := http.NewResponseController(w)
		deadline := time.Now().Add(uploadTimeout)
		_ = errors.Join(c.SetReadDeadline(deadline), c.SetWriteDeadline(deadline)) // keep the default if unsupported
		q := r.URL.Query()
		stage, err := strconv.ParseBool(cmp.Or(q.Get("stage"), "false"))
		if err != nil {
			return nil, badRequest(errors.New("stage must be true or false"))
		}
		return s.Platform.Upgrade(r.Body, UpgradeOptions{SHA256: q.Get("sha256"), Stage: stage})
	})
	s.route(mux, "POST /v1/system/software/select", auth.SuperUser, func(w http.ResponseWriter, r *http.Request) (any, error) {
		req, err := body[SelectRequest](w, r)
		if err != nil {
			return nil, err
		}
		m, err := s.Platform.BootSlot(req.Slot)
		if errors.Is(err, image.ErrNoSlot) {
			err = badRequest(err)
		}
		return m, err
	})
	s.route(mux, "POST /v1/system/software/rollback", auth.SuperUser, func(http.ResponseWriter, *http.Request) (any, error) {
		return s.Platform.RollbackSoftware()
	})
	s.moreRoutes(mux)
	return mux
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) (any, error) {
	// Those who may not try do not get to send anything, or to fill the log.
	if err := s.Auth.Admit(r.RemoteAddr); err != nil {
		return nil, err
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxLogin)
	req, err := body[LoginRequest](w, r)
	if err != nil {
		return nil, err
	}
	service := auth.API
	if r.Context().Value(localKey) != nil {
		service = auth.Console
	}
	token, id, lockedOut, err := s.Auth.Login(service, r.RemoteAddr, req.User, req.Password)
	s.Log.Info("login", "user", auth.Printable(req.User), "from", r.RemoteAddr, "ok", err == nil)
	if lockedOut {
		s.Log.Warn("too many failed logins, refusing more for a while", "from", r.RemoteAddr)
	}
	return s.session(id, token), err
}

func (s *Server) session(id auth.Identity, token string) Session {
	c := s.Engine.Running()
	idle, _ := strconv.Atoi(c.Get("system", "login").Str("idle-timeout")) // 0 without one
	if strings.HasPrefix(id.User, auth.TokenPrefix) {
		idle = 0 // for programs
	}
	return Session{Token: token, User: id.User, Class: id.Class.String(),
		Message: system.Message(c, "message"), HideStatus: c.Get("system", "login").Has("hide-status"), IdleMinutes: idle}
}

func options(r *http.Request) config.Options {
	return config.Options{HideSecrets: identity(r).Class < auth.SuperUser}
}

// source finds the configuration that a query parameter names.
func (s *Server) source(name string) (*config.Node, error) {
	switch name {
	case "candidate":
		c, _ := s.Engine.Candidate()
		return c, nil
	case "", "running":
		return s.Engine.Running(), nil
	}
	n, err := strconv.Atoi(name)
	if err != nil {
		return nil, badRequest(fmt.Errorf("unknown configuration %q", name))
	}
	return s.Engine.At(n)
}

func (s *Server) getConfig(w http.ResponseWriter, r *http.Request) (any, error) {
	q := r.URL.Query()
	var c *config.Node
	var err error
	if q.Get("source") == "candidate" {
		var rev uint64
		c, rev = s.Engine.Candidate()
		w.Header().Set("Axion-Revision", strconv.FormatUint(rev, 10))
	} else if c, err = s.source(q.Get("source")); err != nil {
		return nil, err
	}
	path, o := q["path"], options(r)
	switch q.Get("format") {
	case "", "text":
		out, err := config.TextAt(c, path, o)
		if err != nil && !errors.Is(err, config.ErrNotFound) {
			err = badRequest(err)
		}
		return text{contentTypePlain, out}, err
	case "set":
		if len(path) > 0 {
			return nil, badRequest(errors.New("format set is only available for the whole configuration"))
		}
		return text{contentTypePlain, config.SetCommands(c, o)}, nil
	case "json":
		n, err := c.Lookup(path)
		if err != nil {
			if !errors.Is(err, config.ErrNotFound) {
				err = badRequest(err)
			}
			return nil, err
		}
		return json.RawMessage(config.JSON(n, o)), nil
	}
	return nil, badRequest(fmt.Errorf("unknown format %q", q.Get("format")))
}

func (s *Server) diff(_ http.ResponseWriter, r *http.Request) (any, error) {
	q := r.URL.Query()
	to := q.Get("to")
	if to == "" {
		to = "candidate"
	}
	from, err1 := s.source(q.Get("from"))
	target, err2 := s.source(to)
	if err := errors.Join(err1, err2); err != nil {
		return nil, err
	}
	return text{contentTypePlain, config.Diff(from, target, options(r))}, nil
}

func (s *Server) history(http.ResponseWriter, *http.Request) (any, error) {
	commits, err := s.Engine.History()
	out := []Commit{}
	for i, c := range commits {
		out = append(out, Commit{i, c.Time, c.User, c.Comment})
	}
	if len(out) > 0 {
		err = nil // damage was logged at boot, show what is left
	}
	return out, err
}

func (s *Server) edit(w http.ResponseWriter, r *http.Request) (any, error) {
	req, err := body[EditRequest](w, r)
	if err != nil {
		return nil, err
	}
	var renamed *EditResult
	err = s.Engine.Edit(r.Header.Get(lockHeader), func(c *config.Node) error {
		for _, op := range req.Operations {
			var err error
			switch op.Op {
			case "set":
				err = c.Set(op.Path)
			case "delete":
				err = c.Delete(op.Path)
			case "before", "after":
				err = c.Move(op.Path, op.Ref, op.Op == "after")
			case "rename":
				var l []string
				if l, err = c.Rename(op.Path, op.To); renamed == nil {
					renamed = &EditResult{References: []string{}}
				}
				renamed.References = append(renamed.References, l...)
			case "copy":
				err = c.Copy(op.Path, op.To)
			default:
				err = fmt.Errorf("unknown operation %q", op.Op)
			}
			if err != nil {
				return badRequest(err)
			}
		}
		return nil
	})
	if err != nil || renamed == nil {
		return nil, err
	}
	return renamed, nil
}

func (s *Server) load(w http.ResponseWriter, r *http.Request) (any, error) {
	in, err := io.ReadAll(http.MaxBytesReader(w, r.Body, MaxConfig))
	if err != nil {
		return nil, err
	}
	q := r.URL.Query()
	return nil, s.loadText(r, q.Get("format"), q.Get("mode"), string(in), true)
}

// loadText loads a configuration, which may be empty if somebody wants that. A server
// with a fault must not empty the router.
func (s *Server) loadText(r *http.Request, format, mode, in string, empty bool) error {
	return s.Engine.Edit(r.Header.Get(lockHeader), func(c *config.Node) error {
		switch mode {
		case "merge":
		case "", "replace":
			c.Children = nil
		default:
			return badRequest(fmt.Errorf("unknown mode %q", mode))
		}
		if err := engine.Parse(c, format, in); err != nil {
			return badRequest(err)
		}
		if len(c.Children) == 0 && !empty {
			return badRequest(errors.New("the file has no configuration"))
		}
		return nil
	})
}

const (
	configTimeout = time.Minute
	// commitTimeout is for another commit and this one. Each takes up to two minutes if it fails.
	commitTimeout = 5 * time.Minute
	// maintenanceTimeout is for the same, and a wait for the routes of the neighbors.
	maintenanceTimeout = 5 * time.Minute
)

// loadFrom loads a configuration from another machine.
func (s *Server) loadFrom(w http.ResponseWriter, r *http.Request) (any, error) {
	req, err := body[ConfigFetchRequest](w, r)
	if err != nil {
		return nil, err
	}
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(configTimeout + 30*time.Second)) // keep the default if unsupported
	ctx, cancel := context.WithTimeout(r.Context(), configTimeout)
	defer cancel()
	if u, err := url.Parse(req.URL); err == nil { // passwords and tokens may be anywhere in the rest
		s.Log.Info("configuration requested", "user", identity(r).User, "from", u.Hostname())
	}
	in, err := s.Download(ctx, req.URL, req.SHA256, MaxConfig)
	if err != nil {
		return nil, badRequest(err)
	}
	if start := strings.ToLower(strings.TrimSpace(string(in[:min(len(in), 100)]))); strings.HasPrefix(start, "<!doctype") || strings.HasPrefix(start, "<html") {
		return nil, badRequest(errors.New("this is a web page, not a configuration"))
	}
	return nil, s.loadText(r, req.Format, req.Mode, string(in), false)
}

func (s *Server) commit(w http.ResponseWriter, r *http.Request) (any, error) {
	req, err := body[CommitRequest](w, r)
	if err != nil {
		return nil, err
	}
	if req.ConfirmMinutes < 0 || req.ConfirmMinutes > maxConfirm {
		return nil, badRequest(fmt.Errorf("confirm_minutes must be from 0 to %d", maxConfirm))
	}
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(commitTimeout)) // keep the default if unsupported
	return nil, s.Engine.Commit(r.Context(), engine.CommitOptions{
		User: identity(r).User, Comment: req.Comment, Revision: req.Revision, Lock: r.Header.Get(lockHeader),
		Confirm: time.Duration(req.ConfirmMinutes) * time.Minute,
	})
}

// limit reads how many entries of a table are wanted. An answer is in memory until the
// client has read it, so its size is bounded.
func limit(q url.Values, def int) (int, error) {
	l := q.Get("limit")
	if l == "" {
		return def, nil
	}
	n, err := strconv.Atoi(l)
	if err != nil || n < 1 || n > 10*def {
		return 0, badRequest(fmt.Errorf("limit must be from 1 to %d", 10*def))
	}
	return n, nil
}

const defaultTranslations = 1000

func (s *Server) translations(_ http.ResponseWriter, r *http.Request) (any, error) {
	q := r.URL.Query()
	n, err := limit(q, defaultTranslations)
	if err != nil {
		return nil, err
	}
	var within netip.Prefix
	if a := q.Get("address"); a != "" {
		if within, err = netip.ParsePrefix(a); err != nil {
			addr, err := netip.ParseAddr(a)
			if err != nil {
				return nil, badRequest(fmt.Errorf("%q is not an address or prefix", a))
			}
			within = netip.PrefixFrom(addr, addr.BitLen())
		}
	}
	l, more, err := s.NAT.Translations(within, n)
	return Translations{l, more}, err
}

func (s *Server) routes(_ http.ResponseWriter, r *http.Request) (any, error) {
	q := r.URL.Query()
	query := bird.RouteQuery{Instance: q.Get("instance"), For: q.Get("for"), Neighbor: q.Get("neighbor"), View: q.Get("view"), Family: q.Get("family"), Active: q.Get("active") == "true", After: q.Get("after"),
		OrLonger: q.Get("orlonger") == "true", Count: q.Get("count") == "true", OriginAS: q.Get("origin-as"), NeighborAS: q.Get("neighbor-as"), ThroughAS: q.Get("through-as"),
		ASPath: q.Get("as-path"), PathLength: q.Get("as-path-length"), Community: q.Get("community"), RPKI: q.Get("rpki"), Protocol: q.Get("protocol")}
	if err := s.instance(query.Instance); err != nil {
		return nil, badRequest(err)
	}
	for name, v := range q {
		if len(v) > 0 && v[0] == "" && slices.Contains([]string{"origin-as", "neighbor-as", "through-as", "as-path", "as-path-length", "community", "rpki", "protocol"}, name) {
			return nil, badRequest(fmt.Errorf("%s is empty", name)) // and must not find everything
		}
	}
	var err error
	if query.Limit, err = limit(q, defaultRoutes); err != nil {
		return nil, err
	}
	if l, ok := r.Context().Value(lookupKey).(*Lookup); ok {
		return s.routesToName(r.Context(), l, query)
	}
	page, err := s.routesTo(r.Context(), query)
	return Routes{Page: page}, err
}

func (s *Server) routesTo(ctx context.Context, query bird.RouteQuery) (bird.Page, error) {
	page, err := s.Routing.Routes(ctx, query)
	if errors.Is(err, bird.ErrQuery) {
		err = badRequest(err)
	}
	if err == nil && s.LastResorts != nil && query.Instance == "" && query.Neighbor == "" && query.View == "" && !query.Filters() && !query.OrLonger {
		extra := lastResorts(s.LastResorts(), query.For, query.Family, page.Total > 0)
		page.Total += len(extra)
		if query.After == "" && !query.Count {
			page.Routes = append(extra, page.Routes...)
		}
	}
	return page, err
}

// lastResorts returns the default routes of a container runtime that answer a
// query. BIRD does not know them, so that nobody can announce them.
func lastResorts(l []netif.DefaultRoute, query, family string, found bool) (out []*bird.Route) {
	for _, d := range l {
		if family != "" && d.Prefix.Addr().Is4() != (family == bird.Inet) {
			continue
		}
		if a, err := netip.ParseAddr(query); err == nil && (found || a.Is4() != d.Prefix.Addr().Is4()) {
			continue // there is a better match
		}
		if p, err := netip.ParsePrefix(query); err == nil && p != d.Prefix {
			continue
		}
		hop := "dev " + d.Interface
		if d.Gateway.IsValid() {
			hop = d.Gateway.String() + " on " + d.Interface
		}
		out = append(out, &bird.Route{Prefix: d.Prefix.String(), Active: true, Type: "unicast", Protocol: "container", NextHops: []string{hop}})
	}
	return out
}

func (s *Server) origins(_ http.ResponseWriter, r *http.Request) (any, error) {
	v := r.URL.Query()
	n, err := limit(v, defaultRoutes)
	if err != nil {
		return nil, err
	}
	q := bird.OriginQuery{For: v.Get("for"), Server: v.Get("server"), Limit: n}
	if a := v.Get("as"); a != "" {
		as, err := strconv.ParseUint(a, 10, 32)
		if err != nil {
			return nil, badRequest(errors.New("as must be the number of an AS"))
		}
		number := uint32(as)
		q.AS = &number
	}
	l, more, err := s.Routing.Origins(r.Context(), q)
	if errors.Is(err, bird.ErrQuery) {
		err = badRequest(err)
	}
	return Origins{Prefixes: l, Truncated: more}, err
}
