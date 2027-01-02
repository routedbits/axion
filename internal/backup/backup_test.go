package backup

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/http/cgi"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/routedbits/axion/internal/engine"
	"github.com/routedbits/axion/internal/testutil"
)

func signer(t *testing.T) ssh.Signer {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func line(k ssh.PublicKey) string { return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k))) }

// repo is an empty repository of the real git.
func repo(t *testing.T) string {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("needs git")
	}
	dir := filepath.Join(t.TempDir(), "routers.git")
	git(t, ".", "init", "-q", "--bare", dir)
	git(t, dir, "config", "http.receivepack", "true")
	git(t, dir, "config", "receive.fsckObjects", "true") // be as strict as GitHub
	return dir
}

func git(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-c", "safe.directory=*", "-C", dir}, args...)...)
	cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=x", "GIT_AUTHOR_EMAIL=x@x", "GIT_COMMITTER_NAME=x", "GIT_COMMITTER_EMAIL=x@x")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return string(out)
}

// overHTTPS serves repositories like GitHub does: with a token.
func overHTTPS(t *testing.T, dir, token string) *httptest.Server {
	t.Helper()
	path, err := exec.LookPath("git")
	if err != nil {
		t.Skip("needs git")
	}
	h := &cgi.Handler{Path: path, Args: []string{"-c", "safe.directory=*", "http-backend"}, Env: []string{"GIT_PROJECT_ROOT=" + filepath.Dir(dir), "GIT_HTTP_EXPORT_ALL=1", "REMOTE_USER=x"}}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, p, _ := r.BasicAuth(); p != token {
			http.Error(w, "no", http.StatusUnauthorized)
			return
		}
		h.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	return srv
}

// overSSH serves repositories to one key.
func overSSH(t *testing.T, host ssh.Signer, allowed ssh.PublicKey, home string) string {
	t.Helper()
	conf := &ssh.ServerConfig{PublicKeyCallback: func(_ ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
		if line(k) != line(allowed) {
			return nil, errors.New("unknown key")
		}
		return &ssh.Permissions{}, nil
	}}
	conf.AddHostKey(host)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				_, channels, requests, err := ssh.NewServerConn(c, conf)
				if err != nil {
					return
				}
				go ssh.DiscardRequests(requests)
				for n := range channels {
					ch, reqs, err := n.Accept()
					if err != nil {
						return
					}
					for r := range reqs {
						_ = r.Reply(r.Type == "exec", nil)
						if r.Type != "exec" {
							continue
						}
						cmd := exec.Command("sh", "-c", string(r.Payload[4:]))
						cmd.Dir = home
						cmd.Env = append(os.Environ(), "GIT_CONFIG_COUNT=1", "GIT_CONFIG_KEY_0=safe.directory", "GIT_CONFIG_VALUE_0=*")
						cmd.Stdout = ch
						in, err := cmd.StdinPipe() // Run must not wait for the client
						if err != nil {
							return
						}
						go func() { _, _ = io.Copy(in, ch) }()
						_ = cmd.Run()
						_ = ch.Close()
					}
				}
			}()
		}
	}()
	return l.Addr().String()
}

type rig struct {
	*Manager
	mu      sync.Mutex
	commits []engine.Commit // newest first
}

func newRig(t *testing.T) *rig {
	key := signer(t)
	r := &rig{}
	r.Manager = &Manager{Dir: t.TempDir(), Log: slog.New(slog.DiscardHandler), Key: func() (ssh.Signer, error) { return key, nil },
		History: func() ([]engine.Commit, error) {
			r.mu.Lock()
			defer r.mu.Unlock()
			out := append([]engine.Commit(nil), r.commits...)
			for i := range out {
				out[i].Config = "" // as the real one
			}
			return out, nil
		},
		Read: func(seq uint64) (engine.Commit, error) {
			r.mu.Lock()
			defer r.mu.Unlock()
			for _, c := range r.commits {
				if c.Seq == seq {
					return c, nil
				}
			}
			return engine.Commit{}, os.ErrNotExist
		},
		Hide: func(s string) (string, error) {
			if strings.Contains(s, "broken") {
				return s, errors.New("cannot read it")
			}
			return strings.ReplaceAll(s, "hunter2", "SECRET-DATA"), nil
		}}
	return r
}

func (r *rig) save(user, comment, text string) {
	r.mu.Lock()
	n := uint64(len(r.commits) + 1)
	r.commits = append([]engine.Commit{{Seq: n, Time: time.Unix(int64(1767000000+n), 0), User: user, Comment: comment, Config: text}}, r.commits...)
	r.mu.Unlock()
	r.Saved()
}

func (r *rig) wait(t *testing.T, what string, ok func(Status) bool) Status {
	t.Helper()
	for range 400 {
		if l := r.Status(); len(l) == 1 && ok(l[0]) {
			return l[0]
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("%s: %+v", what, r.Status())
	return Status{}
}

func done(s Status) bool { return s.Waiting == 0 && s.Error == "" }
func failed(text string) func(Status) bool {
	return func(s Status) bool { return strings.Contains(s.Error, text) }
}

func (r *rig) start(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go r.Run(ctx)
}

func TestBackupOverHTTPS(t *testing.T) {
	dir := repo(t)
	srv := overHTTPS(t, dir, "token")
	r := newRig(t)
	r.transport = srv.Client().Transport
	r.save("before", "an old one", "old")
	r.save("jo", "first <one>", "password hunter2;\n"+strings.Repeat("a line of configuration\n", 500))
	d := Destination{Name: "x", URL: srv.URL + "/routers.git", Branch: "main", Directory: "edge1", Password: "wrong", Hostname: "edge1"}
	r.Configure([]Destination{d})
	r.start(t)
	r.wait(t, "wrong token", failed("does not accept the password or token"))
	d.Password = "token"
	r.Configure([]Destination{d})
	s := r.wait(t, "first push", done)

	if log := git(t, dir, "log", "--format=%an|%ae|%at|%s", "main"); log != "jo|jo@edge1|1767000002|edge1: first <one>\n" {
		t.Errorf("log: %s", log)
	}
	if text := git(t, dir, "show", "main:edge1/axion.conf"); strings.Contains(text, "hunter2") || !strings.HasPrefix(text, "password SECRET-DATA;\na line of") || len(text) < 10000 {
		t.Errorf("configuration of %d bytes: %.60s", len(text), text)
	}
	if id := strings.TrimSpace(git(t, dir, "rev-parse", "main")); id != s.Commit {
		t.Errorf("status has %s, git %s", s.Commit, id)
	}
	git(t, dir, "fsck", "--strict")

	// While the server is away, commits wait. All of them arrive, in order.
	r.transport = http.DefaultTransport // does not trust the server
	r.save("jo", "second", "two")
	r.wait(t, "server away", failed("certificate"))
	r.save("", "", "three")
	r.wait(t, "two wait for a later attempt", func(s Status) bool { return s.Waiting == 2 && time.Until(s.NextAttempt) > 30*time.Second })
	r.transport = srv.Client().Transport
	if err := r.Push("x", false); err != nil {
		t.Fatal(err)
	}
	r.wait(t, "catch up", done)
	if log := git(t, dir, "log", "--format=%an|%s", "main"); log != "axion|edge1: Configuration change\njo|edge1: second\njo|edge1: first <one>\n" {
		t.Errorf("log: %s", log)
	}

	// After a restart it goes on, and does not push the same again.
	again := newRig(t)
	again.Dir, again.transport, again.commits = r.Dir, r.transport, r.commits
	again.Configure([]Destination{d})
	if s := again.Status()[0]; s.Waiting != 0 || s.Commit == "" {
		t.Errorf("after a restart: %+v", s)
	}

	// With secrets only if asked for.
	d.IncludeSecrets = true
	r.Configure([]Destination{d})
	r.save("jo", "", "password hunter2;")
	r.wait(t, "with secrets", done)
	if text := git(t, dir, "show", "main:edge1/axion.conf"); text != "password hunter2;" {
		t.Errorf("got %s", text)
	}
	d.IncludeSecrets = false
	r.Configure([]Destination{d})
	r.save("jo", "", "broken hunter2")
	r.wait(t, "cannot hide", failed("cannot read it"))
	if text := git(t, dir, "show", "main:edge1/axion.conf"); text != "password hunter2;" {
		t.Errorf("something was pushed: %s", text)
	}
	if err := r.Push("bogus", false); !errors.Is(err, ErrUnknown) {
		t.Errorf("err = %v", err)
	}
}

// clone checks a branch out, for somebody who changes files by hand.
func clone(t *testing.T, dir string) string {
	t.Helper()
	work := filepath.Join(t.TempDir(), "work")
	git(t, ".", "clone", "-q", "-b", "main", dir, work)
	return work
}

func change(t *testing.T, work, name, text string) {
	t.Helper()
	file := filepath.Join(work, name)
	if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
	git(t, work, "add", ".")
	git(t, work, "commit", "-q", "-m", "change "+name)
	git(t, work, "push", "-q", "origin", "HEAD:refs/heads/main")
}

func files(t *testing.T, dir string) string {
	t.Helper()
	return strings.Join(strings.Fields(git(t, dir, "ls-tree", "-r", "--name-only", "main")), " ")
}

// TestSharedRepository: routers have directories next to each other and to what
// else is there, with servers that can leave files out and with others.
func TestSharedRepository(t *testing.T) {
	for name, filter := range map[string]string{"with filter": "true", "without filter": "false"} {
		t.Run(name, func(t *testing.T) {
			dir := repo(t)
			git(t, dir, "config", "uploadpack.allowFilter", filter)
			seed := t.TempDir()
			git(t, seed, "init", "-q", "-b", "main")
			git(t, seed, "remote", "add", "origin", dir)
			// Large directories that are alike: git sends the difference only.
			for i := range 60 {
				for _, d := range []string{"docs", "docs-old"} {
					file := filepath.Join(seed, d, fmt.Sprintf("a-rather-long-name-%d", i))
					if err := errors.Join(os.MkdirAll(filepath.Dir(file), 0o755), os.WriteFile(file, fmt.Appendf(nil, "%d\n%s", i, strings.Repeat("text\n", 1000)), 0o644)); err != nil {
						t.Fatal(err)
					}
				}
			}
			change(t, seed, "docs-old/one-more", "x")
			change(t, seed, "README.md", "mine")
			change(t, seed, "edge.txt", "sorts between names of directories")
			before := files(t, dir)

			srv := overHTTPS(t, dir, "")
			r := newRig(t)
			r.transport = srv.Client().Transport
			r.save("jo", "one", "one")
			r.Configure([]Destination{{Name: "x", URL: srv.URL + "/routers.git", Branch: "main", Directory: "edge", Hostname: "edge"}})
			r.start(t)
			if s := r.wait(t, "first", done); s.Directory != "edge" || s.Branch != "main" {
				t.Errorf("status %+v", s)
			}
			if got := files(t, dir); strings.Replace(got, " edge/axion.conf", "", 1) != before {
				t.Errorf("files before: %s\nafter: %s", before, got)
			}

			// Others go on meanwhile. That is not our business.
			work := clone(t, dir)
			change(t, work, "README.md", "changed")
			r.save("jo", "two", "two")
			r.wait(t, "after others", done)
			if text := git(t, dir, "show", "main:README.md") + git(t, dir, "show", "main:edge/axion.conf"); text != "changedtwo" {
				t.Errorf("got %s", text)
			}

			// In the directory it is.
			git(t, work, "pull", "-q", "origin", "main")
			change(t, work, "edge/axion.conf", "by hand")
			head := git(t, dir, "rev-parse", "main")
			r.save("jo", "three", "three")
			r.wait(t, "own directory", failed(ErrForeign.Error()))
			if git(t, dir, "rev-parse", "main") != head {
				t.Error("the branch was changed")
			}
			if err := r.Push("x", true); err != nil {
				t.Fatal(err)
			}
			r.wait(t, "adopted", done)

			// An answer that got lost: the server has the commit, the router does
			// not know. It must not take that for somebody else's.
			old := r.entries["x"].state
			r.save("jo", "four", "four")
			r.wait(t, "fourth", done)
			r.Manager.mu.Lock()
			r.entries["x"].state = old
			r.Manager.mu.Unlock()
			r.save("jo", "five", "five")
			r.wait(t, "after a lost answer", done)
			if log := git(t, dir, "log", "--format=%s", "-6", "main"); log != "edge: five\nedge: four\nedge: three\nchange edge/axion.conf\nedge: two\nchange README.md\n" {
				t.Errorf("log: %s", log)
			}
			git(t, dir, "fsck", "--strict")
		})
	}
}

// TestRoutersAtTheSameTime: nothing gets lost if several push at once.
func TestRoutersAtTheSameTime(t *testing.T) {
	dir := repo(t)
	srv := overHTTPS(t, dir, "")
	const routers, commits = 4, 3
	var rigs []*rig
	for i := range routers {
		r, name := newRig(t), fmt.Sprintf("r%d", i)
		r.transport = srv.Client().Transport
		r.save("jo", "0", name+" 0")
		r.Configure([]Destination{{Name: "x", URL: srv.URL + "/routers.git", Branch: "main", Directory: name, Hostname: name}})
		rigs = append(rigs, r)
	}
	for _, r := range rigs {
		r.start(t)
	}
	for n := range commits {
		for _, r := range rigs {
			// One that has lost too often waits for a minute, which is too long here.
			for end := time.Now().Add(time.Minute); !done(r.Status()[0]) && time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
				if s := r.Status()[0]; s.Error != "" {
					if !strings.Contains(s.Error, errMoved.Error()) {
						t.Fatalf("%+v", s)
					}
					_ = r.Push("x", false)
				}
			}
			r.wait(t, "push", done)
		}
		if n == commits-1 {
			break
		}
		for i, r := range rigs {
			r.save("jo", fmt.Sprint(n+1), fmt.Sprintf("r%d %d", i, n+1))
		}
	}
	for i := range routers {
		if text := git(t, dir, "show", fmt.Sprintf("main:r%d/axion.conf", i)); text != fmt.Sprintf("r%d %d", i, commits-1) {
			t.Errorf("r%d: %s", i, text)
		}
	}
	if n := strings.Count(git(t, dir, "log", "--format=%s", "main"), "\n"); n != routers*commits {
		t.Errorf("%d commits, want %d", n, routers*commits)
	}
	git(t, dir, "fsck", "--strict")
}

// TestSameHostName: the second router with a name does not overwrite the first.
func TestSameHostName(t *testing.T) {
	dir := repo(t)
	srv := overHTTPS(t, dir, "")
	for i, want := range []func(Status) bool{done, failed("another router with the same host name")} {
		r := newRig(t)
		r.transport = srv.Client().Transport
		r.save("jo", "", fmt.Sprintf("router %d", i))
		r.Configure([]Destination{{Name: "x", URL: srv.URL + "/routers.git", Branch: "main", Directory: "edge1", Hostname: "edge1"}})
		r.start(t)
		r.wait(t, "push", want)
	}
	if text := git(t, dir, "show", "main:edge1/axion.conf"); text != "router 0" {
		t.Errorf("got %s", text)
	}
}

func TestBackupOverSSH(t *testing.T) {
	dir := repo(t)
	r := newRig(t)
	text, _ := testutil.SSHKey(t, "")
	key, err := ssh.ParsePrivateKey([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	r.Key = func() (ssh.Signer, error) { return key, nil }
	host := signer(t)
	address := overSSH(t, host, key.PublicKey(), filepath.Dir(dir))
	r.save("jo", "one", "one")
	d := Destination{Name: "x", URL: "ssh://git@" + address + dir, Branch: "main", Directory: "edge1", Hostname: "edge1"}
	r.Configure([]Destination{d})
	r.start(t)

	s := r.wait(t, "unknown host", failed("configure it as host-key"))
	if !strings.Contains(s.Error, line(host.PublicKey())) || s.PublicKey != line(key.PublicKey()) {
		t.Errorf("status %+v", s)
	}
	d.HostKeys = []string{line(signer(t).PublicKey())}
	r.Configure([]Destination{d})
	r.wait(t, "another host", failed(line(host.PublicKey())))
	d.HostKeys = append(d.HostKeys, line(host.PublicKey())+" new")
	r.Configure([]Destination{d})
	r.wait(t, "push", done)
	if log := git(t, dir, "log", "--format=%an|%s", "main"); log != "jo|edge1: one\n" {
		t.Errorf("log: %s", log)
	}

	r.save("jo", "two", "two") // now there is something to read
	r.wait(t, "second push", done)
	if text := git(t, dir, "show", "main:edge1/axion.conf"); text != "two" {
		t.Errorf("got %s", text)
	}

	d.URL += "-missing"
	r.Configure([]Destination{d})
	r.wait(t, "no repository", failed("does not know the repository"))
	other := signer(t)
	r.Key = func() (ssh.Signer, error) { return other, nil }
	_ = r.Push("x", false)
	r.wait(t, "key not allowed", failed("does not accept the key of this backup"))

	// A configured key takes the place of that of the router.
	d.PrivateKey, d.URL = text, strings.TrimSuffix(d.URL, "-missing")
	r.save("jo", "three", "three")
	r.Configure([]Destination{d})
	if s := r.wait(t, "the configured key", done); s.PublicKey != line(key.PublicKey()) {
		t.Errorf("shown is %s", s.PublicKey)
	}
	if text := git(t, dir, "show", "main:edge1/axion.conf"); text != "three" {
		t.Errorf("got %s", text)
	}
}

func TestParseURL(t *testing.T) {
	for s, want := range map[string]string{
		"https://github.com/me/routers.git":  "https://github.com/me/routers.git",
		"git@github.com:me/routers.git":      "ssh://git@github.com/me/routers.git",
		"ssh://git@[2001:db8::1]:2222/x.git": "ssh://git@[2001:db8::1]:2222/x.git",
	} {
		if u, err := ParseURL(s); err != nil || u.String() != want {
			t.Errorf("%s: %v, %v", s, u, err)
		}
	}
	for s, want := range map[string]string{
		"http://x/y": "only https and ssh", "https://me:pw@x/y": "their own settings", "file:///etc": "not the address", "https://x": "not the address",
		"git@x:a'; reboot '": "not the address", "ssh://git@x/a%27b": "not the address", "https://x/y?z": "not the address", "nonsense": "not the address",
	} {
		if _, err := ParseURL(s); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", s, err, want)
		}
	}
}

func TestRemotePath(t *testing.T) {
	for s, want := range map[string]string{
		"git@x:me/r.git": "me/r.git", "git@x:/srv/r.git": "/srv/r.git", "ssh://git@x/srv/r.git": "/srv/r.git", "ssh://git@x/~/r.git": "~/r.git",
	} {
		u, err := ParseURL(s)
		if err != nil {
			t.Fatal(err)
		}
		if got := remotePath(s, u); got != want {
			t.Errorf("%s: %s, want %s", s, got, want)
		}
	}
}

func TestServerAnswers(t *testing.T) {
	const caps = "\x00report-status delete-refs"
	id := strings.Repeat("a", 40)
	for in, want := range map[string]string{
		packet(id+" refs/heads/b"+caps+"\n") + "0000":                           id,
		packet(id+" refs/heads/bb"+caps) + packet(id+" refs/tags/b") + "0000":   "",
		packet("version 1") + packet(noObject+" capabilities^{}"+caps) + "0000": "",
		packet(id+" refs/heads/b"+caps+" object-format=sha256") + "0000":        "error: SHA-1",
		packet("ERR access denied") + "0000":                                    "error: access denied",
		"<html>":                                                                "error: git protocol",
		"0003":                                                                  "error: bad packet",
		packet(id + " refs/heads/b" + caps):                                     "error: EOF",
	} {
		got, features, err := readHead(strings.NewReader(in), "b")
		if err == nil && !slices.Equal(features, []string{"report-status", "delete-refs"}) {
			t.Errorf("%q: features %v", in, features)
		}
		if e, bad := strings.CutPrefix(want, "error: "); bad != (err != nil) || bad && !strings.Contains(err.Error(), e) || !bad && got != want {
			t.Errorf("%q: %q, %v", in, got, err)
		}
	}
	for in, want := range map[string]string{
		packet("unpack ok") + packet("ok refs/heads/b") + "0000":                  "",
		packet("unpack ok") + packet("ng refs/heads/b protected branch") + "0000": "protected branch",
		packet("unpack index-pack abnormal exit") + "0000":                        "index-pack",
		"0000": "did not confirm",
		"":     "no answer",
	} {
		if err := readReport(strings.NewReader(in)); fmt.Sprint(err) != "<nil>" && want == "" || want != "" && (err == nil || !strings.Contains(err.Error(), want)) {
			t.Errorf("%q: %v", in, err)
		}
	}
}

// TestOwnDirectoryIsRecognized: whatever the router has forgotten, it compares the
// directory with its own configurations before it speaks of somebody else.
func TestOwnDirectoryIsRecognized(t *testing.T) {
	dir := repo(t)
	srv := overHTTPS(t, dir, "")
	r := newRig(t)
	r.transport = srv.Client().Transport
	r.save("jo", "one", "one")
	d := Destination{Name: "x", URL: srv.URL + "/routers.git", Branch: "main", Directory: "edge1", Hostname: "edge1"}
	r.Configure([]Destination{d})
	r.start(t)
	r.wait(t, "first", done)

	// With another name, nothing is known about it. Meanwhile there are more.
	r.Configure(nil)
	r.save("jo", "two", "two")
	r.save("jo", "three", "three")
	d.Name = "y"
	r.Configure([]Destination{d})
	r.wait(t, "another name", done)
	log := func() string {
		return strings.ReplaceAll(git(t, dir, "log", "--reverse", "--format=%s", "main"), "\n", " ")
	}
	if got := log(); got != "edge1: one edge1: two edge1: three " {
		t.Errorf("log: %s", got)
	}

	// The answer to a push gets lost, and the same configuration comes again
	// after another one. All of them have to arrive.
	r.Manager.mu.Lock()
	old := r.entries["y"].state
	r.Manager.mu.Unlock()
	r.save("jo", "a", "same")
	r.wait(t, "a", done)
	r.Configure(nil)
	r.save("jo", "b", "other")
	r.save("jo", "c", "same")
	if err := r.Manager.save("y", old); err != nil {
		t.Fatal(err)
	}
	r.Configure([]Destination{d})
	r.wait(t, "c", done)
	if got := log(); got != "edge1: one edge1: two edge1: three edge1: a edge1: b edge1: c " {
		t.Errorf("log: %s", got)
	}

	// Permission to replace a change is not kept for the next one.
	if err := r.Push("y", true); err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond)
	change(t, clone(t, dir), "edge1/axion.conf", "by hand")
	r.save("jo", "later", "later")
	r.wait(t, "changed by hand", failed(ErrForeign.Error()))
}

// zones are files of a router, with their versions.
type zones map[string][]string

func (z zones) list() (out []File, err error) {
	for path, l := range z {
		out = append(out, File{Path: path, Name: filepath.Base(path), SHA256: sum(l[0]), User: "automation", Time: time.Unix(1767000100, 0), Note: "by automation", Read: func(n int) (string, error) {
			if n >= len(l) {
				return "", os.ErrNotExist
			}
			return l[n], nil
		}})
	}
	return out, nil
}

// TestFiles: what belongs to a router beside the configuration follows all changes of it.
func TestFiles(t *testing.T) {
	dir := repo(t)
	srv := overHTTPS(t, dir, "")
	r := newRig(t)
	r.transport = srv.Client().Transport
	var mu sync.Mutex
	z := zones{}
	r.Files = func() ([]File, error) {
		mu.Lock()
		defer mu.Unlock()
		return maps.Clone(z).list()
	}
	set := func(path string, versions ...string) {
		mu.Lock()
		defer mu.Unlock()
		if z[path] = versions; versions == nil {
			delete(z, path)
		}
	}
	show := func(path, want string) {
		t.Helper()
		if got := git(t, dir, "show", "main:edge1/"+path); got != want {
			t.Errorf("%s: %q instead of %q", path, got, want)
		}
	}
	log := func(n int, want string) {
		t.Helper()
		if got := git(t, dir, "log", "--format=%an|%s", fmt.Sprint("-", n), "main"); got != want {
			t.Errorf("log: %s", got)
		}
	}
	d := Destination{Name: "x", URL: srv.URL + "/routers.git", Branch: "main", Directory: "edge1", Hostname: "edge1", IncludeZones: true}
	r.save("jo", "one", "one")
	set("dns/ns1/example.net", "first")
	set("dns/ns1.a/example.net", "other")
	r.Configure([]Destination{d})
	r.start(t)
	r.wait(t, "first", all)
	if got := files(t, dir); got != "edge1/axion.conf edge1/dns/ns1.a/example.net edge1/dns/ns1/example.net" {
		t.Error(got)
	}
	log(2, "automation|edge1: 2 files\njo|edge1: one\n")

	// Each changes alone.
	set("dns/ns1/example.net", "second", "first")
	r.Saved()
	r.wait(t, "a file", all)
	show("dns/ns1/example.net", "second")
	r.save("jo", "two", "two")
	r.wait(t, "a configuration", all)
	show("dns/ns1/example.net", "second")
	log(2, "jo|edge1: two\nautomation|edge1: example.net\n")
	set("dns/ns1.a/example.net")
	r.Saved()
	r.wait(t, "one less", all)
	if got := files(t, dir); got != "edge1/axion.conf edge1/dns/ns1/example.net" {
		t.Error(got)
	}

	// A router that has forgotten everything recognizes an earlier version.
	r.Configure(nil)
	set("dns/ns1/example.net", "third", "second", "first")
	d.Name = "y"
	r.Configure([]Destination{d})
	r.wait(t, "another name", all)
	show("dns/ns1/example.net", "third")

	// A change by hand is not replaced without permission, and then completely.
	work := clone(t, dir)
	change(t, work, "edge1/dns/ns1/example.net", "by hand")
	set("dns/ns1/example.net", "fourth", "third")
	r.Saved()
	if s := r.wait(t, "by hand", failed(ErrForeign.Error())); s.Waiting != 0 || s.WaitingFiles != 1 {
		t.Errorf("%+v", s)
	}
	show("dns/ns1/example.net", "by hand")
	if err := r.Push("y", true); err != nil {
		t.Fatal(err)
	}
	r.wait(t, "adopted", all)
	show("dns/ns1/example.net", "fourth")
	show("axion.conf", "two")

	// More than goes at once, and it is there again if somebody has deleted the branch.
	for i := range 4 {
		b := make([]byte, maxBatch*3/4)
		_, _ = rand.Read(b)
		set(fmt.Sprintf("dns/ns2/zone%d", i), fmt.Sprintf("%x", b))
	}
	git(t, dir, "update-ref", "-d", "refs/heads/main")
	r.Saved()
	r.wait(t, "many", all)
	if got := strings.Count(files(t, dir), "edge1/"); got != 6 {
		t.Error(files(t, dir))
	}
	if n := strings.Count(git(t, dir, "log", "--format=%s", "main"), "\n"); n < 3 { // the configuration, and files in two or three parts
		t.Errorf("%d commits", n)
	}
	git(t, dir, "fsck", "--strict")
}

// TestDamagedFiles: a backup does not lose what the router cannot read any more.
func TestDamagedFiles(t *testing.T) {
	s := state{Files: map[string]string{"damaged": "1", "same": "2", "other": "3", "gone": "4"}}
	changed, gone := s.changes(listing{true, []File{{Path: "damaged"}, {Path: "same", SHA256: "2"}, {Path: "other", SHA256: "5"}}})
	if len(changed) != 1 || changed[0].Path != "other" || !slices.Equal(gone, []string{"gone"}) {
		t.Errorf("%v, %v", changed, gone)
	}
	if changed, gone = s.changes(listing{}); len(changed)+len(gone) > 0 {
		t.Errorf("unknown files: %v, %v", changed, gone)
	}
}
