package backup

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/routedbits/axion/internal/outbound"
	"github.com/routedbits/axion/internal/vrf"
)

const service = "git-receive-pack"

// session is a connection for one push: read what is there, then send.
type session interface {
	head(branch string) (string, error)
	update(branch, from, to string, objects []byte) error
	close()
}

var (
	pathPattern = regexp.MustCompile(`^/[A-Za-z0-9._~/+-]+$`)
	hostPattern = regexp.MustCompile(`^[A-Za-z0-9.-]+$`)
	scpPattern  = regexp.MustCompile(`^([A-Za-z0-9._-]+)@([A-Za-z0-9.-]+):([A-Za-z0-9._~/+][A-Za-z0-9._~/+-]*)$`)
)

// ParseURL reads the address of a repository: https://, ssh://, or
// user@host:path as git prints it.
func ParseURL(s string) (*url.URL, error) {
	if m := scpPattern.FindStringSubmatch(s); m != nil {
		return &url.URL{Scheme: "ssh", User: url.User(m[1]), Host: m[2], Path: "/" + strings.TrimPrefix(m[3], "/")}, nil
	}
	u, err := url.Parse(s)
	switch {
	case err != nil || u.Host == "" || u.RawQuery != "" || u.Fragment != "" || !pathPattern.MatchString(u.Path) ||
		!hostPattern.MatchString(u.Hostname()) && net.ParseIP(u.Hostname()) == nil:
		return nil, errors.New("not the address of a git repository, such as https://git.example.net/me/routers.git or git@git.example.net:me/routers.git")
	case u.Scheme != "https" && u.Scheme != "ssh":
		return nil, errors.New("only https and ssh protect the configuration on its way")
	}
	_, password := u.User.Password()
	if password || u.Scheme == "https" && u.User != nil {
		return nil, errors.New("put user and password into their own settings")
	}
	return u, nil
}

// remotePath returns the path as a server for ssh expects it. Like in git,
// user@host:path and ssh://host/~/path are relative to the home directory.
func remotePath(s string, u *url.URL) string {
	if m := scpPattern.FindStringSubmatch(s); m != nil {
		return m[3]
	}
	if strings.HasPrefix(u.Path, "/~") {
		return u.Path[1:]
	}
	return u.Path
}

func (m *Manager) open(ctx context.Context, d *Destination) (session, error) {
	u, err := ParseURL(d.URL)
	if err != nil {
		return nil, err
	}
	if u.Scheme == "ssh" {
		return m.openSSH(ctx, d, u)
	}
	transport := m.transport
	if transport == nil {
		transport = outbound.Transport(vrf.Device(d.Instance))
	}
	return &httpSession{ctx: ctx, d: d, base: strings.TrimSuffix(u.String(), "/"), client: http.Client{Transport: transport, CheckRedirect: sameServer}}, nil
}

// sameServer allows redirects, such as after a repository was renamed, but only
// where the password and the configuration may go.
func sameServer(r *http.Request, via []*http.Request) error {
	if r.URL.Scheme != "https" || r.URL.Host != via[0].URL.Host || len(via) > 5 {
		return fmt.Errorf("the git server redirects to %s://%s, which is not followed", r.URL.Scheme, r.URL.Host)
	}
	return nil
}

type httpSession struct {
	ctx    context.Context //nolint:containedctx // lives as long as one push
	d      *Destination
	base   string
	client http.Client
}

func (s *httpSession) close() {}

func (s *httpSession) do(method, path string, body []byte) (io.ReadCloser, error) {
	r, err := http.NewRequestWithContext(s.ctx, method, s.base+path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	r.Header.Set("User-Agent", "git/axion") // some servers only answer git
	if body != nil {
		r.Header.Set("Content-Type", "application/x-"+service+"-request")
	}
	if s.d.Password != "" {
		r.SetBasicAuth(cmp.Or(s.d.Username, "git"), s.d.Password)
	}
	resp, err := s.client.Do(r)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return nil, err
	}
	switch resp.StatusCode {
	case http.StatusOK:
		return resp.Body, nil
	case http.StatusUnauthorized, http.StatusForbidden:
		err = errors.New("the git server does not accept the password or token for writing")
	case http.StatusNotFound:
		err = errors.New("the git server does not know the repository, or hides it because of a wrong token")
	default:
		err = fmt.Errorf("the git server answers: %s", resp.Status)
	}
	return nil, errors.Join(err, resp.Body.Close())
}

func (s *httpSession) head(branch string) (string, error) {
	body, err := s.do(http.MethodGet, "/info/refs?service="+service, nil)
	if err != nil {
		return "", err
	}
	defer func() { _ = body.Close() }()
	if p, ok, err := readPacket(body); err != nil || !ok || p != "# service="+service {
		return "", errors.New("there is no git repository at this address")
	}
	if _, ok, err := readPacket(body); err != nil || ok {
		return "", errors.New("the server does not speak the git protocol")
	}
	return readHead(body, branch)
}

func (s *httpSession) update(branch, from, to string, objects []byte) error {
	var b bytes.Buffer
	if err := writeUpdate(&b, branch, from, to, objects); err != nil {
		return err
	}
	body, err := s.do(http.MethodPost, "/"+service, b.Bytes())
	if err != nil {
		return err
	}
	defer func() { _ = body.Close() }()
	return readReport(body)
}

type sshSession struct {
	client *ssh.Client
	in     io.WriteCloser
	out    io.Reader
	stop   func() bool
}

func (m *Manager) openSSH(ctx context.Context, d *Destination, u *url.URL) (session, error) {
	key, err := m.Key()
	if err != nil {
		return nil, err
	}
	config := &ssh.ClientConfig{User: cmp.Or(u.User.Username(), "git"), Auth: []ssh.AuthMethod{ssh.PublicKeys(key)}, HostKeyCallback: checkHost(d.HostKeys)}
	for _, k := range d.HostKeys {
		if k, _, _, _, err := ssh.ParseAuthorizedKey([]byte(k)); err == nil {
			algorithms := []string{k.Type()}
			if k.Type() == ssh.KeyAlgoRSA {
				algorithms = []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256}
			}
			config.HostKeyAlgorithms = append(config.HostKeyAlgorithms, algorithms...)
		}
	}
	if len(d.HostKeys) == 0 {
		config.HostKeyAlgorithms = []string{ssh.KeyAlgoED25519, ssh.KeyAlgoECDSA256, ssh.KeyAlgoRSASHA512}
	}
	address := net.JoinHostPort(u.Hostname(), cmp.Or(u.Port(), "22"))
	conn, err := outbound.DialerIn(vrf.Device(d.Instance)).DialContext(ctx, "tcp", address)
	if err != nil {
		return nil, err
	}
	if t, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(t)
	}
	c, channels, requests, err := ssh.NewClientConn(conn, address, config)
	if err != nil {
		_ = conn.Close()
		if strings.Contains(err.Error(), "unable to authenticate") {
			err = errors.New("the git server does not accept the key of this router for writing; it is shown by: show system backup")
		}
		return nil, err
	}
	s := &sshSession{client: ssh.NewClient(c, channels, requests)}
	s.stop = context.AfterFunc(ctx, func() { _ = conn.Close() })
	command, err := s.client.NewSession()
	if err == nil {
		s.in, err = command.StdinPipe()
	}
	if err == nil {
		s.out, err = command.StdoutPipe()
	}
	if err == nil {
		err = command.Start(service + " '" + remotePath(d.URL, u) + "'") // ParseURL lets no quotes through
	}
	if err != nil {
		s.close()
		return nil, err
	}
	return s, nil
}

// checkHost accepts the configured keys. Without any, the error tells the key,
// so that it can be compared and configured.
func checkHost(allowed []string) ssh.HostKeyCallback {
	return func(_ string, _ net.Addr, key ssh.PublicKey) error {
		for _, a := range allowed {
			if k, _, _, _, err := ssh.ParseAuthorizedKey([]byte(a)); err == nil && bytes.Equal(k.Marshal(), key.Marshal()) {
				return nil
			}
		}
		return fmt.Errorf("the git server has the host key %q with the fingerprint %s. If that is the right one, configure it as host-key",
			strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key))), ssh.FingerprintSHA256(key))
	}
}

func (s *sshSession) close() {
	if s.stop != nil {
		s.stop()
	}
	_ = s.client.Close()
}

func (s *sshSession) head(branch string) (string, error) {
	h, err := readHead(s.out, branch)
	if errors.Is(err, io.EOF) {
		err = errors.New("the git server does not know the repository, or the key of this router may not write to it")
	}
	return h, err
}

func (s *sshSession) update(branch, from, to string, objects []byte) error {
	if err := writeUpdate(s.in, branch, from, to, objects); err != nil {
		return err
	}
	return readReport(s.out)
}

const pushTimeout = 2 * time.Minute
