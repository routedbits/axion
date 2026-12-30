package platform

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"net/http"
	"net/url"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/routedbits/axion/internal/api"
	"github.com/routedbits/axion/internal/image"
	"github.com/routedbits/axion/internal/outbound"
)

const fetchTimeout = 30 * time.Minute

// ErrFetch is returned for downloads that would not be safe.
var ErrFetch = errors.New("without https, the sha256 checksum of the image is needed")

// Fetch implements api.Platform. Images are signed, so nobody can slip in a
// forged one. The transport must be trustworthy as well: otherwise somebody on
// the way could deliver an old image with known weaknesses.
func (m *Machine) Fetch(ctx context.Context, address string, o api.UpgradeOptions) (*image.Manifest, error) {
	u, err := url.Parse(address)
	if err != nil || u.Host == "" || u.Scheme != "https" && u.Scheme != "http" {
		return nil, fmt.Errorf("%q is not a http or https URL", address)
	}
	want, err := checksum(o.SHA256)
	if err != nil {
		return nil, err
	}
	if u.Scheme == "http" && len(want) == 0 {
		return nil, ErrFetch
	}
	ctx, cancel := context.WithTimeout(ctx, fetchTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return nil, err
	}
	// Redirects are checked as well, as they open connections, too.
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.DisableKeepAlives, t.DialContext = true, outbound.Elsewhere().DialContext
	if m.dial != nil {
		t.DialContext = m.dial
	}
	c := http.Client{Transport: t, CheckRedirect: func(r *http.Request, via []*http.Request) error {
		if len(want) == 0 && r.URL.Scheme != "https" {
			return ErrFetch
		}
		if len(via) > 5 {
			return errors.New("too many redirects")
		}
		return nil
	}}
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: %s", address, resp.Status)
	}
	return m.Upgrade(resp.Body, o)
}

// checksum decodes a SHA-256 checksum. It may be empty.
func checksum(s string) ([]byte, error) {
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 0 && len(b) != sha256.Size {
		return nil, fmt.Errorf("%q is not a SHA-256 checksum", s)
	}
	return b, nil
}

// verified fails at the end of a stream with another checksum. The slot cannot
// be read then: Upgrade writes its beginning as the very last step.
type verified struct {
	r    io.Reader
	h    hash.Hash
	want []byte
}

func (v *verified) Read(p []byte) (int, error) {
	n, err := v.r.Read(p)
	_, _ = v.h.Write(p[:n]) // never fails
	if errors.Is(err, io.EOF) && len(v.want) > 0 {
		if got := v.h.Sum(nil); string(got) != string(v.want) {
			return n, fmt.Errorf("the image has the checksum %s", hex.EncodeToString(got))
		}
	}
	return n, err
}

// Capture implements api.Platform.
func (*Machine) Capture(ctx context.Context, o api.CaptureOptions, w io.Writer) error {
	args := []string{"-i", o.Interface, "-n", "-U", "--immediate-mode"}
	if o.Pcap {
		args = append(args, "-w", "-")
	} else {
		args = append(args, "-l", "-tttt")
	}
	if o.Verbose {
		args = append(args, "-v")
	}
	if o.Count > 0 {
		args = append(args, "-c", strconv.Itoa(o.Count))
	}
	args = append(args, "--") // the rest cannot be options
	if o.Filter != "" {
		args = append(args, o.Filter)
	}
	cmd := exec.CommandContext(ctx, "tcpdump", args...)
	var messages strings.Builder
	cmd.Stdout, cmd.Stderr = w, &messages
	cmd.WaitDelay = time.Second
	err := cmd.Run()
	if err != nil && ctx.Err() == nil && !o.Pcap {
		if _, werr := fmt.Fprintf(w, "tcpdump: %s\n", strings.TrimSpace(messages.String())); werr != nil {
			return err
		}
	}
	return nil
}
