package platform

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/routedbits/axion/internal/api"
	"github.com/routedbits/axion/internal/image"
	"github.com/routedbits/axion/internal/outbound"
)

const fetchTimeout = 30 * time.Minute

// Fetch implements api.Platform. Images are signed, so nobody can slip in a
// forged one. The transport must be trustworthy as well: otherwise somebody on
// the way could deliver an old image with known weaknesses.
func (m *Machine) Fetch(ctx context.Context, address string, o api.UpgradeOptions) (*image.Manifest, error) {
	want, err := outbound.Checksum(o.SHA256)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, fetchTimeout)
	defer cancel()
	resp, err := outbound.Download(ctx, address, len(want) > 0, m.dial)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	return m.Upgrade(resp.Body, o)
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
