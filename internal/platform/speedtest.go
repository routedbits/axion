package platform

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"syscall"
	"time"

	"github.com/routedbits/axion/internal/speedtest"
	"github.com/routedbits/axion/internal/supervise"
)

// measure limits what a test can use of the machine, and lets everything else run first.
// The number of processes is that of the user, who has nothing else. Containers that share
// their users with the host also share the number.
const measure = `ulimit -u 64 && ulimit -v 65536 && exec nice -n 10 /usr/bin/iperf3 "$@"`

// RunSpeedTest implements System. The program reads what a stranger sends, so it runs as a
// user who owns nothing and has no rights. Whoever calls this only chooses what to measure.
func (m *Root) RunSpeedTest(ctx context.Context, o speedtest.Options, w io.Writer) error {
	if err := o.Validate(); err != nil {
		return err
	}
	if m.Tester == nil || m.Tester.Uid == 0 || m.Tester.Gid == 0 {
		return errors.New("speed tests must not run as root")
	}
	if !m.startTest(ctx) {
		return speedtest.ErrBusy
	}
	defer m.testing.Unlock()
	// Also if the other side stops to answer.
	ctx, cancel := context.WithTimeout(ctx, time.Duration(o.Duration)*time.Second+speedtest.Patience)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/bin/sh", append([]string{"-c", measure, "sh"}, o.Args()...)...)
	cmd.Dir, cmd.Env = "/", []string{}
	cmd.Stdout = w
	cmd.WaitDelay = time.Second
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: m.Tester}
	if err := cmd.Start(); err != nil {
		return err
	}
	// Unlike this process, it may be ended when the memory is short, and before others.
	_ = os.WriteFile(fmt.Sprintf("/proc/%d/oom_score_adj", cmd.Process.Pid), []byte("500"), 0o644)
	err := cmd.Wait()
	var failed *exec.ExitError
	if errors.As(err, &failed) && ctx.Err() == nil {
		return nil // it has written why
	}
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		// Not as an error, which is lost if something was written before.
		_, err := w.Write(speedtest.Failure("the other side does not answer any more"))
		return err
	}
	return err
}

// startTest waits a moment for a test that was cancelled and is about to end.
func (m *Root) startTest(ctx context.Context) bool {
	for end := time.Now().Add(2 * time.Second); ; {
		if m.testing.TryLock() {
			return true
		}
		if time.Now().After(end) || ctx.Err() != nil {
			return false
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// SpeedTest implements api.Platform. Results are read here and not as root.
func (m *Machine) SpeedTest(ctx context.Context, o speedtest.Options, emit func(speedtest.Result) error) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	r, w := io.Pipe()
	ended := supervise.Result("speed test", func() error {
		defer func() { _ = w.Close() }() // in any case, as somebody reads
		err := m.RunSpeedTest(ctx, o, w)
		_ = w.CloseWithError(err) // never fails
		return err
	})
	err := speedtest.Read(r, o, emit)
	cancel()
	_ = r.Close() // never fails
	<-ended       // so that the next test can start
	return err
}
