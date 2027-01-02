package platform

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"sync"
	"syscall"
	"time"

	"github.com/routedbits/axion/internal/speedtest"
	"github.com/routedbits/axion/internal/supervise"
)

// measure limits what a test can use of the machine, and lets everything else run first.
// The number of processes is that of the user, who has nothing else. Containers that share
// their users with the host also share the number.
const measure = `ulimit -u 64 && ulimit -v 65536 && ulimit -n 64 && exec nice -n 10 /usr/bin/iperf3 "$@"`

// RunSpeedTest implements System. The program reads what a stranger sends, so it runs as a
// user who owns nothing and has no rights. Whoever calls this only chooses what to measure.
func (m *Root) RunSpeedTest(ctx context.Context, o speedtest.Options, w io.Writer) error {
	if err := o.Validate(); err != nil {
		return err
	}
	if !begin(ctx, &m.testing) {
		return speedtest.ErrBusy
	}
	defer m.testing.Unlock()
	// Also if the other side stops to answer.
	ctx, cancel := context.WithTimeout(ctx, time.Duration(o.Duration)*time.Second+speedtest.Patience)
	defer cancel()
	err := m.iperf(ctx, o.Args(), w)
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

// RunSpeedServer implements System. What is said about RunSpeedTest is true here as well.
func (m *Root) RunSpeedServer(ctx context.Context, o speedtest.ServerOptions, w io.Writer) error {
	if err := o.Validate(); err != nil {
		return err
	}
	if !begin(ctx, &m.serving) {
		return errors.New("the server for speed tests runs already")
	}
	defer m.serving.Unlock()
	err := m.iperf(ctx, o.Args(), w)
	var failed *exec.ExitError
	if errors.As(err, &failed) {
		return nil // it has written why
	}
	return err
}

// AwaitSpeedServer implements System.
func (m *Root) AwaitSpeedServer() error {
	if !begin(context.Background(), &m.serving) {
		return errors.New("the server for speed tests does not end")
	}
	m.serving.Unlock()
	return nil
}

// ServeSpeedTests runs the server until ctx ends. Unlike RunSpeedServer it only returns
// when the port is free, also if the program runs for another process.
func (m *Machine) ServeSpeedTests(ctx context.Context, o speedtest.ServerOptions, w io.Writer) error {
	err := m.RunSpeedServer(ctx, o, w)
	return errors.Join(err, m.AwaitSpeedServer())
}

func (m *Root) iperf(ctx context.Context, args []string, w io.Writer) error {
	if m.Tester == nil || m.Tester.Uid == 0 || m.Tester.Gid == 0 {
		return errors.New("speed tests must not run as root")
	}
	cmd := exec.CommandContext(ctx, "/bin/sh", append([]string{"-c", measure, "sh"}, args...)...)
	cmd.Dir, cmd.Env = "/", []string{}
	cmd.Stdout = w
	cmd.WaitDelay = time.Second
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: m.Tester, Pdeathsig: syscall.SIGKILL}
	// Nobody may stay behind and keep the port if this process dies. For the kernel, the
	// parent is the thread.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := cmd.Start(); err != nil {
		return err
	}
	// Unlike this process, it may be ended when the memory is short, and before others.
	_ = os.WriteFile(fmt.Sprintf("/proc/%d/oom_score_adj", cmd.Process.Pid), []byte("500"), 0o644)
	return cmd.Wait()
}

// begin waits a moment for a program that was cancelled and is about to end.
func begin(ctx context.Context, running *sync.Mutex) bool {
	for end := time.Now().Add(2 * time.Second); ; {
		if running.TryLock() {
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
