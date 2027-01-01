// Command axion is the management daemon and the command line of the router.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
	"golang.org/x/term"

	"github.com/routedbits/axion/internal/api"
	"github.com/routedbits/axion/internal/cli"
	"github.com/routedbits/axion/internal/client"
	"github.com/routedbits/axion/internal/daemon"
	"github.com/routedbits/axion/internal/dhcp"
	"github.com/routedbits/axion/internal/features/system"
)

var version = "development"

// tooSoon is when a login on the console ends that never worked, because its terminal
// does not. Nobody fails to log in that quickly, but Ctrl-D is quick.
const tooSoon = 2 * time.Second

const usage = `Usage:
  axion [-router host[:port] -fingerprint sha256 [-token-file file]] [command...]
  axion daemon
  axion container   the whole router, as first process of a container

Without a command, an interactive session is started, or, if the input is not a
terminal, the commands in it are run. Without -router, the
local router is managed.

`

func main() {
	// A DHCP client calls this program when something happens.
	if done, err := dhcp.Report(os.Args, os.Environ()); done {
		if err != nil {
			fmt.Fprintln(os.Stderr, "axion:", err)
			os.Exit(1)
		}
		return
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM)
	defer stop()
	begin := time.Now()
	var err error
	switch {
	case len(os.Args) == 2 && os.Args[1] == "daemon":
		err = daemon.Root(ctx)
	case len(os.Args) == 2 && os.Args[1] == daemon.Unprivileged:
		err = daemon.Run(ctx, version, false)
	case len(os.Args) == 2 && os.Args[1] == daemon.UnprivilegedContainer:
		err = daemon.Run(ctx, version, true)
	case len(os.Args) == 2 && os.Args[1] == "container":
		err = daemon.Container(ctx)
	default:
		err = shell(ctx)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "axion:", err)
		if len(os.Args) == 1 && os.Getppid() == 1 && time.Since(begin) < tooSoon && !errors.Is(err, io.EOF) {
			// init starts the next one after a second, and each fills the log.
			select {
			case <-ctx.Done():
			case <-time.After(time.Minute):
			}
		}
		stop()
		os.Exit(1) //nolint:gocritic // stop was called
	}
}

func shell(ctx context.Context) error {
	flag.Usage = func() {
		_, _ = fmt.Fprint(flag.CommandLine.Output(), usage)
		flag.PrintDefaults()
	}
	router := flag.String("router", "", "address of a remote router")
	fingerprint := flag.String("fingerprint", "", "certificate fingerprint of the remote router (see: show system); not needed if it has a public certificate")
	tokenFile := flag.String("token-file", "", "file with an API token, instead of a login")
	flag.Parse()

	c := client.Unix(daemon.Socket)
	if *router != "" {
		addr := *router
		if _, _, err := net.SplitHostPort(addr); err != nil {
			addr = net.JoinHostPort(strings.Trim(addr, "[]"), strconv.Itoa(system.DefaultPort))
		}
		c = client.Remote(addr, *fingerprint)
	}
	if *tokenFile != "" {
		b, err := os.ReadFile(*tokenFile)
		if err != nil {
			return err
		}
		c.SetToken(strings.TrimSpace(string(b)))
	}

	if *router == "" {
		if err := daemon.DropRoot(); err != nil {
			return err
		}
		if err := waitReady(ctx, c); err != nil {
			return err
		}
	}

	fd := int(os.Stdin.Fd())
	line := strings.Join(flag.Args(), " ")
	if line != "" && (!term.IsTerminal(fd) || !term.IsTerminal(int(os.Stdout.Fd()))) {
		s := &cli.Shell{Client: c, Out: os.Stdout, Open: cli.OpenFile, In: os.Stdin, Confirm: func(string) bool { return true }}
		return s.Run(ctx, line)
	}
	if line == "" && !term.IsTerminal(fd) {
		s := &cli.Shell{Client: c, Out: os.Stdout, Open: cli.OpenFile, Confirm: func(string) bool { return true }}
		return s.Script(ctx, os.Stdin)
	}
	old, err := unix.IoctlGetTermios(fd, unix.TCGETS)
	if err != nil {
		return err
	}
	if _, err := term.MakeRaw(fd); err != nil {
		return err
	}
	defer restore(fd, old)
	if line != "" {
		return cli.Command(ctx, c, tty{}, line, cli.OpenFile)
	}
	err = cli.Interact(ctx, c, tty{}, cli.OpenFile)
	if os.Getppid() == 1 {
		// On the console, started by init, the next one must not read what was
		// shown. Its history goes as well.
		_, _ = os.Stdout.WriteString("\x1b[H\x1b[2J\x1b[3J")
	}
	return err
}

// restore gives the terminal back as it was. Its speed may have been configured meanwhile.
func restore(fd int, old *unix.Termios) {
	if now, err := unix.IoctlGetTermios(fd, unix.TCGETS); err == nil {
		old.Cflag = now.Cflag
		_ = unix.IoctlSetTermios(fd, unix.TCSETS, old)
	}
}

// tty is the terminal the program was started on.
type tty struct{}

func (tty) Read(p []byte) (int, error)  { return os.Stdin.Read(p) }
func (tty) Write(p []byte) (int, error) { return os.Stdout.Write(p) }
func (tty) Size() (width, height int) {
	width, height, _ = term.GetSize(int(os.Stdout.Fd())) // zeros mean unknown
	return width, height
}

// waitReady gives the daemon time to start.
func waitReady(ctx context.Context, c *client.Client) error {
	var err error
	for range 60 {
		if _, err = client.Get[api.Session](ctx, c, "/v1/session", nil); err == nil || client.IsUnauthorized(err) {
			return nil
		}
		time.Sleep(500 * time.Millisecond)
	}
	return err
}
