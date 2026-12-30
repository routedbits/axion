// Command axion is the management daemon and the command line of the router.
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"log/syslog"
	"net"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/term"

	"github.com/jvoss/axion/internal/api"
	"github.com/jvoss/axion/internal/cli"
	"github.com/jvoss/axion/internal/client"
	"github.com/jvoss/axion/internal/daemon"
	"github.com/jvoss/axion/internal/features/system"
)

var version = "development"

const usage = `Usage:
  axion [-router host[:port] -fingerprint sha256 [-token-file file]] [command...]
  axion daemon
  axion container   the whole router, as first process of a container

Without a command, an interactive session is started. Without -router, the
local router is managed.

`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM)
	defer stop()
	var err error
	switch {
	case len(os.Args) == 2 && os.Args[1] == "daemon":
		err = daemon.Run(ctx, version, logger())
	case len(os.Args) == 2 && os.Args[1] == "container":
		err = daemon.Container(ctx, version, logger)
	default:
		err = shell(ctx)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "axion:", err)
		stop()
		os.Exit(1) //nolint:gocritic // stop was called
	}
}

func logger() *slog.Logger {
	w, err := syslog.New(syslog.LOG_DAEMON|syslog.LOG_INFO, "axion")
	if err != nil {
		return slog.Default()
	}
	return slog.New(slog.NewTextHandler(w, &slog.HandlerOptions{ReplaceAttr: func(_ []string, a slog.Attr) slog.Attr {
		if a.Key == slog.TimeKey {
			return slog.Attr{} // syslog has its own
		}
		return a
	}}))
}

func shell(ctx context.Context) error {
	flag.Usage = func() {
		_, _ = fmt.Fprint(flag.CommandLine.Output(), usage)
		flag.PrintDefaults()
	}
	router := flag.String("router", "", "address of a remote router")
	fingerprint := flag.String("fingerprint", "", "certificate fingerprint of the remote router (see: show system)")
	tokenFile := flag.String("token-file", "", "file with an API token, instead of a login")
	flag.Parse()

	c := client.Unix(daemon.Socket)
	if *router != "" {
		addr := *router
		if _, _, err := net.SplitHostPort(addr); err != nil {
			addr = net.JoinHostPort(strings.Trim(addr, "[]"), strconv.Itoa(system.DefaultPort))
		}
		c = client.Remote(addr, *fingerprint)
	} else if err := waitReady(ctx, c); err != nil {
		return err
	}
	if *tokenFile != "" {
		b, err := os.ReadFile(*tokenFile)
		if err != nil {
			return err
		}
		c.SetToken(strings.TrimSpace(string(b)))
	}

	fd := int(os.Stdin.Fd())
	line := strings.Join(flag.Args(), " ")
	if line != "" && !(term.IsTerminal(fd) && term.IsTerminal(int(os.Stdout.Fd()))) {
		s := &cli.Shell{Client: c, Out: os.Stdout, Open: cli.OpenImage, Confirm: func(string) bool { return true }}
		return s.Run(ctx, line)
	}
	old, err := term.MakeRaw(fd)
	if err != nil {
		return err
	}
	defer func() { _ = term.Restore(fd, old) }()
	if line != "" {
		return cli.Command(ctx, c, tty{}, line, cli.OpenImage)
	}
	return cli.Interact(ctx, c, tty{}, cli.OpenImage)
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
