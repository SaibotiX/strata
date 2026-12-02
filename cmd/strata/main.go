// Command strata asks every network at once. Run without arguments it starts the local
// service and opens the interface in the browser; its subcommands do the same work on the
// command line.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/SaibotiX/strata/internal/config"
	"github.com/SaibotiX/strata/internal/core"
	"github.com/SaibotiX/strata/internal/server"
	"github.com/SaibotiX/strata/plugins"
	"github.com/SaibotiX/strata/sdk"
)

// version is strata's version. A build can set it with -ldflags "-X main.version=...".
var version = "0.1.0-dev"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	os.Exit(run(ctx, os.Args[1:], os.Stdout, os.Stderr, openBrowser, plugins.Builtin()))
}

const usage = `strata asks every network at once.

  strata                   start strata and open it in your browser
  strata serve             start strata without opening a browser
  strata search WORDS...   ask every network by words
  strata passport FILE     print every name a file goes by
  strata locate FILE       follow a file and ask who has exactly its bytes
  strata networks          list the networks and whether they are ready
  strata link              print an address that opens the running strata in any browser
  strata version           print the version

Options, before the command:
  -dir FOLDER   keep everything strata knows in FOLDER (default: STRATA_DIR,
                or "strata" in your configuration folder)
  -trace        with search and locate: also print each network's conversation
`

// run is the whole command: it returns the exit status. open opens an address in the
// user's browser, and linked are the networks that are part of the program.
func run(ctx context.Context, args []string, stdout, stderr io.Writer, open func(string) error, linked []sdk.Plugin) int {
	flags := flag.NewFlagSet("strata", flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.Usage = func() { fmt.Fprint(stderr, usage) }
	dir := flags.String("dir", "", "")
	trace := flags.Bool("trace", false, "")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	command, rest := "", flags.Args()
	if len(rest) > 0 {
		command, rest = rest[0], rest[1:]
	}
	switch command { // these need no folder
	case "version":
		fmt.Fprintf(stdout, "strata %s\n", version)
		return 0
	case "help":
		fmt.Fprint(stdout, usage)
		return 0
	}
	if *dir == "" {
		found, err := config.DefaultDir()
		if err != nil {
			return fail(stderr, err)
		}
		*dir = found
	}
	a := app{dir: *dir, trace: *trace, stdout: stdout, stderr: stderr, open: open, linked: linked}
	var err error
	switch command {
	case "":
		err = a.serve(ctx, true)
	case "serve":
		err = a.serve(ctx, false)
	case "search":
		err = a.search(ctx, strings.Join(rest, " "))
	case "passport":
		err = a.passport(ctx, rest)
	case "locate":
		err = a.locate(ctx, rest)
	case "networks":
		err = a.networks()
	case "link":
		err = a.link()
	default:
		fmt.Fprintf(stderr, "strata: there is no command %q.\n\n%s", command, usage)
		return 2
	}
	if err != nil {
		return fail(stderr, err)
	}
	return 0
}

func fail(stderr io.Writer, err error) int {
	fmt.Fprintln(stderr, "strata:", strings.TrimPrefix(err.Error(), core.ErrInvalid.Error()+": "))
	return 1
}

type app struct {
	dir            string
	trace          bool
	stdout, stderr io.Writer
	open           func(string) error
	linked         []sdk.Plugin
}

func (a app) core() (*core.Core, error) {
	return core.Open(core.Options{Dir: a.dir, Plugins: a.linked, Version: version})
}

// serve runs the local service until ctx ends or the user stops it from the interface. If
// strata already runs on this folder's address, it only opens that one.
func (a app) serve(ctx context.Context, openIt bool) error {
	c, err := a.core()
	if err != nil {
		return err
	}
	defer c.Close()
	addr := c.Config().ListenAddr()
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		if link, running := server.Running(addr, c.Token()); running {
			fmt.Fprintf(a.stdout, "strata is already running at http://%s\n", addr)
			if openIt {
				a.show(link)
			}
			return nil
		}
		return fmt.Errorf("the address %s is used by another program. Close that program, or set another \"listen\" address in %s",
			addr, c.Dir()+string(os.PathSeparator)+"config.json")
	}
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	srv, err := server.New(c, server.Options{Addr: addr, Version: version, Dir: c.Dir(), Quit: stop})
	if err != nil {
		listener.Close()
		return err
	}
	httpServer := &http.Server{Handler: srv.Handler(), ReadHeaderTimeout: 10 * time.Second}
	served := make(chan error, 1)
	go func() { served <- httpServer.Serve(listener) }()
	go c.Run(ctx)

	fmt.Fprintf(a.stdout, "strata is running at http://%s (press Ctrl+C to stop)\n", addr)
	if openIt {
		link, err := srv.EntryURL("/")
		if err != nil {
			return err
		}
		a.show(link)
	}
	select {
	case err := <-served:
		return err
	case <-ctx.Done():
	}
	fmt.Fprintln(a.stdout, "strata is stopping")
	grace, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := httpServer.Shutdown(grace); err != nil {
		httpServer.Close() // open survey streams do not end by themselves
	}
	return nil
}

// link prints an address that lets a browser of the user's choice into the running strata:
// the launcher opens only the usual browser, and every other one starts out locked.
func (a app) link() error {
	store, err := config.Open(a.dir)
	if err != nil {
		return err
	}
	addr := store.Config().ListenAddr()
	link, running := server.Running(addr, store.Token())
	if !running {
		return fmt.Errorf("strata is not running at %s. Start it first: strata", addr)
	}
	fmt.Fprintf(a.stdout, "Open this address within two minutes, in the browser you want to use:\n  %s\n", link)
	return nil
}

// show opens the interface, or says how to when the browser cannot be started.
func (a app) show(link string) {
	if err := a.open(link); err != nil {
		fmt.Fprintf(a.stdout, "Your browser could not be opened (%v).\nOpen this address yourself within two minutes:\n  %s\n", err, link)
	}
}

// openBrowser opens an address in the user's default browser.
func openBrowser(link string) error {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", link)
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", link)
	default:
		cmd = exec.Command("xdg-open", link)
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	go cmd.Wait() // do not leave a zombie behind
	return nil
}
