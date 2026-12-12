package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"syscall"
	"time"

	"github.com/Sir-Adnan/GRE-Tunnel-Manager/panel/internal/auth"
	"github.com/Sir-Adnan/GRE-Tunnel-Manager/panel/internal/certificates"
	"github.com/Sir-Adnan/GRE-Tunnel-Manager/panel/internal/config"
	"github.com/Sir-Adnan/GRE-Tunnel-Manager/panel/internal/control"
	"github.com/Sir-Adnan/GRE-Tunnel-Manager/panel/internal/httpapi"
	"github.com/Sir-Adnan/GRE-Tunnel-Manager/panel/internal/model"
	"github.com/Sir-Adnan/GRE-Tunnel-Manager/panel/internal/nodes"
	"github.com/Sir-Adnan/GRE-Tunnel-Manager/panel/internal/release"
	"github.com/Sir-Adnan/GRE-Tunnel-Manager/panel/internal/setup"
	"github.com/Sir-Adnan/GRE-Tunnel-Manager/panel/internal/twofactor"
	"github.com/Sir-Adnan/GRE-Tunnel-Manager/panel/internal/ui"
	"github.com/Sir-Adnan/GRE-Tunnel-Manager/panel/internal/version"
	"golang.org/x/crypto/bcrypt"
	"golang.org/x/term"
)

const Version = version.Number

func main() {
	if e := run(); e != nil {
		if !errors.Is(e, errReported) {
			log.Print(e)
		}
		os.Exit(1)
	}
}
func run() error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if filepath.Base(os.Args[0]) == "gtm" {
		return runGTM(ctx, os.Args[1:])
	}
	if len(os.Args) < 2 {
		return errors.New("usage: gtm-panel gtm | install | setup | serve | broker | certificate | reset-password | address | demo | version")
	}
	switch os.Args[1] {
	case "gtm":
		return runGTM(ctx, os.Args[2:])
	case "install", "update-check":
		return runGTM(ctx, os.Args[1:])
	case "certificate":
		return certificateCommand(ctx, os.Args[2:])
	case "uninstall-version":
		fmt.Println("1")
		return nil
	case "uninstall-prepare":
		return retirePanel(ctx)
	case "nodes":
		return nodeCommand(ctx, os.Args[2:])
	case "version":
		fmt.Println("v" + Version)
		return nil
	case "metrics-plan":
		fs := flag.NewFlagSet("metrics-plan", flag.ContinueOnError)
		state := fs.String("state-file", "", "read-only TSV state")
		if e := fs.Parse(os.Args[2:]); e != nil {
			return e
		}
		if *state == "" {
			return errors.New("--state-file is required")
		}
		info, e := os.Stat(*state)
		if e != nil {
			return e
		}
		if !info.Mode().IsRegular() || info.Size() > 1048576 {
			return errors.New("state must be a regular file under 1 MiB")
		}
		data, e := os.ReadFile(*state)
		if e != nil {
			return e
		}
		connections, _, e := model.ParseState(string(data))
		if e != nil {
			return e
		}
		fmt.Print(control.MetricsRules(control.Inventory{Connections: connections}, control.MetricsSettings{Enabled: true, Interval: 60}))
		return nil
	case "address":
		fs := flag.NewFlagSet("address", flag.ContinueOnError)
		path := fs.String("config", config.DefaultPath, "configuration path")
		if e := fs.Parse(os.Args[2:]); e != nil {
			return e
		}
		c, e := config.Load(*path)
		if e != nil {
			return e
		}
		if address := c.URL(); address != "" {
			fmt.Printf("Panel URL: %s\nUsername: %s\n", address, c.Username)
		} else {
			fmt.Printf("%s listener: %s\nUse your server's reachable IP with this port.\n", c.Scheme(), c.Listen)
		}
		return nil
	case "setup":
		return (setup.Console{In: os.Stdin, Out: os.Stdout, Password: password, Discover: setup.Discover}).Run(ctx, os.Args[2:])
	case "setup-version":
		fmt.Println("2")
		return nil
	case "reset-password":
		return reset(os.Args[2:])
	case "broker":
		if runtime.GOOS != "linux" || os.Geteuid() != 0 {
			return errors.New("broker requires Linux root")
		}
		manager := control.NewManager()
		fs := flag.NewFlagSet("broker", flag.ContinueOnError)
		readOnly := fs.Bool("read-only", false, "inventory-only broker for agents")
		nodeOperations := fs.Bool("node-operations", false, "allow leased paired-create tasks on an otherwise read-only Agent broker")
		agentTraffic := fs.Bool("agent-traffic", false, "enable local Agent traffic collection and summary access")
		socket := fs.String("socket", config.Socket, "private Unix socket")
		if e := fs.Parse(os.Args[2:]); e != nil {
			return e
		}
		var nodeExecutor *control.NodeExecutor
		if !*readOnly || *nodeOperations {
			nodeExecutor = &control.NodeExecutor{Manager: manager, Directory: "/var/lib/gre-manager-node-operations"}
		}
		if *agentTraffic && !*readOnly {
			return errors.New("--agent-traffic requires --read-only")
		}
		if *readOnly && !*agentTraffic {
			return (&control.Broker{Manager: manager, ReadOnly: true, Nodes: nodeExecutor}).Listen(ctx, *socket)
		}
		metricsPath := "/var/lib/gre-manager-panel/metrics.json"
		if *agentTraffic {
			metricsPath = "/var/lib/gre-manager-agent-traffic/metrics.json"
		}
		metrics, e := control.NewMetrics(manager.Runner, metricsPath)
		if e != nil {
			return e
		}
		manager.Metrics = metrics
		if !*agentTraffic {
			if manager.Ops, e = control.NewOperations("/var/lib/gre-manager-panel"); e != nil {
				return e
			}
			releases := release.Default("gtm-panel/" + Version)
			manager.Admin = control.NewPanelAdmin(Version, releases.Latest)
		}
		return (&control.Broker{Manager: manager, ReadOnly: *readOnly, AgentTraffic: *agentTraffic, Nodes: nodeExecutor}).Listen(ctx, *socket)
	case "serve":
		if runtime.GOOS == "linux" && os.Geteuid() == 0 {
			return errors.New("run the public panel as the grepanel user, not root")
		}
		fs := flag.NewFlagSet("serve", flag.ContinueOnError)
		path := fs.String("config", config.DefaultPath, "configuration path")
		nodesDir := fs.String("nodes-dir", nodes.DefaultControllerDir, "optional private Controller directory")
		if e := fs.Parse(os.Args[2:]); e != nil {
			return e
		}
		c, e := config.Load(*path)
		if e != nil {
			return e
		}
		serviceCtx, cancel := context.WithCancel(ctx)
		defer cancel()
		h, nodeErrors, e := startNodes(serviceCtx, *nodesDir)
		if e != nil {
			return e
		}
		server := httpapi.New(serviceCtx, auth.New(c.Username, c.PasswordHash, c.Scheme() == "https"), control.NewUnixClient(c.BrokerSocket), ui.Handler(), false)
		server.Nodes = h
		// Damaged two-factor settings fail closed: the panel stays down until
		// root resets them, rather than silently accepting a password alone.
		secondFactor, on, e := twofactor.Load(filepath.Join(filepath.Dir(*path), filepath.Base(twofactor.Path)))
		if e != nil {
			return fmt.Errorf("%w; run sudo gtm 2fa off to turn two-factor sign-in off", e)
		}
		server.SetTwoFactor(secondFactor, on)
		if h != nil {
			go h.RunOperations(serviceCtx, server.Client)
			go h.WatchPresence(serviceCtx, server.Client)
		}
		nodeStopped := make(chan error, 1)
		if nodeErrors != nil {
			go func() {
				e := <-nodeErrors
				nodeStopped <- e
				cancel()
			}()
		}
		var result error
		renewalPath := filepath.Join(filepath.Dir(*path), filepath.Base(certificates.RenewalPath))
		withRenewal := func(status certificates.Status) certificates.Status {
			if renewal, e := certificates.LoadRenewal(renewalPath); e == nil {
				status.Renewal = &renewal
			}
			return status
		}
		server.Access = func() certificates.Status {
			return withRenewal(certificates.Status{Protocol: c.Scheme(), Host: certificateHost(c)})
		}
		if c.Scheme() == "http" {
			result = serve(serviceCtx, c.Listen, server, "", "")
		} else {
			reloader, e := certificates.New(func() (certificates.Source, error) {
				latest, e := config.Load(*path)
				if e != nil {
					return certificates.Source{}, e
				}
				if latest.Scheme() != "https" || latest.Listen != c.Listen {
					return certificates.Source{}, errors.New("listener/protocol changes require a public-panel restart")
				}
				return certificates.Source{Certificate: latest.Certificate, Key: latest.PrivateKey, Host: certificateHost(latest)}, nil
			})
			if e != nil {
				return e
			}
			server.Access = func() certificates.Status { return withRenewal(reloader.Status()) }
			server.ReloadCertificate = reloader.Reload
			result = serve(serviceCtx, c.Listen, server, c.Certificate, c.PrivateKey, reloader)
		}
		select {
		case e := <-nodeStopped:
			if e != nil {
				return e
			}
		default:
		}
		return result
	case "demo":
		fs := flag.NewFlagSet("demo", flag.ContinueOnError)
		address := fs.String("listen", "127.0.0.1:8790", "loopback address")
		if e := fs.Parse(os.Args[2:]); e != nil {
			return e
		}
		host, _, e := net.SplitHostPort(*address)
		if e != nil || net.ParseIP(host) == nil || !net.ParseIP(host).IsLoopback() {
			return errors.New("demo only binds loopback")
		}
		hash, e := bcrypt.GenerateFromPassword([]byte("demo-panel-12345"), 12)
		if e != nil {
			return e
		}
		demo := control.NewDemo()
		server := httpapi.New(ctx, auth.New("demo", string(hash), false), demo, ui.Handler(), true)
		server.Access, server.ReloadCertificate = demoAccess, func() error { return nil }
		// Simulated exit servers for the Nodes and Hub pages; nothing listens.
		if hub, e := nodes.Demo(ctx, demo); e == nil {
			server.Nodes = hub
		}
		fmt.Printf("Demo only: http://%s | username: demo | password: demo-panel-12345\n", *address)
		return serve(ctx, *address, server, "", "")
	default:
		return errors.New("unknown command")
	}
}
func serve(ctx context.Context, address string, handler http.Handler, certificate, key string, reloaders ...*certificates.Reloader) error {
	server := &http.Server{Addr: address, Handler: handler, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16384, TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12}}
	reloads := make(chan os.Signal, 1)
	signal.Notify(reloads, syscall.SIGHUP)
	defer signal.Stop(reloads)
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-reloads:
				// The same service unit supports HTTP; a reload there is a no-op,
				// never a default SIGHUP termination of the public process.
				if len(reloaders) > 0 {
					if e := reloaders[0].Reload(); e != nil {
						log.Printf("TLS reload rejected; previous certificate retained: %v", e)
					}
				}
			}
		}
	}()
	if len(reloaders) > 0 {
		reloader := reloaders[0]
		server.TLSConfig.GetCertificate = reloader.GetCertificate
		certificate, key = "", ""
	}
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		server.Shutdown(shutdown)
	}()
	var e error
	if certificate == "" && len(reloaders) == 0 {
		e = server.ListenAndServe()
	} else {
		e = server.ListenAndServeTLS(certificate, key)
	}
	if errors.Is(e, http.ErrServerClosed) {
		return nil
	}
	return e
}
func password() (string, error) {
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		return "", errors.New("password entry requires a terminal; passwords are never accepted as command-line arguments")
	}
	for attempt := 0; attempt < 3; attempt++ {
		fmt.Print("Admin password (8+ characters, at most 72 bytes): ")
		first, e := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Println()
		if e != nil {
			return "", e
		}
		if e = config.ValidatePassword(string(first)); e != nil {
			fmt.Println(e)
			continue
		}
		fmt.Print("Confirm password: ")
		second, e := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Println()
		if e != nil {
			return "", e
		}
		if string(first) != string(second) {
			fmt.Println("Passwords do not match. Please try again.")
			continue
		}
		return string(first), nil
	}
	return "", errors.New("password entry failed after three attempts")
}
func reset(args []string) error {
	fs := flag.NewFlagSet("reset-password", flag.ContinueOnError)
	path := fs.String("config", config.DefaultPath, "configuration path")
	if e := fs.Parse(args); e != nil {
		return e
	}
	c, e := config.Load(*path)
	if e != nil {
		return e
	}
	secret, e := password()
	if e != nil {
		return e
	}
	hash, e := bcrypt.GenerateFromPassword([]byte(secret), 12)
	if e != nil {
		return e
	}
	c.PasswordHash = string(hash)
	if e = config.Save(*path, c, 0640); e != nil {
		return e
	}
	fmt.Println("Password updated. Restart gre-manager-panel.service to revoke existing sessions.")
	return nil
}
