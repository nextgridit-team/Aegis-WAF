package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/nextgridit-team/Aegis-WAF/internal/app"
)

func main() {
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stdout, nil)))
	if len(os.Args) > 1 && os.Args[1] == "healthcheck" {
		addr := os.Getenv("MANAGEMENT_ADDR")
		if addr == "" {
			addr = ":9090"
		}
		host, port, e := net.SplitHostPort(addr)
		if e != nil {
			os.Exit(1)
		}
		if host == "" || host == "0.0.0.0" {
			host = "127.0.0.1"
		}
		if host == "::" {
			host = "::1"
		}
		scheme := "http"
		if flag := os.Getenv("MANAGEMENT_TLS"); flag != "" {
			enabled, err := strconv.ParseBool(flag)
			if err != nil {
				os.Exit(1)
			}
			if enabled {
				scheme = "https"
			}
		}
		client := healthcheckClient(scheme == "https")
		r, e := client.Get(scheme + "://" + net.JoinHostPort(host, port) + "/readyz")
		if e != nil {
			os.Exit(1)
		}
		r.Body.Close()
		if r.StatusCode != 200 {
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "reset-admin-password" {
		if e := resetAdminPassword(os.Args[2:]); e != nil {
			slog.Error(e.Error())
			os.Exit(1)
		}
		return
	}
	if e := run(); e != nil {
		slog.Error(e.Error())
		os.Exit(1)
	}
}

// resetAdminPassword mints a single-use, expiring recovery token for one
// administrator. It runs host-side only: the caller already needs database
// access, so recovery never becomes an unauthenticated network path. The
// token is printed exactly once; redeeming it rotates the password, clears
// MFA enrollment and revokes every session.
func resetAdminPassword(args []string) error {
	fs := flag.NewFlagSet("reset-admin-password", flag.ContinueOnError)
	username := fs.String("username", "", "administrator username to recover (required)")
	database := fs.String("database-url", os.Getenv("DATABASE_URL"), "PostgreSQL connection string (defaults to $DATABASE_URL)")
	minutes := fs.Int("minutes", 15, "token lifetime in minutes (1-60)")
	if e := fs.Parse(args); e != nil {
		return e
	}
	if *username == "" || *database == "" || *minutes < 1 || *minutes > 60 {
		return errors.New("usage: aegis-waf reset-admin-password -username <name> [-database-url <url>] [-minutes 15]")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	pool, e := pgxpool.New(ctx, *database)
	if e != nil {
		return fmt.Errorf("connect to database: %w", e)
	}
	defer pool.Close()
	token, e := app.CreateAdminResetToken(ctx, pool, *username, time.Duration(*minutes)*time.Minute)
	if e != nil {
		return e
	}
	fmt.Printf("Password-reset token for %s (single use, expires in %d minutes):\n\n%s\n\n", *username, *minutes, token)
	fmt.Println("Redeem it at POST /api/reset-password on the management listener, or in the")
	fmt.Println("dashboard's account recovery form, together with a new 14-72 byte password.")
	fmt.Println("Redemption revokes every session and clears MFA enrollment for that account.")
	return nil
}
func healthcheckClient(insecureTLS bool) *http.Client {
	// Redirects are refused: /readyz answers directly, and a 3xx must read
	// as not ready rather than be followed to whatever it points at.
	client := &http.Client{Timeout: 2 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	if insecureTLS {
		// Local readiness only: no credentials or application data are sent. The
		// certificate normally covers the management DNS name, not this local IP.
		client.Transport = &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: true}}
	}
	return client
}

// negotiatedProtocols enables HTTP/1.1 and HTTP/2 on a listener that
// terminates TLS above the request framing guard. Go 1.26 only enters its TLS
// and HTTP/2 paths for a *tls.Conn, so the decrypted stream arrives as
// unencrypted HTTP/2 prior knowledge after ALPN selects h2.
func negotiatedProtocols() *http.Protocols {
	p := new(http.Protocols)
	p.SetHTTP1(true)
	p.SetUnencryptedHTTP2(true)
	return p
}

func run() error {
	cfg, e := app.LoadConfig()
	if e != nil {
		return e
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	a, e := app.New(ctx, cfg)
	if e != nil {
		return e
	}
	defer a.Close()
	if cfg.ManagementPlaintextNonLoopback() {
		slog.Warn("management listener serves plaintext HTTP on a non-loopback bind; administrator credentials, session tokens and MCP keys cross the network unencrypted — set MANAGEMENT_TLS=true with a stored certificate, bind MANAGEMENT_ADDR to loopback, or front the listener with a TLS-terminating proxy", "management_addr", cfg.ManagementAddr)
	}
	var wg sync.WaitGroup
	var servers []*http.Server
	var listeners []net.Listener
	for i, addr := range []string{cfg.HTTPAddr, cfg.HTTPSAddr, cfg.ManagementAddr} {
		l, e := net.Listen("tcp", addr)
		if e != nil {
			for _, old := range listeners {
				old.Close()
			}
			return fmt.Errorf("listen on %s: %w", addr, e)
		}
		// The PROXY protocol layer sits below TLS and the fingerprint capture so
		// its header is consumed before either reads: only the public listeners
		// take it, the management listener stays direct.
		if i != 2 && cfg.ProxyProtocol {
			l = app.NewProxyProtocolListener(l)
		}
		listeners = append(listeners, l)
		handler := app.WithTLSState(http.HandlerFunc(a.Public))
		if i == 2 {
			handler = app.WithTLSState(a.Management())
		}
		s := &http.Server{Addr: addr, Handler: handler, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 60 * time.Second, IdleTimeout: 90 * time.Second, MaxHeaderBytes: 1 << 20, ConnContext: a.ConnectionContext}
		if i != 2 {
			s.ConnState = a.ConnectionState
		}
		switch {
		case i == 1:
			// The public HTTPS listener is wrapped for TLS client
			// fingerprinting: the ClientHello is captured below the TLS
			// server so sites that opt in can key shared budgets by it.
			listeners[i] = app.NewFingerprintListener(l)
			s.TLSConfig = a.TLSConfig()
			s.TLSConfig.NextProtos = []string{"h2", "http/1.1"}
			listeners[i] = app.NewTLSRequestFramingListener(listeners[i], s.TLSConfig, app.WithFramingMaxHeaderBytes(s.MaxHeaderBytes))
			s.Protocols = negotiatedProtocols()
		case i == 2 && cfg.ManagementTLS:
			s.TLSConfig = a.ManagementTLSConfig()
			s.TLSConfig.NextProtos = []string{"h2", "http/1.1"}
			listeners[i] = app.NewTLSRequestFramingListener(l, s.TLSConfig, app.WithFramingMaxHeaderBytes(s.MaxHeaderBytes))
			s.Protocols = negotiatedProtocols()
		default:
			listeners[i] = app.NewRequestFramingListener(l, app.WithFramingMaxHeaderBytes(s.MaxHeaderBytes))
		}
		servers = append(servers, s)
	}
	workerCtx, stopWorkers := context.WithCancel(context.Background())
	defer stopWorkers()
	wg.Add(6)
	go func() { defer wg.Done(); a.RunWorker(workerCtx, "configuration", a.Background) }()
	go func() { defer wg.Done(); a.RunWorker(workerCtx, "acme", a.ACMEWorker) }()
	go func() { defer wg.Done(); a.RunWorker(workerCtx, "rule-feeds", a.FeedWorker) }()
	go func() { defer wg.Done(); a.RunWorker(workerCtx, "geolocation-sync", a.GeoSyncWorker) }()
	go func() { defer wg.Done(); a.RunWorker(workerCtx, "region-cache", a.RegionCacheWorker) }()
	go func() { defer wg.Done(); a.RunWorker(workerCtx, "bot-challenge-cleanup", a.BotChallengeWorker) }()
	wg.Add(4)
	go func() { defer wg.Done(); a.RunWorker(workerCtx, "alert-evaluation", a.AlertWorker) }()
	go func() { defer wg.Done(); a.RunWorker(workerCtx, "notification-delivery", a.NotificationWorker) }()
	go func() { defer wg.Done(); a.RunWorker(workerCtx, "log-maintenance", a.LogMaintenanceWorker) }()
	go func() { defer wg.Done(); a.RunWorker(workerCtx, "traffic-minutes", a.TrafficMinuteWorker) }()
	errs := make(chan error, 3)
	for i, s := range servers {
		go func(i int, s *http.Server) {
			defer func() {
				if recover() != nil {
					errs <- errors.New("listener stopped unexpectedly")
				}
			}()
			// The listeners already terminate TLS (above the request framing
			// guard where configured); Serve keeps the HTTP/2 setup the TLS
			// configuration advertises.
			var e = s.Serve(listeners[i])
			if !errors.Is(e, http.ErrServerClosed) {
				errs <- e
			}
		}(i, s)
	}
	slog.Info("listeners started", "http", cfg.HTTPAddr, "https", cfg.HTTPSAddr, "management", cfg.ManagementAddr, "management_tls", cfg.ManagementTLS)
	select {
	case <-ctx.Done():
	case e = <-errs:
		cancel()
	}
	drain, done := context.WithTimeout(context.Background(), 15*time.Second)
	defer done()
	for _, s := range servers {
		if er := s.Shutdown(drain); er != nil {
			s.Close()
		}
	}
	cancel()
	stopWorkers()
	wg.Wait()
	// Background waits for access persistence, and every audit producer has
	// stopped. Export their final committed records using a fresh context.
	flush, stopFlush := context.WithTimeout(context.Background(), 5*time.Second)
	flushErr := a.FlushStoredLogs(flush)
	stopFlush()
	if flushErr != nil {
		slog.Warn("final log export unavailable; stored records retained")
	}
	if e != nil && !strings.Contains(e.Error(), "closed network connection") {
		return e
	}
	return nil
}
