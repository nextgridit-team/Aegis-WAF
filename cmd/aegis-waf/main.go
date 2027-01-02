// Command aegis-waf runs the Aegis WAF gateway, management API and background workers.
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
	"strings"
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
		scheme, e := healthcheckScheme(os.Getenv("MANAGEMENT_TLS"))
		if e != nil {
			os.Exit(1)
		}
		client := healthcheckClient(scheme == "https")
		ctx, stop := context.WithTimeout(context.Background(), 2*time.Second)
		defer stop()
		//nolint:gosec // G704: readiness probe to this host's operator-configured management address; redirects are refused
		request, e := http.NewRequestWithContext(ctx, http.MethodGet, scheme+"://"+net.JoinHostPort(host, port)+"/readyz", nil)
		if e != nil {
			os.Exit(1)
		}
		//nolint:gosec // G704: readiness probe to this host's operator-configured management address; redirects are refused
		r, e := client.Do(request)
		if e != nil {
			os.Exit(1)
		}
		if closeErr := r.Body.Close(); closeErr != nil {
			os.Exit(1)
		}
		if r.StatusCode != 200 {
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "reset-admin-password" {
		if e := resetAdminPassword(os.Args[2:]); e != nil {
			slog.Error(e.Error()) //nolint:gosec // G706: the JSON log handler escapes the message; the error is from this host-side CLI, not a request
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "update-check" {
		os.Exit(runUpdateCheck(os.Args[2:]))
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

// healthcheckScheme returns the HTTP scheme the built-in healthcheck uses for
// /readyz. auto and true both serve HTTPS; false or unset serves HTTP.
func healthcheckScheme(value string) (string, error) {
	mode, e := app.ParseManagementTLS(value)
	if e != nil {
		return "", e
	}
	if mode == app.ManagementTLSOff {
		return "http", nil
	}
	return "https", nil
}

func healthcheckClient(insecureTLS bool) *http.Client {
	// Redirects are refused: /readyz answers directly, and a 3xx must read
	// as not ready rather than be followed to whatever it points at.
	client := &http.Client{Timeout: 2 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	if insecureTLS {
		// Local readiness only: no credentials or application data are sent. The
		// certificate normally covers the management DNS name, not this local IP.
		client.Transport = &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: true}} //nolint:gosec // G402: local readiness probe only, no credentials or application data; the certificate names the service DNS name, not loopback
	}
	return client
}

func run() error {
	cfg, e := app.LoadConfig()
	if e != nil {
		return e
	}
	if e = app.PrepareStartupSecrets(context.Background(), &cfg); e != nil {
		return e
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	if limit, applied := app.ApplyContainerMemoryLimit(); applied {
		slog.Info("runtime memory limit set from the container limit", "memory_limit_bytes", limit)
	}
	a, e := app.New(ctx, cfg)
	if e != nil {
		return e
	}
	defer a.Close()
	if cfg.ManagementPlaintextNonLoopback() {
		slog.Warn("management listener serves plaintext HTTP on a non-loopback bind; administrator credentials, session tokens and MCP keys cross the network unencrypted — set MANAGEMENT_TLS=auto or MANAGEMENT_TLS=true with a stored certificate, bind MANAGEMENT_ADDR to loopback, or front the listener with a TLS-terminating proxy", "management_addr", cfg.ManagementAddr)
	}
	var servers []*http.Server
	var listeners []net.Listener
	roles := []app.ListenerRole{app.RolePublicHTTP, app.RolePublicHTTPS, app.RoleManagement}
	var listenConfig net.ListenConfig
	for i, addr := range []string{cfg.HTTPAddr, cfg.HTTPSAddr, cfg.ManagementAddr} {
		l, e := listenConfig.Listen(ctx, "tcp", addr)
		if e != nil {
			for _, old := range listeners {
				if closeErr := old.Close(); closeErr != nil {
					slog.Warn("listener close failed after bind error", "error", closeErr)
				}
			}
			return fmt.Errorf("listen on %s: %w", addr, e)
		}
		// Every listener takes its production chain from one builder: PROXY
		// protocol only on the public roles, TLS fingerprint capture on HTTPS,
		// TLS termination above the request framing guard.
		wrapped, s := app.NewServerListener(l, a, app.ServerListenerConfig{
			Role:           roles[i],
			Addr:           addr,
			ProxyProtocol:  cfg.ProxyProtocol,
			ManagementTLS:  cfg.ManagementTLS,
			MaxHeaderBytes: 1 << 20,
		})
		listeners = append(listeners, wrapped)
		servers = append(servers, s)
	}
	workerCtx, stopWorkers := context.WithCancel(context.Background())
	defer stopWorkers()
	waitWorkers := a.StartWorkers(workerCtx)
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
	slog.Info("listeners started", "http", cfg.HTTPAddr, "https", cfg.HTTPSAddr, "management", cfg.ManagementAddr, "management_tls", cfg.ManagementTLS.String())
	select {
	case <-ctx.Done():
	case e = <-errs:
		cancel()
	}
	drain, done := context.WithTimeout(context.Background(), 15*time.Second)
	defer done()
	for _, s := range servers {
		if er := s.Shutdown(drain); er != nil {
			if closeErr := s.Close(); closeErr != nil {
				slog.Warn("listener force-close failed", "error", closeErr)
			}
		}
	}
	cancel()
	stopWorkers()
	waitWorkers()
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
