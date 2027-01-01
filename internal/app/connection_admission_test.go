package app

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func dialAdmission(t *testing.T, addr string) net.Conn {
	t.Helper()
	dialer := &net.Dialer{Timeout: 2 * time.Second}
	conn, err := dialer.DialContext(t.Context(), "tcp", addr)
	if err != nil {
		t.Fatalf("dial %s: %v", addr, err)
	}
	t.Cleanup(func() {
		if closeErr := conn.Close(); closeErr != nil && !errors.Is(closeErr, net.ErrClosed) {
			t.Errorf("close client connection: %v", closeErr)
		}
	})
	return conn
}

func closeAdmissionConn(t *testing.T, conn net.Conn) {
	t.Helper()
	if err := conn.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
		t.Fatalf("close connection: %v", err)
	}
}

func expectAdmissionRefused(t *testing.T, conn net.Conn) {
	t.Helper()
	if err := conn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	var buf [1]byte
	n, err := conn.Read(buf[:])
	if n > 0 {
		t.Fatalf("refused connection received %d bytes", n)
	}
	if err == nil {
		t.Fatal("refused connection stayed open")
	}
	var timeout net.Error
	if errors.As(err, &timeout) && timeout.Timeout() {
		t.Fatal("refused connection stayed open until the read deadline")
	}
}

func waitForAdmissionOpen(t *testing.T, a *App, want int) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if a.connectionStatus().Open == want {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("open connections = %d, want %d", a.connectionStatus().Open, want)
}

func TestConnectionAdmissionTotalLimit(t *testing.T) {
	f := newChainFixture(t, nil)
	f.app.cfg.MaxOpenConnections = 2
	f.app.cfg.MaxConnectionsPerAddress = 2
	f.app.prom = newGatewayTelemetry(f.app)
	addr := startChainServer(t, f, ServerListenerConfig{Role: RolePublicHTTP, Addr: "127.0.0.1:0"})
	first := dialAdmission(t, addr)
	second := dialAdmission(t, addr)
	waitForAdmissionOpen(t, f.app, 2)
	expectAdmissionRefused(t, dialAdmission(t, addr))
	status := f.app.connectionStatus()
	if status.Open != 2 || status.Limit != 2 || status.PerAddressLimit != 2 {
		t.Fatalf("status after total refusal = %+v", status)
	}
	if status.RefusedByReason[connectionRefusalTotal] != 1 || status.Refused != 1 {
		t.Fatalf("total refusal not counted: %+v", status)
	}
	if got := prometheusCounter(t, f.app.prom, "aegis_connections_refused_total", map[string]string{"reason": "total"}); got != 1 {
		t.Fatalf("total refusal metric = %v", got)
	}
	if got := prometheusGauge(t, f.app.prom, "aegis_open_connections", nil); got != 2 {
		t.Fatalf("open connections metric = %v", got)
	}
	closeAdmissionConn(t, first)
	waitForAdmissionOpen(t, f.app, 1)
	third := dialAdmission(t, addr)
	waitForAdmissionOpen(t, f.app, 2)
	closeAdmissionConn(t, second)
	closeAdmissionConn(t, third)
	waitForAdmissionOpen(t, f.app, 0)
}

func TestConnectionAdmissionPerAddressLimitAndTrustedProxy(t *testing.T) {
	f := newChainFixture(t, nil)
	f.app.cfg.MaxOpenConnections = 10
	f.app.cfg.MaxConnectionsPerAddress = 1
	addr := startChainServer(t, f, ServerListenerConfig{Role: RolePublicHTTP, Addr: "127.0.0.1:0"})
	first := dialAdmission(t, addr)
	waitForAdmissionOpen(t, f.app, 1)
	expectAdmissionRefused(t, dialAdmission(t, addr))
	status := f.app.connectionStatus()
	if status.RefusedByReason[connectionRefusalPerAddress] != 1 || status.RefusedByReason[connectionRefusalTotal] != 0 {
		t.Fatalf("per-address refusal not counted: %+v", status)
	}
	closeAdmissionConn(t, first)
	waitForAdmissionOpen(t, f.app, 0)

	trusted := newChainFixture(t, []string{"127.0.0.1/32"})
	trusted.app.cfg.MaxOpenConnections = 10
	trusted.app.cfg.MaxConnectionsPerAddress = 1
	trustedAddr := startChainServer(t, trusted, ServerListenerConfig{Role: RolePublicHTTP, Addr: "127.0.0.1:0"})
	kept := []net.Conn{dialAdmission(t, trustedAddr), dialAdmission(t, trustedAddr), dialAdmission(t, trustedAddr)}
	waitForAdmissionOpen(t, trusted.app, 3)
	if status := trusted.app.connectionStatus(); status.Refused != 0 {
		t.Fatalf("trusted proxy address hit the per-address limit: %+v", status)
	}
	for _, conn := range kept {
		closeAdmissionConn(t, conn)
	}
	waitForAdmissionOpen(t, trusted.app, 0)
}

func TestConnectionAdmissionRefusesBeforeTLS(t *testing.T) {
	f := newChainFixture(t, nil)
	f.app.cfg.MaxOpenConnections = 1
	f.app.cfg.MaxConnectionsPerAddress = 1
	addr := startChainServer(t, f, ServerListenerConfig{Role: RolePublicHTTPS, Addr: "127.0.0.1:0"})
	first := dialAdmission(t, addr)
	waitForAdmissionOpen(t, f.app, 1)
	expectAdmissionRefused(t, dialAdmission(t, addr))
	status := f.app.connectionStatus()
	if status.RefusedByReason[connectionRefusalTotal] != 1 {
		t.Fatalf("TLS-side refusal not counted: %+v", status)
	}
	closeAdmissionConn(t, first)
	waitForAdmissionOpen(t, f.app, 0)
}

func TestConnectionAdmissionKeepsManagementReserve(t *testing.T) {
	f := newChainFixture(t, nil)
	f.app.cfg.MaxOpenConnections = 1
	f.app.cfg.MaxConnectionsPerAddress = 1
	publicAddr := startChainServer(t, f, ServerListenerConfig{Role: RolePublicHTTP, Addr: "127.0.0.1:0"})
	managementAddr := startChainServer(t, f, ServerListenerConfig{Role: RoleManagement, Addr: "127.0.0.1:0"})
	first := dialAdmission(t, publicAddr)
	waitForAdmissionOpen(t, f.app, 1)
	expectAdmissionRefused(t, dialAdmission(t, publicAddr))
	client := &http.Client{Timeout: 2 * time.Second}
	request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+managementAddr+"/livez", nil)
	if err != nil {
		t.Fatal(err)
	}
	response, err := client.Do(request)
	if err != nil {
		t.Fatalf("management refused while public was full: %v", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("management /livez = %d", response.StatusCode)
	}
	if status := f.app.connectionStatus(); status.Open != 1 {
		t.Fatalf("management connection counted against public limit: %+v", status)
	}
	closeAdmissionConn(t, first)
	waitForAdmissionOpen(t, f.app, 0)
}

func TestConnectionAdmissionMemoryPressureRefusal(t *testing.T) {
	f := newChainFixture(t, nil)
	f.app.cfg.MaxOpenConnections = 10
	f.app.cfg.MaxConnectionsPerAddress = 10
	limiter := f.app.connectionAdmissionLimiter()
	sample := func(used uint64) func() (uint64, uint64, bool) {
		return func() (uint64, uint64, bool) { return used, 1000, true }
	}
	limiter.memory.read = sample(900)
	addr := startChainServer(t, f, ServerListenerConfig{Role: RolePublicHTTP, Addr: "127.0.0.1:0"})
	expectAdmissionRefused(t, dialAdmission(t, addr))
	status := f.app.connectionStatus()
	if status.RefusedByReason[connectionRefusalMemory] != 1 || !status.MemoryPressure {
		t.Fatalf("memory refusal not reported: %+v", status)
	}
	if status.MemoryUsedBytes == nil || *status.MemoryUsedBytes != 900 || status.MemoryLimitBytes == nil || *status.MemoryLimitBytes != 1000 {
		t.Fatalf("memory reading missing from status: %+v", status)
	}
	limiter.memory.mu.Lock()
	limiter.memory.read = sample(800)
	limiter.memory.sampledAt = time.Time{}
	limiter.memory.mu.Unlock()
	accepted := dialAdmission(t, addr)
	waitForAdmissionOpen(t, f.app, 1)
	if status := f.app.connectionStatus(); status.MemoryPressure {
		t.Fatalf("memory pressure did not clear: %+v", status)
	}
	closeAdmissionConn(t, accepted)
	waitForAdmissionOpen(t, f.app, 0)
}

func TestConnectionAdmissionRefusalIsNotLogged(t *testing.T) {
	var lines logTestBuffer
	restore := swapDefaultLogger(&lines)
	defer restore()
	f := newChainFixture(t, nil)
	f.app.cfg.MaxOpenConnections = 1
	f.app.cfg.MaxConnectionsPerAddress = 1
	addr := startChainServer(t, f, ServerListenerConfig{Role: RolePublicHTTP, Addr: "127.0.0.1:0"})
	first := dialAdmission(t, addr)
	waitForAdmissionOpen(t, f.app, 1)
	for range 5 {
		expectAdmissionRefused(t, dialAdmission(t, addr))
	}
	if lines.String() != "" {
		t.Fatalf("refusal wrote log lines: %s", lines.String())
	}
	if len(f.app.access) != 0 {
		t.Fatalf("refusal produced access events: %d", len(f.app.access))
	}
	closeAdmissionConn(t, first)
	waitForAdmissionOpen(t, f.app, 0)
}

func limitValue(value uint64) *uint64 { return &value }

func TestConnectionAdmissionDefaultSizing(t *testing.T) {
	cases := []struct {
		name           string
		memory         *uint64
		nofile         *uint64
		wantTotal      int
		wantPerAddress int
	}{
		{"two GiB", limitValue(2 << 30), limitValue(1 << 20), 4096, 512},
		{"one GiB", limitValue(1 << 30), limitValue(1 << 20), 2048, 256},
		{"768 MiB", limitValue(768 << 20), limitValue(1 << 20), 1536, 192},
		{"low open-file limit", limitValue(8 << 30), limitValue(1024), 768, 96},
		{"open-file limit below the memory floor", nil, limitValue(40), 30, 30},
		{"open-file limit without memory limit", nil, limitValue(4096), 3072, 384},
		{"neither limit known", nil, nil, 4096, 512},
		{"tiny memory floor", limitValue(16 << 20), limitValue(1 << 20), 64, 64},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			total, per := connectionLimitDefaults(tc.memory, tc.nofile)
			if total != tc.wantTotal || per != tc.wantPerAddress {
				t.Fatalf("defaults = %d/%d, want %d/%d", total, per, tc.wantTotal, tc.wantPerAddress)
			}
			if per > total {
				t.Fatalf("per-address %d exceeds total %d", per, total)
			}
		})
	}
}

func TestConnectionRefusalReasonAndHeartbeatCounts(t *testing.T) {
	increase, reason := connectionRefusalReason("replica-123456789", 2, -3, 4)
	if increase != 6 || !strings.Contains(reason, "replica replica- ") || !strings.Contains(reason, "2 total limit") || !strings.Contains(reason, "4 memory") || strings.Contains(reason, "per address") {
		t.Fatalf("refusal reason = %d, %q", increase, reason)
	}
	a := &App{}
	a.cfg.MaxOpenConnections = 5
	a.cfg.MaxConnectionsPerAddress = 2
	limiter := a.connectionAdmissionLimiter()
	limiter.refusedTotal.Store(3)
	limiter.refusedAddr.Store(2)
	limiter.refusedMemory.Store(1)
	counts := map[int64]liveCounts{0: {}}
	a.attachConnectionCounts(counts)
	entry := counts[0]
	if entry.ConnectionRefusals != 6 || entry.ConnectionRefusalsTotal != 3 || entry.ConnectionRefusalsAddress != 2 || entry.ConnectionRefusalsMemory != 1 {
		t.Fatalf("heartbeat connection counts = %+v", entry)
	}
}

func TestConnectionAdmissionConfigParsing(t *testing.T) {
	t.Setenv("DATABASE_URL", "postgres://configured")
	t.Setenv("BOOTSTRAP_SECRET", strings.Repeat("s", 40))
	t.Setenv("ENCRYPTION_KEY", base64.StdEncoding.EncodeToString(make([]byte, 32)))
	t.Setenv(envMaxOpenConnections, "")
	t.Setenv(envMaxConnectionsPerAddress, "")
	cfg, err := LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.MaxOpenConnections < 1 || cfg.MaxConnectionsPerAddress < 1 || cfg.MaxConnectionsPerAddress > cfg.MaxOpenConnections {
		t.Fatalf("default limits = %d/%d", cfg.MaxOpenConnections, cfg.MaxConnectionsPerAddress)
	}
	t.Setenv(envMaxOpenConnections, "100")
	t.Setenv(envMaxConnectionsPerAddress, "25")
	cfg, err = LoadConfig()
	if err != nil || cfg.MaxOpenConnections != 100 || cfg.MaxConnectionsPerAddress != 25 {
		t.Fatalf("explicit limits = %d/%d, %v", cfg.MaxOpenConnections, cfg.MaxConnectionsPerAddress, err)
	}
	t.Setenv(envMaxConnectionsPerAddress, "")
	cfg, err = LoadConfig()
	if err != nil || cfg.MaxOpenConnections != 100 || cfg.MaxConnectionsPerAddress != 64 {
		t.Fatalf("derived per-address limit = %d/%d, %v", cfg.MaxOpenConnections, cfg.MaxConnectionsPerAddress, err)
	}
	for _, tc := range []struct{ key, value string }{
		{envMaxOpenConnections, "0"},
		{envMaxOpenConnections, "-1"},
		{envMaxOpenConnections, "many"},
		{envMaxOpenConnections, "1000001"},
		{envMaxConnectionsPerAddress, "0"},
		{envMaxConnectionsPerAddress, "many"},
		{envMaxConnectionsPerAddress, "101"},
	} {
		t.Setenv(envMaxOpenConnections, "100")
		t.Setenv(envMaxConnectionsPerAddress, "10")
		t.Setenv(tc.key, tc.value)
		if _, err := LoadConfig(); err == nil || !strings.Contains(err.Error(), tc.key) {
			t.Fatalf("%s=%s accepted: %v", tc.key, tc.value, err)
		}
	}
}

func TestMemoryPressureSamplerHysteresis(t *testing.T) {
	used := uint64(899)
	sampler := &memoryPressureSampler{read: func() (uint64, uint64, bool) { return used, 1000, true }}
	sample := func(value uint64) (bool, bool) {
		used = value
		sampler.mu.Lock()
		sampler.sampledAt = time.Time{}
		sampler.mu.Unlock()
		_, _, ok, active := sampler.sample()
		return ok, active
	}
	if ok, active := sample(899); !ok || active {
		t.Fatalf("pressure at 899 = %v/%v", ok, active)
	}
	if _, active := sample(900); !active {
		t.Fatal("pressure did not engage at 90%")
	}
	if _, active := sample(850); !active {
		t.Fatal("pressure cleared at 85% instead of below it")
	}
	if _, active := sample(849); active {
		t.Fatal("pressure did not clear below 85%")
	}
	sampler.mu.Lock()
	sampler.read = func() (uint64, uint64, bool) { return 0, 0, false }
	sampler.sampledAt = time.Time{}
	sampler.mu.Unlock()
	if _, _, ok, active := sampler.sample(); ok || active {
		t.Fatalf("unavailable memory reading = %v/%v", ok, active)
	}
}

func TestMemoryGuardFilesAndRuntimeTarget(t *testing.T) {
	if _, ok := parseCgroupMemoryLimit("max"); ok {
		t.Fatal("max parsed as a limit")
	}
	if _, ok := parseCgroupMemoryLimit(""); ok {
		t.Fatal("empty value parsed as a limit")
	}
	if _, ok := parseCgroupMemoryLimit("9223372036854771712"); ok {
		t.Fatal("cgroup v1 unlimited parsed as a limit")
	}
	dir := t.TempDir()
	limitPath := filepath.Join(dir, "max")
	usedPath := filepath.Join(dir, "current")
	if err := os.WriteFile(limitPath, []byte("2147483648\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(usedPath, []byte("536870912\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	used, limit, ok := readContainerMemoryAt(limitPath, usedPath)
	if !ok || used != 536870912 || limit != 2147483648 {
		t.Fatalf("cgroup reading = %d/%d, %v", used, limit, ok)
	}
	if target, ok := runtimeMemoryLimitTarget(2147483648); !ok || target != 1825361101 {
		t.Fatalf("runtime memory target = %d, %v", target, ok)
	}
	if _, ok := runtimeMemoryLimitTarget(0); ok {
		t.Fatal("zero memory limit produced a target")
	}
}

func TestConnectionLimitStatusMetricsAndAlert(t *testing.T) {
	t.Parallel()
	cfg := testDB(t)
	cfg.MaxOpenConnections = 1
	cfg.MaxConnectionsPerAddress = 1
	a := newTestReplica(t, cfg)
	ctx := context.Background()
	management := httptest.NewServer(a.Management())
	defer management.Close()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	api := testAPI{t, &http.Client{Jar: jar}, management.URL, ""}
	api.call("POST", "/api/setup", map[string]string{"username": "admin", "password": "connection limit password", "secret": cfg.BootstrapSecret}, 201)
	var login map[string]string
	if err := json.Unmarshal(api.call("POST", "/api/login", map[string]string{"username": "admin", "password": "connection limit password"}, 200), &login); err != nil {
		t.Fatal(err)
	}
	api.csrf = login["csrf"]
	api.call("POST", "/api/alert-rules", alertRule{Name: "Scoped", Kind: "connection_limit_reached", SiteID: 1, Threshold: 1, WindowMinutes: 5, CooldownMinutes: 10}, 400)
	rule := mustID(t, api.call("POST", "/api/alert-rules", alertRule{Name: "Connection limit reached", Enabled: true, Kind: "connection_limit_reached", Threshold: 1, WindowMinutes: 5, CooldownMinutes: 10}, 200))
	var lc net.ListenConfig
	base, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	listener, server := NewServerListener(base, a, ServerListenerConfig{Role: RolePublicHTTP, Addr: base.Addr().String()})
	done := make(chan error, 1)
	go func() { done <- server.Serve(listener) }()
	t.Cleanup(func() {
		if err := server.Close(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			t.Errorf("close public server: %v", err)
		}
		if serveErr := <-done; serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			t.Errorf("public server: %v", serveErr)
		}
	})
	first := dialAdmission(t, base.Addr().String())
	waitForAdmissionOpen(t, a, 1)
	expectAdmissionRefused(t, dialAdmission(t, base.Addr().String()))
	var status struct {
		Connections connectionStatus `json:"connections"`
	}
	if err := json.Unmarshal(api.call("GET", "/api/status", nil, 200), &status); err != nil {
		t.Fatal(err)
	}
	if status.Connections.Open != 1 || status.Connections.Limit != 1 || status.Connections.Refused != 1 || status.Connections.RefusedByReason[connectionRefusalTotal] != 1 {
		t.Fatalf("status connections = %+v", status.Connections)
	}
	if got := prometheusCounter(t, a.prom, "aegis_connections_refused_total", map[string]string{"reason": "total"}); got != 1 {
		t.Fatalf("total refusal metric = %v", got)
	}
	if got := prometheusGauge(t, a.prom, "aegis_connection_limit", nil); got != 1 {
		t.Fatalf("connection limit metric = %v", got)
	}
	var accessRows int
	if err := a.db.QueryRow(ctx, "SELECT count(*) FROM access_logs").Scan(&accessRows); err != nil || accessRows != 0 {
		t.Fatalf("refusal produced access rows: %d, %v", accessRows, err)
	}
	a.publishMetrics(ctx)
	if err := a.evaluateAlerts(ctx); err != nil {
		t.Fatal(err)
	}
	var fired int
	var details string
	if err := a.db.QueryRow(ctx, "SELECT count(*),coalesce(max(data->>'details'),'') FROM alerts WHERE (data->>'rule_id')::bigint=$1", rule).Scan(&fired, &details); err != nil {
		t.Fatal(err)
	}
	if fired != 1 || !strings.Contains(details, "total limit") || !strings.Contains(details, "refused 1 connections") {
		t.Fatalf("connection alert = %d, %q", fired, details)
	}
	closeAdmissionConn(t, first)
	waitForAdmissionOpen(t, a, 0)
}
