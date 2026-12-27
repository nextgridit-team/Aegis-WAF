package app

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// agentEndpointReadRequest is one small read-only MCP tool call.
const agentEndpointReadRequest = `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_applications","arguments":{}}}`

type agentEndpointKey struct {
	ID     int64  `json:"id"`
	Secret string `json:"api_key"`
}

type agentEndpointFixture struct {
	app       *App
	base      string
	mcpClient *http.Client
	keys      []agentEndpointKey
}

// newAgentEndpointFixture starts one replica with agent access enabled and two
// read-only keys sharing one allowed source.
func newAgentEndpointFixture(t *testing.T) agentEndpointFixture {
	t.Helper()
	cfg := testDB(t)
	a := newTestReplica(t, cfg)
	srv := httptest.NewTLSServer(a.Management())
	t.Cleanup(srv.Close)
	jar, e := cookiejar.New(nil)
	if e != nil {
		t.Fatal(e)
	}
	client := srv.Client()
	client.Jar = jar
	c := testAPI{t, client, srv.URL, ""}
	c.call("POST", "/api/setup", map[string]string{"username": "admin", "password": "agent endpoint test password", "secret": cfg.BootstrapSecret}, 201)
	var login map[string]string
	if e := json.Unmarshal(c.call("POST", "/api/login", map[string]string{"username": "admin", "password": "agent endpoint test password"}, 200), &login); e != nil {
		t.Fatal(e)
	}
	c.csrf = login["csrf"]
	peer := mustID(t, c.call("POST", "/api/address-objects", map[string]string{"name": "Agent endpoint peer", "value": "127.0.0.1"}, 200))
	c.call("PUT", "/api/agent-access", map[string]bool{"enabled": true}, 200)
	f := agentEndpointFixture{app: a, base: srv.URL, mcpClient: &http.Client{Transport: srv.Client().Transport, Timeout: 50 * time.Second}}
	for _, name := range []string{"Agent endpoint first key", "Agent endpoint second key"} {
		input := map[string]any{"name": name, "allowed_addresses": addressSelection{ObjectIDs: []int64{peer}}, "scopes": []string{"read"}}
		var key agentEndpointKey
		if e := json.Unmarshal(c.call("POST", "/api/agent-keys", input, 201), &key); e != nil || key.Secret == "" {
			t.Fatalf("create agent key %q: %v", name, e)
		}
		f.keys = append(f.keys, key)
	}
	return f
}

// callAgentRead posts one small read to /mcp with the key's bearer token and
// returns the HTTP status, headers and body.
func (f agentEndpointFixture) callAgentRead(ctx context.Context, secret string) (int, http.Header, string, error) {
	req, e := http.NewRequestWithContext(ctx, "POST", f.base+"/mcp", strings.NewReader(agentEndpointReadRequest))
	if e != nil {
		return 0, nil, "", e
	}
	req.Header.Set("Authorization", "Bearer "+secret)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	res, e := f.mcpClient.Do(req)
	if e != nil {
		return 0, nil, "", e
	}
	defer res.Body.Close()
	data, e := io.ReadAll(res.Body)
	if e != nil {
		return 0, nil, "", e
	}
	return res.StatusCode, res.Header, string(data), nil
}

// requireAgentRefusal fails unless the response is the documented 429 with its
// Retry-After hint.
func requireAgentRefusal(t *testing.T, status int, header http.Header, body string) {
	t.Helper()
	if status != http.StatusTooManyRequests {
		t.Fatalf("status = %d, want 429: %.200s", status, body)
	}
	if got := header.Get("Retry-After"); got != strconv.Itoa(agentEndpointRetryAfterSeconds) {
		t.Fatalf("Retry-After = %q, want %d", got, agentEndpointRetryAfterSeconds)
	}
	if !strings.Contains(body, "agent endpoint busy") {
		t.Fatalf("refusal body = %q, want agent endpoint busy", body)
	}
}

func TestAgentEndpointConcurrencyLimits(t *testing.T) {
	t.Parallel()
	f := newAgentEndpointFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	limit := &f.app.agentEndpoint

	t.Run("simulations keep their lower limit", func(t *testing.T) {
		if got := cap(f.app.simulationWork); got != 2 {
			t.Fatalf("simulation concurrency limit = %d, want 2 per replica", got)
		}
	})

	t.Run("twenty parallel reads from one key succeed", func(t *testing.T) {
		const reads = 20
		start := make(chan struct{})
		statuses := make([]int, reads)
		bodies := make([]string, reads)
		errs := make([]error, reads)
		var wg sync.WaitGroup
		for i := 0; i < reads; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				<-start
				statuses[i], _, bodies[i], errs[i] = f.callAgentRead(ctx, f.keys[0].Secret)
			}(i)
		}
		close(start)
		wg.Wait()
		for i := 0; i < reads; i++ {
			if errs[i] != nil {
				t.Fatalf("read %d: %v", i, errs[i])
			}
			if statuses[i] != http.StatusOK {
				t.Fatalf("read %d: status %d, want 200: %.200s", i, statuses[i], bodies[i])
			}
			if !strings.Contains(bodies[i], `"result"`) || strings.Contains(bodies[i], `"isError":true`) {
				t.Fatalf("read %d returned no successful tool result: %.200s", i, bodies[i])
			}
		}
		eventually(t, func() bool {
			limit.mu.Lock()
			defer limit.mu.Unlock()
			return limit.active == 0 && limit.auth == 0
		})
	})

	t.Run("a key's full share leaves other keys in", func(t *testing.T) {
		limit.setWait(100 * time.Millisecond)
		defer limit.setWait(0)
		held := make([]func(), 0, agentEndpointPerKey)
		defer func() { releaseAgentSlots(held) }()
		for i := 0; i < agentEndpointPerKey; i++ {
			release, ok := limit.acquire(ctx, f.keys[0].ID)
			if !ok {
				t.Fatalf("slot %d refused with a free share", i+1)
			}
			held = append(held, release)
		}
		status, header, body, e := f.callAgentRead(ctx, f.keys[0].Secret)
		if e != nil {
			t.Fatal(e)
		}
		requireAgentRefusal(t, status, header, body)
		status, _, body, e = f.callAgentRead(ctx, f.keys[1].Secret)
		if e != nil {
			t.Fatal(e)
		}
		if status != http.StatusOK {
			t.Fatalf("second key got status %d while the first key's share was full: %.200s", status, body)
		}
		held[0]()
		held = held[1:]
		status, _, body, e = f.callAgentRead(ctx, f.keys[0].Secret)
		if e != nil {
			t.Fatal(e)
		}
		if status != http.StatusOK {
			t.Fatalf("first key got status %d after releasing a slot: %.200s", status, body)
		}
	})

	t.Run("the replica total stays bounded", func(t *testing.T) {
		limit.setWait(100 * time.Millisecond)
		defer limit.setWait(0)
		held := make([]func(), 0, agentEndpointTotal)
		defer func() { releaseAgentSlots(held) }()
		for len(held) < agentEndpointTotal {
			keyID := int64(1_000_000 + len(held)/agentEndpointPerKey)
			release, ok := limit.acquire(ctx, keyID)
			if !ok {
				t.Fatalf("total slot %d refused", len(held)+1)
			}
			held = append(held, release)
		}
		status, header, body, e := f.callAgentRead(ctx, f.keys[0].Secret)
		if e != nil {
			t.Fatal(e)
		}
		requireAgentRefusal(t, status, header, body)
		held[0]()
		held = held[1:]
		status, _, body, e = f.callAgentRead(ctx, f.keys[0].Secret)
		if e != nil {
			t.Fatal(e)
		}
		if status != http.StatusOK {
			t.Fatalf("request got status %d after freeing a total slot: %.200s", status, body)
		}
	})

	t.Run("authorization checks are bounded", func(t *testing.T) {
		limit.setWait(100 * time.Millisecond)
		defer limit.setWait(0)
		held := make([]func(), 0, agentEndpointAuth)
		defer func() { releaseAgentSlots(held) }()
		for i := 0; i < agentEndpointAuth; i++ {
			release, ok := limit.acquireAuth(ctx)
			if !ok {
				t.Fatalf("authorization slot %d refused", i+1)
			}
			held = append(held, release)
		}
		status, header, body, e := f.callAgentRead(ctx, f.keys[0].Secret)
		if e != nil {
			t.Fatal(e)
		}
		requireAgentRefusal(t, status, header, body)
		held[0]()
		held = held[1:]
		status, _, body, e = f.callAgentRead(ctx, f.keys[0].Secret)
		if e != nil {
			t.Fatal(e)
		}
		if status != http.StatusOK {
			t.Fatalf("request got status %d after freeing an authorization slot: %.200s", status, body)
		}
	})
}
