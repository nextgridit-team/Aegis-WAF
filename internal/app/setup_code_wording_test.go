package app

import (
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"testing"
	"time"
)

// The setup screen asks for the Setup code, so a refused code must answer
// with the same words instead of the old bootstrap secret name.
func TestSetupRejectedCodeUsesSetupCodeWording(t *testing.T) {
	t.Parallel()
	cfg := testDB(t)
	a := newTestReplica(t, cfg)
	server := httptest.NewServer(a.Management())
	t.Cleanup(server.Close)
	jar, e := cookiejar.New(nil)
	if e != nil {
		t.Fatal(e)
	}
	client := &http.Client{Jar: jar, Timeout: time.Minute}
	api := testAPI{t, client, server.URL, ""}
	data := api.call("POST", "/api/setup", map[string]string{
		"username": "admin",
		"password": "long setup code wording password",
		"secret":   "wrong-setup-code",
	}, 403)
	var refusal struct {
		Error           string `json:"error"`
		OperatorMessage bool   `json:"operator_message"`
	}
	if e := json.Unmarshal(data, &refusal); e != nil {
		t.Fatalf("decode refusal: %v: %s", e, data)
	}
	if refusal.Error != "setup code rejected" {
		t.Fatalf("refused setup says %q; want setup code wording", refusal.Error)
	}
	if !refusal.OperatorMessage {
		t.Fatalf("refused setup is not marked as an operator message: %s", data)
	}
}
