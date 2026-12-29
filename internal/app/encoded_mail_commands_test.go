package app

import (
	"encoding/base64"
	"net/http"
	"net/netip"
	"net/url"
	"testing"
)

// A Base64 value reads as plain letters, so an exception for ordinary text
// must never remove the weight of what the decoded value matched (#1150).
func TestEncodedMailCommandsAreRefused(t *testing.T) {
	ip := netip.MustParseAddr("203.0.113.4")
	a, runtime, options := packRuntime(t)
	texts := map[string]string{
		"smtp recipient":       "\nRCPT TO: list@example.com\n",
		"smtp bracket address": "\r\nRCPT TO: <list@example.com>\r\nDATA\r\n",
		"imap commands":        "\r\nA100 CAPABILITY\r\nA101 FETCH 12",
	}
	encoders := map[string]func(string) string{
		"plain":        func(s string) string { return s },
		"padded":       func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) },
		"unpadded":     func(s string) string { return base64.RawStdEncoding.EncodeToString([]byte(s)) },
		"url alphabet": func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) },
	}
	for textName, text := range texts {
		for encoderName, encode := range encoders {
			value := url.QueryEscape(encode(text))
			requests := map[string]*http.Request{
				"query": decodeRequest(http.MethodGet, "/contact?data="+value, "", "", nil),
				"form":  decodeRequest(http.MethodPost, "/contact", "application/x-www-form-urlencoded", "data="+value, nil),
			}
			for place, request := range requests {
				t.Run(textName+"/"+encoderName+"/"+place, func(t *testing.T) {
					result, blocked, _ := a.inspectManaged(runtime, options, request, ip)
					if !blocked {
						t.Fatalf("mail command allowed: rules=%v waived=%v", result.RuleIDs, result.ProseWaived)
					}
				})
			}
		}
	}
}
