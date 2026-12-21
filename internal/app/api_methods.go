package app

import (
	"context"
	"net/http"
	"sort"
	"strings"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/types"
)

type endpointProfileKey struct{}

// crsAllowedContentTypes mirrors the default tx.allowed_request_content_type
// installed by CRS rule 901162. Setting the transaction variable before phase 1
// makes the policy value authoritative, so the built-in families must be
// carried over or form, JSON and XML bodies would start being rejected.
var crsAllowedContentTypes = []string{
	"application/x-www-form-urlencoded", "multipart/form-data", "text/xml",
	"application/xml", "application/soap+xml", "application/json",
}

// apiProfileContentTypes are accepted without operator configuration on API
// and streaming endpoints: log shipping (NDJSON), object storage PUTs and
// browser CSP reports are standard API traffic (#118).
var apiProfileContentTypes = []string{
	"application/x-ndjson", "application/octet-stream", "application/csp-report",
}

// applyManagedContentTypes widens tx.allowed_request_content_type before the
// phase 1 rules run, mirroring applyManagedMethods. Configured types extend
// the built-in families (they never replace them) and replace the profile
// defaults. It returns the allowed types outside the parsed families — those
// request bodies are forwarded as raw bytes and are never decoded into
// arguments, which keeps 920250/920270/921150 from firing on non-text bytes.
func applyManagedContentTypes(tx types.Transaction, requestProfile string, configured []string) (map[string]bool, error) {
	allowed := configured
	if len(allowed) == 0 {
		if requestProfile != "api" && requestProfile != "streaming" {
			return nil, nil
		}
		allowed = apiProfileContentTypes
	}
	accessor, ok := tx.(interface {
		Variables() plugintypes.TransactionVariables
	})
	if !ok {
		return nil, invalid("signature transaction content types unavailable")
	}
	tokens := map[string]bool{}
	for _, contentType := range crsAllowedContentTypes {
		tokens[contentType] = true
	}
	raw := map[string]bool{}
	for _, contentType := range allowed {
		if tokens[contentType] || strings.HasSuffix(contentType, "+json") || strings.HasSuffix(contentType, "+xml") {
			continue
		}
		tokens[contentType] = true
		raw[contentType] = true
	}
	list := make([]string, 0, len(tokens))
	for contentType := range tokens {
		list = append(list, "|"+contentType+"|")
	}
	sort.Strings(list)
	// @within is substring-based in 920420; |type| tokens keep the match exact.
	accessor.Variables().TX().Set("allowed_request_content_type", []string{strings.Join(list, " ")})
	return raw, nil
}

// requestContentType returns the lowercased media type of a request without
// parameters, matching what CRS 920420 compares against the allowed list.
func requestContentType(r *http.Request) string {
	value := strings.ToLower(r.Header.Get("Content-Type"))
	if i := strings.IndexAny(value, "; \t\r\n"); i >= 0 {
		value = value[:i]
	}
	return value
}

func applyManagedMethods(tx types.Transaction, requestProfile string, configured []string, requestMethod string) error {
	methods := configured
	if len(methods) == 0 {
		if requestProfile != "api" && requestProfile != "streaming" {
			return nil
		}
		methods = []string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}
	}
	accessor, ok := tx.(interface {
		Variables() plugintypes.TransactionVariables
	})
	if !ok {
		return invalid("signature transaction methods unavailable")
	}
	// @within is substring-based in CRS911100. Preserve exact token matching.
	allowed := ""
	for _, method := range methods {
		if method == requestMethod {
			allowed = strings.Join(methods, " ")
			break
		}
	}
	accessor.Variables().TX().Set("allowed_methods", []string{allowed})
	return nil
}
func withEndpointProfile(ctx context.Context, profile string) context.Context {
	return context.WithValue(ctx, endpointProfileKey{}, profile)
}

// methodDisallowed reports whether the policy's explicitly configured method
// allowlist rejects this request. Enforcement is native and policy-owned: it
// no longer depends on CRS rule 911100 being present in the selected
// signature set, so excluding the rule — or running the site without managed
// signatures — cannot silently disarm the safeguard. Profile-derived defaults
// for api/streaming remain managed-signature behavior and are not enforced
// here.
func methodDisallowed(b *compiledPolicyBinding, requestMethod string) bool {
	if b == nil || len(b.ManagedOptions.AllowedMethods) == 0 {
		return false
	}
	for _, method := range b.ManagedOptions.AllowedMethods {
		if method == requestMethod {
			return false
		}
	}
	return true
}
