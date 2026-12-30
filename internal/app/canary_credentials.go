package app

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// Canary credentials (#245): minted decoy secrets placed per policy — a
// trap-path response, a decoy config file, an HTML comment on a chosen page.
// Only the SHA-256 of the canonical value is stored; the plaintext exists
// exactly once, in the mint response. Every request is watched for a canary
// value in the Authorization header, cookie values, header values and the
// bounded form/JSON body fields Aegis already parses: candidates are hashed
// and looked up in the selected binding's hash set, so the request-path cost
// is one hash per candidate. A trip is invisible to the client — the request
// is answered and forwarded ordinarily — and lands as a canary_trip:<id>
// signal (the strongest client-risk weight) plus the canary_trip alert rule.

// The decoy credential kinds the mint API accepts.
const (
	canaryKindAPIKey = "api_key"
	canaryKindBearer = "bearer"
	canaryKindBasic  = "basic"
)

// canaryPerPolicyCap bounds the minted set per policy, so the compiled
// lookup stays small no matter how long the feature is enabled.
const canaryPerPolicyCap = 20

// The candidate bounds: one request contributes at most canaryCandidateCap
// strings, each at most canaryValueLimit bytes; the body prefix parsed for
// form and JSON values is capped at canaryBodyLimit with canaryBodyFieldCap
// fields and canaryJSONDepth nesting levels.
const (
	canaryCandidateCap = 256
	canaryValueLimit   = 512
	canaryBodyLimit    = 256 << 10
	canaryBodyFieldCap = 512
	canaryJSONDepth    = 8
)

// canaryTripPrefix marks an access row's signals with the tripped canary.
const canaryTripPrefix = "canary_trip:"

// canaryCredentialRecord is one minted credential as the snapshot holds it, keyed by
// the owning policy's id.
type canaryCredentialRecord struct {
	id        int64
	placement string
	hash      [32]byte
	expires   time.Time
}

// canaryRef is the hash-set lookup value: the credential a candidate's hash
// resolved to, carrying what the alert and the access row name.
type canaryRef struct {
	id        int64
	placement string
	expires   time.Time
}

// loadCanaryCredentials reads the unexpired, unrevoked minted credentials into the
// snapshot, keyed by the owning policy. Expired and revoked rows stay in the
// table (rotation history the alert join still names) but never match.
func loadCanaryCredentials(ctx context.Context, tx pgx.Tx, next *snapshot) error {
	rows, e := tx.Query(ctx, "SELECT id,policy_id,placement,value_hash,expires_at FROM canary_credentials WHERE revoked_at IS NULL AND (expires_at IS NULL OR expires_at>now())")
	if e != nil {
		return e
	}
	defer rows.Close()
	next.canaryCredentials = map[int64][]canaryCredentialRecord{}
	for rows.Next() {
		var record canaryCredentialRecord
		var policy int64
		var hash []byte
		// A NULL expires_at scans to nil and stays the zero time: the
		// credential never expires. The epoch sentinel a coalesce would
		// produce reads as an already-past expiry, silently retiring every
		// no-expiry canary.
		var expires *time.Time
		if e = rows.Scan(&record.id, &policy, &record.placement, &hash, &expires); e != nil {
			return e
		}
		if expires != nil {
			record.expires = *expires
		}
		copy(record.hash[:], hash)
		next.canaryCredentials[policy] = append(next.canaryCredentials[policy], record)
	}
	return rows.Err()
}

// attachScopeCanaries merges every scope member's credentials into the
// compiled binding's hash set, so a canary minted for one policy matches
// exactly the clients that policy's scope selects — internal and external
// placements differ by construction.
func attachScopeCanaries(binding *compiledPolicyBinding, scope *policyScope, canaries map[int64][]canaryCredentialRecord) {
	for _, member := range scope.Members {
		for _, record := range canaries[member.ID] {
			if binding.canaries == nil {
				binding.canaries = map[[32]byte]canaryRef{}
			}
			binding.canaries[record.hash] = canaryRef{id: record.id, placement: record.placement, expires: record.expires}
		}
	}
}

// checkCanaryCredentials is the request-path stage: it extracts the bounded
// candidate strings, hashes each and records one signal per tripped
// credential — a value repeated across locations (a header and a cookie, say)
// trips its credential once per request, matching the client-risk rule of
// one trip per tripped credential. It runs after runProtection, which
// replaces the signal list wholesale, and never answers the request itself —
// a harvested canary is answered with an ordinary response so the attacker
// learns nothing. It reads the body only when the selected policy carries
// canaries at all.
func (f *requestFlow) checkCanaryCredentials() {
	if f.selected == nil || len(f.selected.canaries) == 0 {
		return
	}

	now := time.Now()
	var tripped map[int64]struct{}
	for _, ref := range canaryMatches(f.selected.canaries, f.r) {
		if !ref.expires.IsZero() && !now.Before(ref.expires) {
			continue
		}
		if _, duplicate := tripped[ref.id]; duplicate {
			continue
		}
		if tripped == nil {
			tripped = make(map[int64]struct{}, 1)
		}
		tripped[ref.id] = struct{}{}
		f.signals = append(f.signals, canaryTripPrefix+strconv.FormatInt(ref.id, 10))
	}
}

// canaryMatches hashes every bounded candidate the request carries and
// returns the matched credentials.
func canaryMatches(set map[[32]byte]canaryRef, r *http.Request) []canaryRef {
	var matched []canaryRef
	for _, candidate := range canaryCandidates(r) {
		sum := sha256.Sum256([]byte(candidate))
		if ref, ok := set[sum]; ok {
			matched = append(matched, ref)
		}
	}
	return matched
}

// canaryCandidates extracts the bounded candidate strings a request
// carries: the Authorization credential (bearer token, basic pair or raw
// value), cookie values, header values and — through the shared bounded
// body re-wrap — form and JSON body field values. Values longer than
// canaryValueLimit bytes are skipped: minted values are short, and the
// bound keeps a hostile request from making the hash pass expensive.
func canaryCandidates(r *http.Request) []string {
	candidates := make([]string, 0, 16)
	add := func(value string) {
		if len(value) == 0 || len(value) > canaryValueLimit || len(candidates) >= canaryCandidateCap {
			return
		}
		candidates = append(candidates, value)
	}
	addAuthorizationCandidates(r, add)
	addHeaderCandidates(r, add)
	for _, field := range canaryBodyFieldValues(r) {
		add(field)
	}
	return candidates
}

// addHeaderCandidates contributes every non-Authorization header value and
// each cookie value the request carries, in sorted name order.
func addHeaderCandidates(r *http.Request, add func(string)) {
	names := make([]string, 0, len(r.Header))
	for name := range r.Header {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if name == "Authorization" {
			continue
		}
		if name == "Cookie" {
			for _, value := range readRequestCookies(r) {
				add(value)
			}
			continue
		}
		for _, value := range r.Header.Values(name) {
			add(value)
		}
	}
}

// addAuthorizationCandidates contributes the credential the Authorization
// header carries: the bearer token, the decoded basic pair (plus the wire's
// base64 blob, so a placement that stores the encoded form still matches)
// or the raw header and credential.
func addAuthorizationCandidates(r *http.Request, add func(string)) {
	authorization := r.Header.Get("Authorization")
	if authorization == "" {
		return
	}
	scheme, credential, _ := strings.Cut(authorization, " ")
	switch strings.ToLower(scheme) {
	case "bearer":
		add(credential)
	case "basic":
		if decoded, e := base64.StdEncoding.DecodeString(credential); e == nil {
			add(string(decoded))
		}
		add(credential)
	default:
		add(authorization)
		add(credential)
	}
}

// readRequestCookies returns the cookie values the request carries,
// tolerating unparseable pairs.
func readRequestCookies(r *http.Request) []string {
	var values []string
	for _, piece := range r.Header.Values("Cookie") {
		for _, pair := range strings.Split(piece, ";") {
			if _, value, ok := strings.Cut(pair, "="); ok {
				values = append(values, strings.TrimSpace(value))
			}
		}
	}
	return values
}

// canaryBodyFieldValues reads the bounded body prefix — restoring it for
// every later stage through the shared buffered re-wrap — and returns the
// form and JSON string field values it carries. The content type is checked
// first, so every other body (multipart, uploads, streaming profiles, plain
// text) contributes nothing without a buffered read: canary placement is a
// config file, a trap response or an HTML comment, all text.
func canaryBodyFieldValues(r *http.Request) []string {
	if r.Body == nil || r.Body == http.NoBody || r.ContentLength == 0 {
		return nil
	}
	contentType := requestContentType(r)
	if contentType != "application/x-www-form-urlencoded" && contentType != "application/json" {
		return nil
	}
	original := r.Body
	prefix, e := io.ReadAll(io.LimitReader(original, canaryBodyLimit))
	if e != nil || len(prefix) == 0 {
		r.Body = original
		return nil
	}
	r.Body = &bufferedSignatureBody{prefix: bytes.NewReader(prefix), original: original, release: func() {}}
	if contentType == "application/x-www-form-urlencoded" {
		return formFieldValues(prefix)
	}
	return jsonLeafStrings(prefix)
}

// formFieldValues returns the urlencoded form field values, bounded by the
// field cap with sorted keys so the bound is deterministic.
func formFieldValues(prefix []byte) []string {
	values, e := url.ParseQuery(string(prefix))
	if e != nil {
		return nil
	}
	names := make([]string, 0, len(values))
	for name := range values {
		names = append(names, name)
	}
	sort.Strings(names)
	fields := make([]string, 0, len(names))
	for _, name := range names {
		for _, value := range values[name] {
			if len(fields) >= canaryBodyFieldCap {
				return fields
			}
			fields = append(fields, value)
		}
	}
	return fields
}

// jsonLeafStrings walks the parsed JSON document and returns every string
// leaf, bounded by a field count and depth cap.
func jsonLeafStrings(prefix []byte) []string {
	var document any
	if e := json.Unmarshal(prefix, &document); e != nil {
		return nil
	}
	fields := make([]string, 0, 8)
	var walk func(node any, depth int)
	walk = func(node any, depth int) {
		if depth > canaryJSONDepth || len(fields) >= canaryBodyFieldCap {
			return
		}
		switch value := node.(type) {
		case string:
			fields = append(fields, value)
		case []any:
			for _, item := range value {
				walk(item, depth+1)
			}
		case map[string]any:
			keys := make([]string, 0, len(value))
			for key := range value {
				keys = append(keys, key)
			}
			sort.Strings(keys)
			for _, key := range keys {
				walk(value[key], depth+1)
			}
		}
	}
	walk(document, 0)
	return fields
}

// mintCanaryValue generates one credential of the requested kind and
// returns the canonical value to place in decoy content together with its
// hash. The canonical value is what a harvested secret round-trips as: the
// raw api key, the bearer token, or the basic-auth user:password pair.
func mintCanaryValue(kind string) (value string, hash [32]byte, e error) {
	random := func(n int) string {
		buf := make([]byte, n)
		if _, e = rand.Read(buf); e != nil {
			return ""
		}
		return base64.RawURLEncoding.EncodeToString(buf)
	}
	switch kind {
	case canaryKindAPIKey:
		value = "ak_live_" + random(32)
	case canaryKindBearer:
		value = random(32)
	case canaryKindBasic:
		value = "svc_" + random(6) + ":" + random(32)
	default:
		return "", hash, invalid("canary kind must be api_key, bearer or basic")
	}
	if e != nil {
		return "", hash, errors.New("canary value generation failed")
	}
	return value, sha256.Sum256([]byte(value)), nil
}

func init() {
	registerSnapshotSection(60, "canary credentials", appSnapshotSection(loadCanaryCredentials))
}
