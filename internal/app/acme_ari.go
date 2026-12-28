package app

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// ACME Renewal Information (ARI, RFC 9773) lets the certificate authority
// suggest when a certificate should be renewed. Aegis polls each ACME
// certificate's renewalInfo resource at the interval the CA asks for, stores
// a time chosen inside the suggested window, and renews at the earliest of
// that time and the configured default or manual window. Any missing,
// unreachable or invalid answer clears the suggestion, so the existing
// renewal timing applies and ARI can never delay a renewal.
const (
	ariDefaultInterval = 6 * time.Hour
	ariMissingInterval = 24 * time.Hour
	ariMinInterval     = time.Minute
	ariMaxInterval     = 24 * time.Hour
	ariRequestTimeout  = 15 * time.Second
	ariClaimLease      = 5 * time.Minute
	ariBatchLimit      = 8
	ariBodyLimit       = 1 << 20
	ariFailureRounds   = 6
)

// errNoARI marks a directory that does not advertise renewal information.
var errNoARI = errors.New("CA does not advertise renewal information")

// acmeDirectoryLinks holds the directory fields Aegis reads itself: the ACME
// client library covers order discovery, while the ARI prefix is not exposed.
type acmeDirectoryLinks struct {
	RenewalInfo string `json:"renewalInfo"`
}

type ariSuggestedWindow struct {
	Start string `json:"start"`
	End   string `json:"end"`
}

type ariInfo struct {
	SuggestedWindow ariSuggestedWindow `json:"suggestedWindow"`
}

// ariOutcome is one successful renewal-information answer.
type ariOutcome struct {
	windowStart time.Time
	windowEnd   time.Time
	suggestedAt time.Time
	nextCheck   time.Duration
}

// ariFailure classifies a renewal-information failure so the caller can pick
// the retry interval: temporary errors back off, other answers wait the
// protocol's default interval, and a CA without ARI is only rechecked daily.
type ariFailure struct {
	cause     error
	temporary bool
	noARI     bool
}

func (e ariFailure) Error() string { return e.cause.Error() }
func (e ariFailure) Unwrap() error { return e.cause }

func temporaryARIFailure(cause error) error { return ariFailure{cause: cause, temporary: true} }
func permanentARIFailure(cause error) error { return ariFailure{cause: cause} }
func noARIFailure() error                   { return ariFailure{cause: errNoARI, noARI: true} }

type ariHTTPResponse struct {
	status int
	header http.Header
	body   []byte
}

// pollARI asks the CA for renewal information for certificates whose next
// check is due. A short claim on ari_next_check_at keeps replicas from asking
// twice for the same certificate.
func (a *App) pollARI(ctx context.Context) {
	ids, err := a.ariCheckCandidates(ctx)
	if err != nil {
		slog.Warn("ACME renewal information query failed", "error", err)
		return
	}
	for _, id := range ids {
		if ctx.Err() != nil {
			return
		}
		if err := a.pollARIFor(ctx, id); err != nil {
			slog.Warn("ACME renewal information update failed", "certificate_id", id, "error", err)
		}
	}
}

func (a *App) ariCheckCandidates(ctx context.Context) ([]int64, error) {
	rows, err := a.db.Query(ctx, "SELECT id FROM certificates WHERE origin='acme' AND chain_pem<>'' AND not_after>now() AND (ari_next_check_at IS NULL OR ari_next_check_at<=now()) ORDER BY ari_next_check_at NULLS FIRST LIMIT $1", ariBatchLimit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

func (a *App) pollARIFor(ctx context.Context, id int64) error {
	claimed, err := a.claimARICheck(ctx, id)
	if err != nil || !claimed {
		return err
	}
	var directory, chain string
	var failures int
	if err := a.db.QueryRow(ctx, "SELECT a.directory,c.chain_pem,c.ari_failures FROM certificates c JOIN acme_accounts a ON a.id=c.account_id WHERE c.id=$1", id).Scan(&directory, &chain, &failures); err != nil {
		return err
	}
	leaf, err := pemLeaf(chain)
	if err != nil {
		return a.recordARIFailure(ctx, id, failures+1, permanentARIFailure(err))
	}
	callCtx, cancel := context.WithTimeout(ctx, ariRequestTimeout)
	outcome, fetchErr := fetchARIRenewalInfo(callCtx, acmeHTTPClient(), directory, leaf)
	cancel()
	if fetchErr != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		slog.Debug("ACME renewal information unavailable; the configured renewal window applies", "certificate_id", id, "error", fetchErr)
		return a.recordARIFailure(ctx, id, failures+1, fetchErr)
	}
	return a.recordARISuccess(ctx, id, outcome)
}

func (a *App) claimARICheck(ctx context.Context, id int64) (bool, error) {
	tag, err := a.db.Exec(ctx, "UPDATE certificates SET ari_next_check_at=now()+make_interval(secs=>$2) WHERE id=$1 AND (ari_next_check_at IS NULL OR ari_next_check_at<=now())", id, ariClaimLease.Seconds())
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

func (a *App) recordARISuccess(ctx context.Context, id int64, out ariOutcome) error {
	_, err := a.db.Exec(ctx, "UPDATE certificates SET ari_window_start=$2,ari_window_end=$3,ari_suggested_at=$4,ari_checked_at=now(),ari_failures=0,ari_next_check_at=now()+make_interval(secs=>$5) WHERE id=$1", id, out.windowStart, out.windowEnd, out.suggestedAt, out.nextCheck.Seconds())
	return err
}

func (a *App) recordARIFailure(ctx context.Context, id int64, attempt int, failure error) error {
	delay := ariFailureDelay(attempt, failure)
	_, err := a.db.Exec(ctx, "UPDATE certificates SET ari_window_start=NULL,ari_window_end=NULL,ari_suggested_at=NULL,ari_checked_at=now(),ari_failures=$2,ari_next_check_at=now()+make_interval(secs=>$3) WHERE id=$1", id, attempt, delay.Seconds())
	return err
}

func ariFailureDelay(attempt int, err error) time.Duration {
	if errors.Is(err, errNoARI) {
		return ariMissingInterval
	}
	var failure ariFailure
	if !errors.As(err, &failure) || !failure.temporary || attempt >= ariFailureRounds {
		return ariDefaultInterval
	}
	delay := ariMinInterval << max(attempt-1, 0)
	if delay > ariDefaultInterval {
		return ariDefaultInterval
	}
	return delay
}

// fetchARIRenewalInfo reads the CA directory and the certificate's
// renewalInfo resource. The request is unauthenticated (RFC 9773 4.1).
func fetchARIRenewalInfo(ctx context.Context, client *http.Client, directoryURL string, leaf *x509.Certificate) (ariOutcome, error) {
	var out ariOutcome
	links, err := fetchACMEDirectoryLinks(ctx, client, directoryURL)
	if err != nil {
		return out, err
	}
	if links.RenewalInfo == "" {
		return out, noARIFailure()
	}
	certID, err := ariCertID(leaf)
	if err != nil {
		return out, permanentARIFailure(err)
	}
	target := strings.TrimRight(links.RenewalInfo, "/") + "/" + certID
	res, err := ariGet(ctx, client, target)
	if err != nil {
		return out, err
	}
	if res.status != http.StatusOK {
		return out, ariStatusFailure("renewal information", res.status)
	}
	interval, err := ariRetryAfter(res.header.Get("Retry-After"))
	if err != nil {
		return out, permanentARIFailure(err)
	}
	if err := fillARIOutcome(&out, res.body, interval, time.Now()); err != nil {
		return out, err
	}
	return out, nil
}

// fetchACMEDirectoryLinks reads the directory fields Aegis needs beyond the
// ACME client library.
func fetchACMEDirectoryLinks(ctx context.Context, client *http.Client, directoryURL string) (acmeDirectoryLinks, error) {
	var links acmeDirectoryLinks
	res, err := ariGet(ctx, client, directoryURL)
	if err != nil {
		return links, err
	}
	if res.status != http.StatusOK {
		return links, ariStatusFailure("ACME directory", res.status)
	}
	if err := json.Unmarshal(res.body, &links); err != nil {
		return links, permanentARIFailure(fmt.Errorf("decode ACME directory: %w", err))
	}
	return links, nil
}

func ariGet(ctx context.Context, client *http.Client, target string) (ariHTTPResponse, error) {
	var res ariHTTPResponse
	parsed, err := url.Parse(target)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil {
		return res, permanentARIFailure(errors.New("ACME URL must be an HTTPS URL"))
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return res, permanentARIFailure(err)
	}
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return res, temporaryARIFailure(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, ariBodyLimit+1))
	if err != nil {
		return res, temporaryARIFailure(err)
	}
	if len(body) > ariBodyLimit {
		return res, permanentARIFailure(errors.New("ACME response is too large"))
	}
	res.status, res.header, res.body = resp.StatusCode, resp.Header, body
	return res, nil
}

func ariStatusFailure(stage string, status int) error {
	cause := fmt.Errorf("%s answered HTTP %d", stage, status)
	if status >= http.StatusInternalServerError || status == http.StatusTooManyRequests {
		return temporaryARIFailure(cause)
	}
	return permanentARIFailure(cause)
}

func ariRetryAfter(value string) (time.Duration, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return ariDefaultInterval, nil
	}
	seconds, convErr := strconv.Atoi(value)
	var interval time.Duration
	if convErr == nil {
		interval = time.Duration(seconds) * time.Second
	} else {
		when, parseErr := http.ParseTime(value)
		if parseErr != nil {
			return 0, fmt.Errorf("invalid Retry-After %q", value)
		}
		interval = time.Until(when)
	}
	if interval < ariMinInterval {
		return ariMinInterval, nil
	}
	if interval > ariMaxInterval {
		return ariMaxInterval, nil
	}
	return interval, nil
}

func fillARIOutcome(out *ariOutcome, body []byte, interval time.Duration, now time.Time) error {
	var info ariInfo
	if err := json.Unmarshal(body, &info); err != nil {
		return permanentARIFailure(fmt.Errorf("decode renewal information: %w", err))
	}
	start, err := time.Parse(time.RFC3339, info.SuggestedWindow.Start)
	if err != nil {
		return permanentARIFailure(errors.New("renewal information has an invalid suggested window"))
	}
	end, err := time.Parse(time.RFC3339, info.SuggestedWindow.End)
	if err != nil || !end.After(start) {
		return permanentARIFailure(errors.New("renewal information has an invalid suggested window"))
	}
	out.windowStart, out.windowEnd = start.UTC(), end.UTC()
	out.suggestedAt = ariRenewalTime(now, start, end)
	out.nextCheck = interval
	return nil
}

// ariRenewalTime picks a uniform random instant inside the suggested window,
// renewing immediately when that instant has already passed (RFC 9773 4.2).
func ariRenewalTime(now, start, end time.Time) time.Time {
	now = now.UTC()
	if !end.After(start) {
		return now
	}
	span := end.Unix() - start.Unix()
	if span <= 0 {
		if start.After(now) {
			return start.UTC()
		}
		return now
	}
	offset, err := rand.Int(rand.Reader, big.NewInt(span))
	if err != nil {
		return now
	}
	chosen := start.UTC().Add(time.Duration(offset.Int64()) * time.Second)
	if !chosen.After(now) {
		return now
	}
	return chosen
}

// predecessorCertID returns the ARI certificate identifier of the chain
// currently stored for a certificate, or an empty string when the certificate
// has no predecessor or the chain cannot be parsed.
func predecessorCertID(chain string) string {
	if chain == "" {
		return ""
	}
	leaf, err := pemLeaf(chain)
	if err != nil {
		return ""
	}
	id, err := ariCertID(leaf)
	if err != nil {
		return ""
	}
	return id
}

// ariCertID builds the RFC 9773 certificate identifier from the authority key
// identifier and the DER-encoded serial number, both base64url without padding.
func ariCertID(leaf *x509.Certificate) (string, error) {
	if leaf == nil || len(leaf.AuthorityKeyId) == 0 || leaf.SerialNumber == nil || leaf.SerialNumber.Sign() <= 0 {
		return "", errors.New("certificate lacks an authority key identifier or serial number")
	}
	der, err := asn1.Marshal(leaf.SerialNumber)
	if err != nil {
		return "", fmt.Errorf("encode certificate serial number: %w", err)
	}
	value, err := asn1IntegerValue(der)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(leaf.AuthorityKeyId) + "." + base64.RawURLEncoding.EncodeToString(value), nil
}

func asn1IntegerValue(der []byte) ([]byte, error) {
	if len(der) < 3 || der[0] != 0x02 {
		return nil, errors.New("invalid encoded certificate serial number")
	}
	length := int(der[1])
	offset := 2
	if length&0x80 != 0 {
		width := length & 0x7f
		if width == 0 || width > 4 || 2+width >= len(der) {
			return nil, errors.New("invalid encoded certificate serial number")
		}
		length = 0
		for i := range width {
			length = length<<8 | int(der[2+i])
		}
		offset = 2 + width
	}
	if length <= 0 || offset+length > len(der) {
		return nil, errors.New("invalid encoded certificate serial number")
	}
	return der[offset : offset+length], nil
}
