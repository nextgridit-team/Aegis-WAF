package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	cloudflareEdgeAPIBase     = "https://api.cloudflare.com/client/v4"
	cloudflareEdgeMaxBody     = 2 << 20
	cloudflareEdgeTimeout     = 15 * time.Second
	cloudflareEdgeHTTPTimeout = 10 * time.Second
	cloudflareZonesPerPage    = 50
	cloudflareZonePages       = 10
)

var (
	errCloudflareDenied       = errors.New("cloudflare permission denied")
	errCloudflareInvalidToken = errors.New("cloudflare token invalid")
	errCloudflareRedirect     = errors.New("cloudflare api redirect refused")
)

// cloudflareZone is the subset of a Cloudflare zone the connection needs.
type cloudflareZone struct {
	ID          string
	Name        string
	Status      string
	AccountID   string
	AccountName string
}

// cloudflareTokenInfo is the verified state of an API token.
type cloudflareTokenInfo struct {
	Status    string
	ExpiresOn *time.Time
}

// cloudflareDNSRecord is the subset of a DNS record used to decide whether a
// hostname is proxied by Cloudflare.
type cloudflareDNSRecord struct {
	Proxied bool
}

// cloudflareAPI is the read-only Cloudflare surface a connection check uses.
type cloudflareAPI interface {
	verifyUserToken(ctx context.Context, token string) (cloudflareTokenInfo, error)
	verifyAccountToken(ctx context.Context, token, accountID string) (cloudflareTokenInfo, error)
	listZones(ctx context.Context, token string) ([]cloudflareZone, bool, error)
	probeAccountLists(ctx context.Context, token, accountID string) error
	probeZoneWAF(ctx context.Context, token, zoneID string) error
	probeZoneDNS(ctx context.Context, token, zoneID string) error
	dnsRecords(ctx context.Context, token, zoneID, hostname string) ([]cloudflareDNSRecord, error)
}

type cloudflareAPIClient struct {
	base   string
	client *http.Client
}

type cloudflareEnvelope struct {
	Success bool            `json:"success"`
	Result  json.RawMessage `json:"result"`
	Errors  []struct {
		Code int `json:"code"`
	} `json:"errors"`
	ResultInfo struct {
		Page       int `json:"page"`
		TotalPages int `json:"total_pages"`
	} `json:"result_info"`
}

func newCloudflareAPIClient(base string, transport http.RoundTripper) *cloudflareAPIClient {
	if base == "" {
		base = cloudflareEdgeAPIBase
	}
	if transport == nil {
		transport = http.DefaultTransport
	}
	client := &http.Client{
		Timeout:   cloudflareEdgeHTTPTimeout,
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return errCloudflareRedirect
		},
	}
	return &cloudflareAPIClient{base: strings.TrimRight(base, "/"), client: client}
}

// get performs one bounded GET against the Cloudflare API. Transport failures,
// rate limiting and server errors become 502 responses; authentication and
// authorization outcomes are returned to the caller with their status.
func (c *cloudflareAPIClient) get(ctx context.Context, token, path string) (int, cloudflareEnvelope, error) {
	var envelope cloudflareEnvelope
	req, e := http.NewRequestWithContext(ctx, http.MethodGet, c.base+path, nil)
	if e != nil {
		return 0, envelope, apiError{502, "Cloudflare request could not be built"}
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")
	response, e := c.client.Do(req)
	if e != nil {
		return 0, envelope, cloudflareTransportFailure(ctx, e)
	}
	defer response.Body.Close()
	body, e := readCloudflareBody(response)
	if e != nil {
		return 0, envelope, e
	}
	status := response.StatusCode
	if e = cloudflareStatusFailure(status); e != nil {
		return status, envelope, e
	}
	if status >= 200 && status < 300 {
		if e = decodeCloudflareSuccess(body, &envelope); e != nil {
			return status, envelope, e
		}
		return status, envelope, nil
	}
	// Authentication, authorization and not-found responses are still useful
	// answers; decode the envelope when it is valid JSON and keep the status.
	if e = json.Unmarshal(body, &envelope); e != nil {
		envelope = cloudflareEnvelope{}
	}
	return status, envelope, nil
}

func cloudflareTransportFailure(ctx context.Context, e error) error {
	if errors.Is(e, errCloudflareRedirect) {
		return apiError{502, "Cloudflare API redirect was refused"}
	}
	if ctx.Err() != nil {
		return apiError{502, "Cloudflare API did not answer within 15 seconds; try again later"}
	}
	return apiError{502, "Could not reach the Cloudflare API; check outbound HTTPS connectivity and try again"}
}

func readCloudflareBody(response *http.Response) ([]byte, error) {
	body, e := io.ReadAll(io.LimitReader(response.Body, cloudflareEdgeMaxBody+1))
	if e != nil {
		return nil, apiError{502, "Cloudflare returned an unreadable response"}
	}
	if len(body) > cloudflareEdgeMaxBody {
		return nil, apiError{502, "Cloudflare returned a response larger than 2 MiB"}
	}
	return body, nil
}

func cloudflareStatusFailure(status int) error {
	switch {
	case status == http.StatusTooManyRequests:
		return apiError{502, "Cloudflare rate-limited the token test; try again later"}
	case status >= 500:
		return apiError{502, "Cloudflare API is unavailable right now; try again later"}
	case status >= 200 && status < 300:
		return nil
	case status == http.StatusUnauthorized || status == http.StatusForbidden || status == http.StatusNotFound:
		return nil
	default:
		return apiError{502, fmt.Sprintf("Cloudflare returned an unexpected response (HTTP %d)", status)}
	}
}

func decodeCloudflareSuccess(body []byte, envelope *cloudflareEnvelope) error {
	if e := json.Unmarshal(body, envelope); e != nil {
		return apiError{502, "Cloudflare returned an unreadable response"}
	}
	if !envelope.Success {
		return apiError{502, "Cloudflare rejected the request"}
	}
	return nil
}

func (c *cloudflareAPIClient) verifyAt(ctx context.Context, token, path string) (cloudflareTokenInfo, error) {
	var info cloudflareTokenInfo
	status, envelope, e := c.get(ctx, token, path)
	if e != nil {
		return info, e
	}
	if status == http.StatusUnauthorized || status == http.StatusForbidden {
		info.Status = "invalid"
		return info, nil
	}
	var result struct {
		Status    string     `json:"status"`
		ExpiresOn *time.Time `json:"expires_on"`
	}
	if e = json.Unmarshal(envelope.Result, &result); e != nil {
		return info, apiError{502, "Cloudflare returned an unreadable token verification response"}
	}
	switch result.Status {
	case "active", "expired", "disabled":
		info.Status = result.Status
	default:
		info.Status = "invalid"
	}
	info.ExpiresOn = result.ExpiresOn
	return info, nil
}

func (c *cloudflareAPIClient) verifyUserToken(ctx context.Context, token string) (cloudflareTokenInfo, error) {
	return c.verifyAt(ctx, token, "/user/tokens/verify")
}

func (c *cloudflareAPIClient) verifyAccountToken(ctx context.Context, token, accountID string) (cloudflareTokenInfo, error) {
	if !cloudflareEdgeIDPattern.MatchString(accountID) {
		return cloudflareTokenInfo{}, apiError{502, "Cloudflare returned an invalid account identifier"}
	}
	return c.verifyAt(ctx, token, "/accounts/"+url.PathEscape(accountID)+"/tokens/verify")
}

func cloudflareTokenDenied(status int, envelope cloudflareEnvelope) error {
	if status == http.StatusUnauthorized {
		return errCloudflareInvalidToken
	}
	for _, item := range envelope.Errors {
		if item.Code == 1000 || item.Code == 10000 {
			return errCloudflareInvalidToken
		}
	}
	return errCloudflareDenied
}

func decodeCloudflareZones(raw json.RawMessage) ([]cloudflareZone, error) {
	var batch []struct {
		ID      string `json:"id"`
		Name    string `json:"name"`
		Status  string `json:"status"`
		Account struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		} `json:"account"`
	}
	if e := json.Unmarshal(raw, &batch); e != nil {
		return nil, apiError{502, "Cloudflare returned an unreadable zone list"}
	}
	zones := make([]cloudflareZone, 0, len(batch))
	for _, item := range batch {
		if !cloudflareEdgeIDPattern.MatchString(item.ID) || !cloudflareEdgeIDPattern.MatchString(item.Account.ID) || item.Name == "" {
			return nil, apiError{502, "Cloudflare returned an invalid zone"}
		}
		zones = append(zones, cloudflareZone{
			ID:          item.ID,
			Name:        strings.ToLower(strings.TrimSuffix(item.Name, ".")),
			Status:      item.Status,
			AccountID:   item.Account.ID,
			AccountName: item.Account.Name,
		})
	}
	return zones, nil
}

func (c *cloudflareAPIClient) listZones(ctx context.Context, token string) ([]cloudflareZone, bool, error) {
	zones := []cloudflareZone{}
	for page := 1; page <= cloudflareZonePages; page++ {
		path := fmt.Sprintf("/zones?per_page=%d&page=%d", cloudflareZonesPerPage, page)
		status, envelope, e := c.get(ctx, token, path)
		if e != nil {
			return nil, false, e
		}
		if status == http.StatusUnauthorized || status == http.StatusForbidden {
			return nil, false, cloudflareTokenDenied(status, envelope)
		}
		batch, e := decodeCloudflareZones(envelope.Result)
		if e != nil {
			return nil, false, e
		}
		zones = append(zones, batch...)
		if page >= envelope.ResultInfo.TotalPages || len(batch) == 0 {
			return zones, false, nil
		}
	}
	return zones, true, nil
}

func (c *cloudflareAPIClient) probeAccountLists(ctx context.Context, token, accountID string) error {
	if !cloudflareEdgeIDPattern.MatchString(accountID) {
		return apiError{502, "Cloudflare returned an invalid account identifier"}
	}
	status, _, e := c.get(ctx, token, "/accounts/"+url.PathEscape(accountID)+"/rules/lists?per_page=1")
	if e != nil {
		return e
	}
	if status == http.StatusUnauthorized || status == http.StatusForbidden {
		return errCloudflareDenied
	}
	return nil
}

func (c *cloudflareAPIClient) probeZoneWAF(ctx context.Context, token, zoneID string) error {
	if !cloudflareEdgeIDPattern.MatchString(zoneID) {
		return apiError{502, "Cloudflare returned an invalid zone identifier"}
	}
	status, _, e := c.get(ctx, token, "/zones/"+url.PathEscape(zoneID)+"/rulesets/phases/http_request_firewall_custom/entrypoint")
	if e != nil {
		return e
	}
	if status == http.StatusUnauthorized || status == http.StatusForbidden {
		return errCloudflareDenied
	}
	return nil
}

func (c *cloudflareAPIClient) probeZoneDNS(ctx context.Context, token, zoneID string) error {
	if !cloudflareEdgeIDPattern.MatchString(zoneID) {
		return apiError{502, "Cloudflare returned an invalid zone identifier"}
	}
	status, _, e := c.get(ctx, token, "/zones/"+url.PathEscape(zoneID)+"/dns_records?per_page=1")
	if e != nil {
		return e
	}
	if status == http.StatusUnauthorized || status == http.StatusForbidden {
		return errCloudflareDenied
	}
	return nil
}

func (c *cloudflareAPIClient) dnsRecords(ctx context.Context, token, zoneID, hostname string) ([]cloudflareDNSRecord, error) {
	if !cloudflareEdgeIDPattern.MatchString(zoneID) {
		return nil, apiError{502, "Cloudflare returned an invalid zone identifier"}
	}
	query := url.Values{}
	query.Set("per_page", "100")
	if hostname != "" {
		query.Set("name", hostname)
	}
	status, envelope, e := c.get(ctx, token, "/zones/"+url.PathEscape(zoneID)+"/dns_records?"+query.Encode())
	if e != nil {
		return nil, e
	}
	if status == http.StatusUnauthorized || status == http.StatusForbidden {
		return nil, errCloudflareDenied
	}
	var records []struct {
		Proxied bool `json:"proxied"`
	}
	if e = json.Unmarshal(envelope.Result, &records); e != nil {
		return nil, apiError{502, "Cloudflare returned an unreadable DNS record list"}
	}
	if len(records) > 100 {
		return nil, apiError{502, "Cloudflare returned too many DNS records"}
	}
	out := make([]cloudflareDNSRecord, 0, len(records))
	for _, record := range records {
		out = append(out, cloudflareDNSRecord{Proxied: record.Proxied})
	}
	return out, nil
}
