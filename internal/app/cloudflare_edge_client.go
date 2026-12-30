package app

import (
	"bytes"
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
	cloudflareListBatch       = 500
	cloudflareListItemPages   = 25
	cloudflareBulkPollLimit   = 40
	cloudflareBulkPollDelay   = 200 * time.Millisecond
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
	probeZoneSettings(ctx context.Context, token, zoneID string) error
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
		Cursors    struct {
			After string `json:"after"`
		} `json:"cursors"`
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
	return c.request(ctx, token, http.MethodGet, path, nil)
}

func (c *cloudflareAPIClient) request(ctx context.Context, token, method, path string, payload any) (int, cloudflareEnvelope, error) {
	var envelope cloudflareEnvelope
	var body io.Reader
	if payload != nil {
		raw, e := json.Marshal(payload)
		if e != nil {
			return 0, envelope, apiError{502, "Cloudflare request could not be built"}
		}
		body = bytes.NewReader(raw)
	}
	req, e := http.NewRequestWithContext(ctx, method, c.base+path, body)
	if e != nil {
		return 0, envelope, apiError{502, "Cloudflare request could not be built"}
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	response, e := c.client.Do(req)
	if e != nil {
		return 0, envelope, cloudflareTransportFailure(ctx, e)
	}
	defer response.Body.Close()
	raw, e := readCloudflareBody(response)
	if e != nil {
		return 0, envelope, e
	}
	status := response.StatusCode
	envelope, e = cloudflareDecodeResponse(status, raw)
	return status, envelope, e
}

// cloudflareDecodeResponse turns one API reply into an envelope. Transport and
// server failures become 502 responses; authentication, authorization and
// not-found replies stay readable answers with their status.
func cloudflareDecodeResponse(status int, raw []byte) (cloudflareEnvelope, error) {
	var envelope cloudflareEnvelope
	if e := cloudflareStatusFailure(status); e != nil {
		return envelope, e
	}
	if status >= 200 && status < 300 {
		if e := decodeCloudflareSuccess(raw, &envelope); e != nil {
			return envelope, e
		}
		return envelope, nil
	}
	if e := json.Unmarshal(raw, &envelope); e != nil {
		envelope = cloudflareEnvelope{}
	}
	return envelope, nil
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

// cloudflareIPList is the subset of an account filter list that identifies
// Aegis's own list and the owner's other lists.
type cloudflareIPList struct {
	ID          string
	Name        string
	Description string
	Kind        string
	NumItems    int
}

type cloudflareListItem struct {
	ID string
	IP string
}

type cloudflareZoneRule struct {
	ID          string
	Ref         string
	Description string
	Expression  string
	Action      string
	Enabled     bool
}

type cloudflareRuleSpec struct {
	Ref         string `json:"ref"`
	Description string `json:"description"`
	Expression  string `json:"expression"`
	Action      string `json:"action"`
	Enabled     bool   `json:"enabled"`
}

type cloudflareListCreate struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Kind        string `json:"kind"`
}

type cloudflareListAdd struct {
	ListID  string
	Entries []string
}

type cloudflareListDelete struct {
	ListID string
	IDs    []string
}

type cloudflareZoneRuleRef struct {
	ZoneID    string
	RulesetID string
	RuleID    string
}

func cloudflareCheckID(id, kind string) error {
	if !cloudflareEdgeIDPattern.MatchString(id) {
		return apiError{502, "Cloudflare returned an invalid " + kind + " identifier"}
	}
	return nil
}

func cloudflareWriteFailure(status int) error {
	switch {
	case status == http.StatusUnauthorized:
		return errCloudflareInvalidToken
	case status == http.StatusForbidden:
		return errCloudflareDenied
	case status >= 200 && status < 300:
		return nil
	default:
		return apiError{502, fmt.Sprintf("Cloudflare rejected the request (HTTP %d)", status)}
	}
}

func decodeCloudflareLists(raw json.RawMessage) ([]cloudflareIPList, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return []cloudflareIPList{}, nil
	}
	var batch []struct {
		ID          string `json:"id"`
		Name        string `json:"name"`
		Description string `json:"description"`
		Kind        string `json:"kind"`
		NumItems    int    `json:"num_items"`
	}
	if e := json.Unmarshal(raw, &batch); e != nil {
		return nil, apiError{502, "Cloudflare returned an unreadable list collection"}
	}
	out := make([]cloudflareIPList, 0, len(batch))
	for _, item := range batch {
		if e := cloudflareCheckID(item.ID, "list"); e != nil {
			return nil, e
		}
		out = append(out, cloudflareIPList{ID: item.ID, Name: item.Name, Description: item.Description, Kind: item.Kind, NumItems: item.NumItems})
	}
	return out, nil
}

func (c *cloudflareAPIClient) accountLists(ctx context.Context, token, accountID string) ([]cloudflareIPList, error) {
	if e := cloudflareCheckID(accountID, "account"); e != nil {
		return nil, e
	}
	out := []cloudflareIPList{}
	for page := 1; page <= 10; page++ {
		batch, last, e := c.accountListsPage(ctx, token, accountID, page)
		if e != nil {
			return nil, e
		}
		out = append(out, batch...)
		if last || len(batch) == 0 {
			return out, nil
		}
	}
	return nil, apiError{502, "Cloudflare returned too many lists"}
}

func (c *cloudflareAPIClient) accountListsPage(ctx context.Context, token, accountID string, page int) ([]cloudflareIPList, bool, error) {
	path := fmt.Sprintf("/accounts/%s/rules/lists?per_page=100&page=%d", url.PathEscape(accountID), page)
	status, env, e := c.get(ctx, token, path)
	if e != nil {
		return nil, false, e
	}
	if e = cloudflareGetFailure(status); e != nil {
		return nil, false, e
	}
	batch, e := decodeCloudflareLists(env.Result)
	if e != nil {
		return nil, false, e
	}
	return batch, page >= env.ResultInfo.TotalPages, nil
}

func cloudflareGetFailure(status int) error {
	if status == http.StatusUnauthorized || status == http.StatusForbidden {
		return cloudflareWriteFailure(status)
	}
	if status < 200 || status >= 300 {
		return apiError{502, fmt.Sprintf("Cloudflare rejected the request (HTTP %d)", status)}
	}
	return nil
}

func (c *cloudflareAPIClient) createIPList(ctx context.Context, token, accountID string, spec cloudflareListCreate) (string, error) {
	if e := cloudflareCheckID(accountID, "account"); e != nil {
		return "", e
	}
	status, env, e := c.request(ctx, token, http.MethodPost, "/accounts/"+url.PathEscape(accountID)+"/rules/lists", spec)
	if e != nil {
		return "", e
	}
	if e = cloudflareWriteFailure(status); e != nil {
		return "", e
	}
	var result struct {
		ID string `json:"id"`
	}
	if e = json.Unmarshal(env.Result, &result); e != nil {
		return "", apiError{502, "Cloudflare returned an unreadable list response"}
	}
	if e = cloudflareCheckID(result.ID, "list"); e != nil {
		return "", e
	}
	return result.ID, nil
}

func (c *cloudflareAPIClient) deleteIPList(ctx context.Context, token, accountID, listID string) error {
	if e := cloudflareCheckID(accountID, "account"); e != nil {
		return e
	}
	if e := cloudflareCheckID(listID, "list"); e != nil {
		return e
	}
	status, _, e := c.request(ctx, token, http.MethodDelete, "/accounts/"+url.PathEscape(accountID)+"/rules/lists/"+url.PathEscape(listID), nil)
	if e != nil {
		return e
	}
	if status == http.StatusNotFound {
		return nil
	}
	return cloudflareWriteFailure(status)
}

func decodeCloudflareListItems(raw json.RawMessage) ([]cloudflareListItem, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return nil, nil
	}
	var batch []struct {
		ID string `json:"id"`
		IP string `json:"ip"`
	}
	if e := json.Unmarshal(raw, &batch); e != nil {
		return nil, apiError{502, "Cloudflare returned an unreadable list item collection"}
	}
	out := make([]cloudflareListItem, 0, len(batch))
	for _, item := range batch {
		if e := cloudflareCheckID(item.ID, "list item"); e != nil {
			return nil, e
		}
		key, e := cloudflareEntryKey(item.IP)
		if e != nil {
			return nil, apiError{502, "Cloudflare returned an invalid list item"}
		}
		out = append(out, cloudflareListItem{ID: item.ID, IP: key})
	}
	return out, nil
}

func (c *cloudflareAPIClient) listIPListItems(ctx context.Context, token, accountID, listID string) ([]cloudflareListItem, error) {
	if e := cloudflareCheckID(accountID, "account"); e != nil {
		return nil, e
	}
	if e := cloudflareCheckID(listID, "list"); e != nil {
		return nil, e
	}
	out := []cloudflareListItem{}
	cursor := ""
	for page := 0; page < cloudflareListItemPages; page++ {
		batch, next, e := c.listIPListItemsPage(ctx, token, accountID, listID, cursor)
		if e != nil {
			return nil, e
		}
		out = append(out, batch...)
		if len(out) > cloudflareMaxEntries*2 {
			return nil, apiError{502, "Cloudflare returned too many list items"}
		}
		cursor = next
		if cursor == "" || len(batch) == 0 {
			return out, nil
		}
	}
	return nil, apiError{502, "Cloudflare returned too many list items"}
}

func (c *cloudflareAPIClient) listIPListItemsPage(ctx context.Context, token, accountID, listID, cursor string) ([]cloudflareListItem, string, error) {
	query := url.Values{}
	query.Set("per_page", "500")
	if cursor != "" {
		query.Set("cursor", cursor)
	}
	path := "/accounts/" + url.PathEscape(accountID) + "/rules/lists/" + url.PathEscape(listID) + "/items?" + query.Encode()
	status, env, e := c.get(ctx, token, path)
	if e != nil {
		return nil, "", e
	}
	if e = cloudflareGetFailure(status); e != nil {
		return nil, "", e
	}
	batch, e := decodeCloudflareListItems(env.Result)
	if e != nil {
		return nil, "", e
	}
	return batch, env.ResultInfo.Cursors.After, nil
}

func cloudflareBulkOperationID(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var object struct {
		OperationID string `json:"operation_id"`
	}
	if json.Unmarshal(raw, &object) == nil && object.OperationID != "" {
		return object.OperationID
	}
	var list []struct {
		OperationID string `json:"operation_id"`
	}
	if json.Unmarshal(raw, &list) == nil && len(list) > 0 {
		return list[0].OperationID
	}
	return ""
}

func (c *cloudflareAPIClient) waitBulkOperation(ctx context.Context, token, accountID, operationID string) error {
	if e := cloudflareCheckID(accountID, "account"); e != nil {
		return e
	}
	if e := cloudflareCheckID(operationID, "list operation"); e != nil {
		return e
	}
	path := "/accounts/" + url.PathEscape(accountID) + "/rules/lists/bulk_operations/" + url.PathEscape(operationID)
	for poll := 0; poll < cloudflareBulkPollLimit; poll++ {
		done, e := c.bulkOperationDone(ctx, token, path)
		if e != nil {
			return e
		}
		if done {
			return nil
		}
		if e = waitCloudflareBulkPoll(ctx); e != nil {
			return e
		}
	}
	return apiError{502, "Cloudflare did not finish the bulk list change within the time limit"}
}

func (c *cloudflareAPIClient) bulkOperationDone(ctx context.Context, token, path string) (bool, error) {
	status, env, e := c.get(ctx, token, path)
	if e != nil {
		return false, e
	}
	if e = cloudflareGetFailure(status); e != nil {
		return false, e
	}
	var result struct {
		Status string `json:"status"`
	}
	if e = json.Unmarshal(env.Result, &result); e != nil {
		return false, apiError{502, "Cloudflare returned an unreadable bulk list operation"}
	}
	return cloudflareBulkFinished(result.Status)
}

func waitCloudflareBulkPoll(ctx context.Context) error {
	timer := time.NewTimer(cloudflareBulkPollDelay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return apiError{502, "Cloudflare did not finish the bulk list change within the time limit"}
	case <-timer.C:
		return nil
	}
}

func cloudflareBulkFinished(status string) (bool, error) {
	switch strings.ToLower(status) {
	case "complete", "completed", "succeeded":
		return true, nil
	case "failed":
		return false, apiError{502, "Cloudflare refused the bulk list change; check the token permissions"}
	default:
		return false, nil
	}
}

func (c *cloudflareAPIClient) addIPListItems(ctx context.Context, token, accountID string, add cloudflareListAdd) error {
	if e := cloudflareCheckID(accountID, "account"); e != nil {
		return e
	}
	if e := cloudflareCheckID(add.ListID, "list"); e != nil {
		return e
	}
	path := "/accounts/" + url.PathEscape(accountID) + "/rules/lists/" + url.PathEscape(add.ListID) + "/items"
	for start := 0; start < len(add.Entries); start += cloudflareListBatch {
		end := start + cloudflareListBatch
		if end > len(add.Entries) {
			end = len(add.Entries)
		}
		items := make([]map[string]string, 0, end-start)
		for _, entry := range add.Entries[start:end] {
			items = append(items, map[string]string{"ip": entry, "comment": "Aegis blocklist"})
		}
		status, env, e := c.request(ctx, token, http.MethodPost, path, items)
		if e != nil {
			return e
		}
		if e = cloudflareWriteFailure(status); e != nil {
			return e
		}
		if operation := cloudflareBulkOperationID(env.Result); operation != "" {
			if e = c.waitBulkOperation(ctx, token, accountID, operation); e != nil {
				return e
			}
		}
	}
	return nil
}

func (c *cloudflareAPIClient) deleteIPListItems(ctx context.Context, token, accountID string, del cloudflareListDelete) error {
	if e := cloudflareCheckID(accountID, "account"); e != nil {
		return e
	}
	if e := cloudflareCheckID(del.ListID, "list"); e != nil {
		return e
	}
	path := "/accounts/" + url.PathEscape(accountID) + "/rules/lists/" + url.PathEscape(del.ListID) + "/items"
	for start := 0; start < len(del.IDs); start += cloudflareListBatch {
		end := start + cloudflareListBatch
		if end > len(del.IDs) {
			end = len(del.IDs)
		}
		items := make([]map[string]string, 0, end-start)
		for _, id := range del.IDs[start:end] {
			items = append(items, map[string]string{"id": id})
		}
		status, env, e := c.request(ctx, token, http.MethodDelete, path, map[string]any{"items": items})
		if e != nil {
			return e
		}
		if e = cloudflareWriteFailure(status); e != nil {
			return e
		}
		if operation := cloudflareBulkOperationID(env.Result); operation != "" {
			if e = c.waitBulkOperation(ctx, token, accountID, operation); e != nil {
				return e
			}
		}
	}
	return nil
}

func decodeCloudflareZoneRules(raw json.RawMessage) (string, []cloudflareZoneRule, error) {
	var result struct {
		ID    string `json:"id"`
		Rules []struct {
			ID          string `json:"id"`
			Ref         string `json:"ref"`
			Description string `json:"description"`
			Expression  string `json:"expression"`
			Action      string `json:"action"`
			Enabled     bool   `json:"enabled"`
		} `json:"rules"`
	}
	if e := json.Unmarshal(raw, &result); e != nil {
		return "", nil, apiError{502, "Cloudflare returned an unreadable custom rules response"}
	}
	if e := cloudflareCheckID(result.ID, "ruleset"); e != nil {
		return "", nil, e
	}
	rules := make([]cloudflareZoneRule, 0, len(result.Rules))
	for _, item := range result.Rules {
		if e := cloudflareCheckID(item.ID, "rule"); e != nil {
			return "", nil, e
		}
		rules = append(rules, cloudflareZoneRule{ID: item.ID, Ref: item.Ref, Description: item.Description, Expression: item.Expression, Action: item.Action, Enabled: item.Enabled})
	}
	return result.ID, rules, nil
}

func (c *cloudflareAPIClient) zoneCustomRules(ctx context.Context, token, zoneID string) (bool, string, []cloudflareZoneRule, error) {
	if e := cloudflareCheckID(zoneID, "zone"); e != nil {
		return false, "", nil, e
	}
	path := "/zones/" + url.PathEscape(zoneID) + "/rulesets/phases/http_request_firewall_custom/entrypoint"
	status, env, e := c.get(ctx, token, path)
	if e != nil {
		return false, "", nil, e
	}
	if status == http.StatusNotFound {
		return false, "", nil, nil
	}
	if status == http.StatusUnauthorized || status == http.StatusForbidden {
		return false, "", nil, cloudflareWriteFailure(status)
	}
	if status < 200 || status >= 300 {
		return false, "", nil, apiError{502, fmt.Sprintf("Cloudflare rejected the request (HTTP %d)", status)}
	}
	rulesetID, rules, e := decodeCloudflareZoneRules(env.Result)
	if e != nil {
		return false, "", nil, e
	}
	return true, rulesetID, rules, nil
}

func (c *cloudflareAPIClient) createZoneRulesetRule(ctx context.Context, token, zoneID string, rule cloudflareRuleSpec) (string, string, error) {
	if e := cloudflareCheckID(zoneID, "zone"); e != nil {
		return "", "", e
	}
	body := map[string]any{
		"name":        "aegis_custom_rules",
		"description": "Managed by Aegis WAF",
		"kind":        "zone",
		"phase":       "http_request_firewall_custom",
		"rules":       []cloudflareRuleSpec{rule},
	}
	status, env, e := c.request(ctx, token, http.MethodPost, "/zones/"+url.PathEscape(zoneID)+"/rulesets", body)
	if e != nil {
		return "", "", e
	}
	if e = cloudflareWriteFailure(status); e != nil {
		return "", "", e
	}
	rulesetID, rules, e := decodeCloudflareZoneRules(env.Result)
	if e != nil {
		return "", "", e
	}
	if len(rules) == 0 {
		return "", "", apiError{502, "Cloudflare returned the new rule set without its rule"}
	}
	return rulesetID, rules[0].ID, nil
}

func (c *cloudflareAPIClient) createZoneCustomRule(ctx context.Context, token string, ref cloudflareZoneRuleRef, rule cloudflareRuleSpec) (string, error) {
	if e := cloudflareCheckID(ref.ZoneID, "zone"); e != nil {
		return "", e
	}
	if e := cloudflareCheckID(ref.RulesetID, "ruleset"); e != nil {
		return "", e
	}
	path := "/zones/" + url.PathEscape(ref.ZoneID) + "/rulesets/" + url.PathEscape(ref.RulesetID) + "/rules"
	status, env, e := c.request(ctx, token, http.MethodPost, path, rule)
	if e != nil {
		return "", e
	}
	if e = cloudflareWriteFailure(status); e != nil {
		return "", e
	}
	var result struct {
		ID string `json:"id"`
	}
	if e = json.Unmarshal(env.Result, &result); e != nil {
		return "", apiError{502, "Cloudflare returned an unreadable custom rule response"}
	}
	if e = cloudflareCheckID(result.ID, "rule"); e != nil {
		return "", e
	}
	return result.ID, nil
}

func (c *cloudflareAPIClient) updateZoneCustomRule(ctx context.Context, token string, ref cloudflareZoneRuleRef, rule cloudflareRuleSpec) error {
	if e := cloudflareCheckID(ref.ZoneID, "zone"); e != nil {
		return e
	}
	if e := cloudflareCheckID(ref.RulesetID, "ruleset"); e != nil {
		return e
	}
	if e := cloudflareCheckID(ref.RuleID, "rule"); e != nil {
		return e
	}
	path := "/zones/" + url.PathEscape(ref.ZoneID) + "/rulesets/" + url.PathEscape(ref.RulesetID) + "/rules/" + url.PathEscape(ref.RuleID)
	status, _, e := c.request(ctx, token, http.MethodPatch, path, rule)
	if e != nil {
		return e
	}
	return cloudflareWriteFailure(status)
}

func (c *cloudflareAPIClient) deleteZoneCustomRule(ctx context.Context, token string, ref cloudflareZoneRuleRef) error {
	if e := cloudflareCheckID(ref.ZoneID, "zone"); e != nil {
		return e
	}
	if e := cloudflareCheckID(ref.RulesetID, "ruleset"); e != nil {
		return e
	}
	if e := cloudflareCheckID(ref.RuleID, "rule"); e != nil {
		return e
	}
	path := "/zones/" + url.PathEscape(ref.ZoneID) + "/rulesets/" + url.PathEscape(ref.RulesetID) + "/rules/" + url.PathEscape(ref.RuleID)
	status, _, e := c.request(ctx, token, http.MethodDelete, path, nil)
	if e != nil {
		return e
	}
	if status == http.StatusNotFound {
		return nil
	}
	return cloudflareWriteFailure(status)
}
