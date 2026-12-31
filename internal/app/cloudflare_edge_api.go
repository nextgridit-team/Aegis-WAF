package app

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

type cloudflareSelectedApplication struct {
	SiteID    int64    `json:"site_id"`
	Name      string   `json:"name"`
	Hostnames []string `json:"hostnames"`
	Proxied   bool     `json:"proxied"`
	ZoneID    string   `json:"zone_id"`
	ZoneName  string   `json:"zone_name"`
}

type cloudflareConnectionView struct {
	Configured          bool                            `json:"configured"`
	AccountID           string                          `json:"account_id"`
	AccountName         string                          `json:"account_name"`
	TokenStatus         string                          `json:"token_status"`
	TokenExpiresOn      *time.Time                      `json:"token_expires_on"`
	VerifiedAt          *time.Time                      `json:"verified_at"`
	Revision            int64                           `json:"revision"`
	ApplicationIDs      []int64                         `json:"application_ids"`
	Applications        []cloudflareSelectedApplication `json:"applications"`
	RequiredPermissions []cloudflarePermissionDef       `json:"required_permissions"`
	CreateTokenURL      string                          `json:"create_token_url"`
	BlockGroupIDs       []int64                         `json:"block_group_ids"`
	AllowGroupIDs       []int64                         `json:"allow_group_ids"`
	AllowlistOnly       bool                            `json:"allowlist_only"`
	BlocklistEntryCount int                             `json:"blocklist_entry_count"`
	BlocklistSyncedAt   *time.Time                      `json:"blocklist_synced_at"`
	BlocklistSyncError  string                          `json:"blocklist_sync_error"`
	AddressGroups       []cloudflareGroupChoice         `json:"address_groups"`
	AutoBlockMode       string                          `json:"auto_block_mode"`
	AutoBlocks          []cloudflareAutoBlockView       `json:"auto_blocks"`
	AutoBlockActive     int                             `json:"auto_block_active_count"`
	AutoBlockHourly     int                             `json:"auto_block_hourly_count"`
	AutoBlockMaxActive  int                             `json:"auto_block_max_active"`
	AutoBlockMaxPerHour int                             `json:"auto_block_max_per_hour"`
	AutoBlockWarning    string                          `json:"auto_block_warning"`
	UnderAttack         []cloudflareUnderAttackView     `json:"under_attack"`
	UnderAttackWarning  string                          `json:"under_attack_warning"`
}

type cloudflareStoredConnection struct {
	view   cloudflareConnectionView
	cipher []byte
	keyID  string
}

type cloudflareConnectionInput struct {
	APIToken       string  `json:"api_token"`
	ApplicationIDs []int64 `json:"application_ids"`
	Revision       int64   `json:"revision"`
}

type cloudflareTestInput struct {
	APIToken string `json:"api_token"`
}

type cloudflareSelection struct {
	siteID   int64
	zoneID   string
	zoneName string
}

type cloudflareWrite struct {
	input  cloudflareConnectionInput
	report cloudflareTestReport
	rows   []cloudflareSelection
	token  string
}

func (a *App) readCloudflareConnection(ctx context.Context) (cloudflareStoredConnection, error) {
	stored := cloudflareStoredConnection{view: cloudflareConnectionView{
		ApplicationIDs:      []int64{},
		Applications:        []cloudflareSelectedApplication{},
		RequiredPermissions: cloudflareRequiredPermissionViews(),
		CreateTokenURL:      cloudflareCreateTokenURL(cloudflareRequiredPermissions),
		BlockGroupIDs:       []int64{},
		AllowGroupIDs:       []int64{},
		AddressGroups:       []cloudflareGroupChoice{},
	}}
	cloudflareAutoDefaults(&stored.view)
	cloudflareUnderAttackDefaults(&stored.view)
	var verified time.Time
	e := a.db.QueryRow(ctx, "SELECT token_cipher,key_id,account_id,account_name,token_status,token_expires_on,verified_at,revision,block_group_ids,allow_group_ids,allowlist_only,blocklist_synced_at,blocklist_error,auto_block_mode FROM cloudflare_connections WHERE id").
		Scan(&stored.cipher, &stored.keyID, &stored.view.AccountID, &stored.view.AccountName, &stored.view.TokenStatus, &stored.view.TokenExpiresOn, &verified, &stored.view.Revision, &stored.view.BlockGroupIDs, &stored.view.AllowGroupIDs, &stored.view.AllowlistOnly, &stored.view.BlocklistSyncedAt, &stored.view.BlocklistSyncError, &stored.view.AutoBlockMode)
	if errors.Is(e, pgx.ErrNoRows) {
		return stored, nil
	}
	if e != nil {
		return stored, e
	}
	stored.view.Configured = true
	stored.view.VerifiedAt = &verified
	if e = a.readCloudflareApplications(ctx, &stored); e != nil {
		return stored, e
	}
	if e = a.db.QueryRow(ctx, "SELECT count(*) FROM cloudflare_blocklist_entries WHERE connection_id").Scan(&stored.view.BlocklistEntryCount); e != nil {
		return stored, e
	}
	if e = a.readCloudflareAutoBlocks(ctx, &stored.view); e != nil {
		return stored, e
	}
	if e = a.readCloudflareUnderAttack(ctx, &stored.view); e != nil {
		return stored, e
	}
	groups, e := a.readCloudflareGroupChoices(ctx)
	if e != nil {
		return stored, e
	}
	stored.view.AddressGroups = groups
	return stored, nil
}

func (a *App) readCloudflareApplications(ctx context.Context, stored *cloudflareStoredConnection) error {
	rows, e := a.db.Query(ctx, "SELECT s.id,s.name,s.hostnames,ca.proxied,ca.zone_id,ca.zone_name FROM cloudflare_applications ca JOIN sites s ON s.id=ca.site_id ORDER BY s.id")
	if e != nil {
		return e
	}
	defer rows.Close()
	for rows.Next() {
		var app cloudflareSelectedApplication
		if e = rows.Scan(&app.SiteID, &app.Name, &app.Hostnames, &app.Proxied, &app.ZoneID, &app.ZoneName); e != nil {
			return e
		}
		stored.view.Applications = append(stored.view.Applications, app)
		stored.view.ApplicationIDs = append(stored.view.ApplicationIDs, app.SiteID)
	}
	return rows.Err()
}

func (a *App) cloudflareSites(ctx context.Context) ([]cloudflareSite, error) {
	rows, e := a.db.Query(ctx, "SELECT id,name,hostnames FROM sites ORDER BY id")
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []cloudflareSite{}
	for rows.Next() {
		var site cloudflareSite
		if e = rows.Scan(&site.ID, &site.Name, &site.Hostnames); e != nil {
			return nil, e
		}
		out = append(out, site)
	}
	return out, rows.Err()
}

func (a *App) cloudflareClient() *cloudflareAPIClient {
	return newCloudflareAPIClient(a.cloudflareAPIBase, a.cloudflareHTTP)
}

func cloudflareSelectionMap(ids []int64) map[int64]bool {
	selected := make(map[int64]bool, len(ids))
	for _, id := range ids {
		selected[id] = true
	}
	return selected
}

func normalizeCloudflareToken(raw string) (string, error) {
	token := strings.TrimSpace(raw)
	if token == "" {
		return "", nil
	}
	if !cloudflareTokenPattern.MatchString(token) {
		return "", invalid("provide a Cloudflare API token, without a Bearer prefix")
	}
	return token, nil
}

func normalizeCloudflareApplicationIDs(raw []int64) ([]int64, error) {
	if len(raw) > cloudflareMaxApplications {
		return nil, invalid(fmt.Sprintf("application_ids must contain at most %d ids", cloudflareMaxApplications))
	}
	seen := make(map[int64]bool, len(raw))
	out := make([]int64, 0, len(raw))
	for _, id := range raw {
		if id < 1 {
			return nil, invalid("application_ids must contain positive application ids")
		}
		if seen[id] {
			return nil, invalid("application_ids must not contain duplicates")
		}
		seen[id] = true
		out = append(out, id)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out, nil
}

func (a *App) cloudflareTokenForTest(ctx context.Context, raw string) (string, cloudflareStoredConnection, error) {
	token, e := normalizeCloudflareToken(raw)
	if e != nil {
		return "", cloudflareStoredConnection{}, e
	}
	stored, e := a.readCloudflareConnection(ctx)
	if e != nil {
		return "", stored, e
	}
	if token != "" {
		return token, stored, nil
	}
	if !stored.view.Configured {
		return "", stored, invalid("a Cloudflare API token is required")
	}
	key, e := a.cfg.keyFor(stored.keyID)
	if e != nil {
		return "", stored, apiError{500, "Cloudflare connection encryption key is unavailable"}
	}
	plain, e := open(key, stored.keyID+cloudflareSealContext, stored.cipher)
	if e != nil {
		return "", stored, apiError{500, "Cloudflare connection token could not be decrypted"}
	}
	return string(plain), stored, nil
}

func cloudflareProblemText(problems []string) string {
	if len(problems) == 0 {
		return "Cloudflare connection was not accepted"
	}
	text := strings.Join(problems, " ")
	const limit = 1000
	if len(text) > limit {
		cut := limit
		for cut > 0 && text[cut] >= 0x80 {
			cut--
		}
		return text[:cut] + "…"
	}
	return text
}

func (a *App) getCloudflareConnection(w http.ResponseWriter, r *http.Request, _ identity) error {
	stored, e := a.readCloudflareConnection(r.Context())
	if e != nil {
		return e
	}
	respond(w, 200, stored.view)
	return nil
}

func (a *App) testCloudflareConnection(w http.ResponseWriter, r *http.Request, i identity) error {
	var input cloudflareTestInput
	if e := decode(w, r, &input); e != nil {
		return e
	}
	token, stored, e := a.cloudflareTokenForTest(r.Context(), input.APIToken)
	if e != nil {
		return e
	}
	apps, e := a.cloudflareSites(r.Context())
	if e != nil {
		return e
	}
	report, checkErr := cloudflareCheck(r.Context(), a.cloudflareClient(), token, apps, cloudflareSelectionMap(stored.view.ApplicationIDs))
	action := "cloudflare.connection.tested"
	if checkErr != nil || !report.OK {
		action = "cloudflare.connection.test_failed"
	}
	if _, e = a.db.Exec(r.Context(), "INSERT INTO audit_events(actor,action,resource) VALUES($1,$2,'cloudflare')", i.Username, action); e != nil {
		return e
	}
	if checkErr != nil {
		return checkErr
	}
	respond(w, 200, report)
	return nil
}

func cloudflareSelectedRows(ids []int64, apps []cloudflareApplicationStatus) ([]cloudflareSelection, error) {
	statuses := make(map[int64]cloudflareApplicationStatus, len(apps))
	for _, app := range apps {
		statuses[app.SiteID] = app
	}
	rows := make([]cloudflareSelection, 0, len(ids))
	for _, id := range ids {
		app, ok := statuses[id]
		if !ok {
			return nil, invalid(fmt.Sprintf("application %d does not exist", id))
		}
		if !app.Proxied {
			return nil, invalid(fmt.Sprintf("%s is not proxied by Cloudflare; blocks at Cloudflare would have no effect on it", cloudflareShortText(app.Name)))
		}
		rows = append(rows, cloudflareSelection{siteID: id, zoneID: app.ZoneID, zoneName: app.ZoneName})
	}
	return rows, nil
}

type cloudflareCurrent struct {
	revision int64
	cipher   []byte
	keyID    string
	existing bool
}

type cloudflareSealed struct {
	cipher   []byte
	keyID    string
	existing bool
}

func (a *App) readCloudflareForUpdate(ctx context.Context, tx pgx.Tx) (cloudflareCurrent, error) {
	var current cloudflareCurrent
	e := tx.QueryRow(ctx, "SELECT revision,token_cipher,key_id FROM cloudflare_connections WHERE id FOR UPDATE").Scan(&current.revision, &current.cipher, &current.keyID)
	if errors.Is(e, pgx.ErrNoRows) {
		return cloudflareCurrent{existing: false}, nil
	}
	if e != nil {
		return current, e
	}
	current.existing = true
	return current, nil
}

func (a *App) cloudflareWriteCipher(write cloudflareWrite, current cloudflareCurrent) (cloudflareSealed, error) {
	sealed := cloudflareSealed{cipher: current.cipher, keyID: current.keyID, existing: current.existing}
	if write.input.APIToken != "" {
		cipher, e := seal(a.cfg.Key, a.cfg.KeyID+cloudflareSealContext, []byte(write.token))
		if e != nil {
			return sealed, e
		}
		sealed.cipher, sealed.keyID = cipher, a.cfg.KeyID
	}
	if len(sealed.cipher) == 0 {
		return sealed, invalid("a Cloudflare API token is required")
	}
	return sealed, nil
}

func (a *App) saveCloudflareRow(ctx context.Context, tx pgx.Tx, write cloudflareWrite, sealed cloudflareSealed) error {
	account := write.report.Account
	if account == nil {
		return apiError{502, "Cloudflare account could not be determined"}
	}
	if sealed.existing {
		_, e := tx.Exec(ctx, "UPDATE cloudflare_connections SET token_cipher=$1,key_id=$2,account_id=$3,account_name=$4,token_status=$5,token_expires_on=$6,verified_at=now(),revision=revision+1,updated_at=now() WHERE id", sealed.cipher, sealed.keyID, account.ID, account.Name, write.report.TokenStatus, write.report.TokenExpiresOn)
		return e
	}
	_, e := tx.Exec(ctx, "INSERT INTO cloudflare_connections(id,token_cipher,key_id,account_id,account_name,token_status,token_expires_on,verified_at,revision) VALUES(true,$1,$2,$3,$4,$5,$6,now(),1)", sealed.cipher, sealed.keyID, account.ID, account.Name, write.report.TokenStatus, write.report.TokenExpiresOn)
	return e
}

func (a *App) replaceCloudflareSelection(ctx context.Context, tx pgx.Tx, rows []cloudflareSelection) error {
	if _, e := tx.Exec(ctx, "DELETE FROM cloudflare_applications"); e != nil {
		return e
	}
	for _, row := range rows {
		if _, e := tx.Exec(ctx, "INSERT INTO cloudflare_applications(site_id,zone_id,zone_name,proxied) VALUES($1,$2,$3,true)", row.siteID, row.zoneID, row.zoneName); e != nil {
			return e
		}
	}
	return nil
}

func (a *App) writeCloudflareConnection(ctx context.Context, tx pgx.Tx, write cloudflareWrite) error {
	current, e := a.readCloudflareForUpdate(ctx, tx)
	if e != nil {
		return e
	}
	if current.revision != write.input.Revision {
		return apiError{409, "Cloudflare connection changed; reload before saving"}
	}
	sealed, e := a.cloudflareWriteCipher(write, current)
	if e != nil {
		return e
	}
	if e = a.checkCloudflareSelectionSites(ctx, tx, write.rows); e != nil {
		return e
	}
	if e = a.saveCloudflareRow(ctx, tx, write, sealed); e != nil {
		return e
	}
	return a.replaceCloudflareSelection(ctx, tx, write.rows)
}

func (a *App) checkCloudflareSelectionSites(ctx context.Context, tx pgx.Tx, rows []cloudflareSelection) error {
	if len(rows) == 0 {
		return nil
	}
	ids := make([]int64, 0, len(rows))
	for _, row := range rows {
		ids = append(ids, row.siteID)
	}
	var count int
	if e := tx.QueryRow(ctx, "SELECT count(*) FROM sites WHERE id=ANY($1)", ids).Scan(&count); e != nil {
		return e
	}
	if count != len(rows) {
		return invalid("one or more selected applications no longer exist")
	}
	return nil
}

func (a *App) cloudflareSaveReport(ctx context.Context, token string, stored cloudflareStoredConnection, input cloudflareConnectionInput) (cloudflareTestReport, []cloudflareSelection, error) {
	ids, e := normalizeCloudflareApplicationIDs(input.ApplicationIDs)
	if e != nil {
		return cloudflareTestReport{}, nil, e
	}
	apps, e := a.cloudflareSites(ctx)
	if e != nil {
		return cloudflareTestReport{}, nil, e
	}
	report, e := cloudflareCheck(ctx, a.cloudflareClient(), token, apps, cloudflareSelectionMap(stored.view.ApplicationIDs))
	if e != nil {
		return report, nil, e
	}
	if !report.OK {
		return report, nil, invalid(cloudflareProblemText(report.Problems))
	}
	rows, e := cloudflareSelectedRows(ids, report.Applications)
	return report, rows, e
}

func (a *App) saveCloudflareConnection(w http.ResponseWriter, r *http.Request, actor identity) error {
	var input cloudflareConnectionInput
	if e := decode(w, r, &input); e != nil {
		return e
	}
	ctx := r.Context()
	token, stored, e := a.cloudflareTokenForTest(ctx, input.APIToken)
	if e != nil {
		return e
	}
	report, rows, e := a.cloudflareSaveReport(ctx, token, stored, input)
	if e != nil {
		return e
	}
	e = a.change(ctx, func(tx pgx.Tx) error {
		if e := a.writeCloudflareConnection(ctx, tx, cloudflareWrite{input: input, report: report, rows: rows, token: token}); e != nil {
			return e
		}
		return audit(ctx, tx, actor.Username, "cloudflare.connection.saved", "cloudflare")
	})
	if e != nil {
		return e
	}
	if syncErr := a.syncCloudflareBlocklistIfConfigured(ctx, actor.Username); syncErr != nil {
		slog.WarnContext(ctx, "Cloudflare connection saved but the blocklist is not synced; Aegis keeps blocking locally", "error", syncErr)
	}
	current, e := a.readCloudflareConnection(ctx)
	if e != nil {
		return e
	}
	respond(w, 200, current.view)
	return nil
}

func (a *App) deleteCloudflareConnection(w http.ResponseWriter, r *http.Request, actor identity) error {
	var body struct {
		Revision int64 `json:"revision"`
	}
	if e := decode(w, r, &body); e != nil {
		return e
	}
	ctx := r.Context()
	var revision int64
	e := a.db.QueryRow(ctx, "SELECT revision FROM cloudflare_connections WHERE id").Scan(&revision)
	if errors.Is(e, pgx.ErrNoRows) {
		return apiError{409, "Cloudflare connection changed or was already removed; reload settings"}
	}
	if e != nil {
		return e
	}
	if revision != body.Revision {
		return apiError{409, "Cloudflare connection changed or was already removed; reload settings"}
	}
	lockConn, locked, e := a.tryCloudflareUnderAttackLock(ctx)
	if e != nil {
		return e
	}
	if !locked {
		return cloudflareUnderAttackBusyError()
	}
	defer a.releaseCloudflareUnderAttackLock(ctx, lockConn)
	if e = a.disconnectCloudflareResources(ctx, actor.Username); e != nil {
		return e
	}
	e = a.change(ctx, func(tx pgx.Tx) error {
		tag, e := tx.Exec(ctx, "DELETE FROM cloudflare_connections WHERE id AND revision=$1", body.Revision)
		if e != nil {
			return e
		}
		if tag.RowsAffected() != 1 {
			return apiError{409, "Cloudflare connection changed or was already removed; reload settings"}
		}
		return audit(ctx, tx, actor.Username, "cloudflare.connection.removed", "cloudflare")
	})
	if e != nil {
		return e
	}
	respond(w, 200, map[string]bool{"removed": true})
	return nil
}

func cloudflareEdgeAPI(a *App, m *http.ServeMux) {
	m.HandleFunc("GET /api/cloudflare", a.wrap(true, a.getCloudflareConnection))
	m.HandleFunc("POST /api/cloudflare/test", a.wrap(true, a.testCloudflareConnection))
	m.HandleFunc("PUT /api/cloudflare", a.wrap(true, a.saveCloudflareConnection))
	m.HandleFunc("DELETE /api/cloudflare", a.wrap(true, a.deleteCloudflareConnection))
	m.HandleFunc("POST /api/cloudflare/blocklist/preview", a.wrap(true, a.previewCloudflareBlocklist))
	m.HandleFunc("PUT /api/cloudflare/blocklist", a.wrap(true, a.saveCloudflareBlocklist))
	m.HandleFunc("POST /api/cloudflare/blocklist/sync", a.wrap(true, a.syncCloudflareBlocklistRoute))
}

func init() { registerRoutes(cloudflareEdgeAPI) }
