package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	cloudflareUnderAttackLevel    = "under_attack"
	cloudflareUnderAttackMinSec   = 60
	cloudflareUnderAttackMaxSec   = 86400
	cloudflareUnderAttackMaxZones = 50
	cloudflareUnderAttackTimeout  = 15 * time.Second
	cloudflareUnderAttackTick     = 20 * time.Second
	cloudflareUnderAttackDriftTks = 15
	cloudflareUnderAttackLockKey  = int64(0x43465541)

	cloudflareUnderAttackUnconnected = "connect Cloudflare before using Under Attack mode"
	cloudflareUnderAttackStale       = "Cloudflare connection changed; reload before saving"
	cloudflareUnderAttackWarning     = "Under Attack mode applies to the whole zone, including every site and API client in it, and can block ordinary visitors. Aegis restores the previous security level at the end time."
)

var cloudflareSecurityLevels = map[string]bool{
	"off": true, "essentially_off": true, "low": true, "medium": true, "high": true,
	cloudflareUnderAttackLevel: true,
}

type cloudflareUnderAttackView struct {
	ZoneID        string    `json:"zone_id"`
	ZoneName      string    `json:"zone_name"`
	PreviousLevel string    `json:"previous_level"`
	Confirmed     bool      `json:"confirmed"`
	StartedAt     time.Time `json:"started_at"`
	StartedBy     string    `json:"started_by"`
	ExpiresAt     time.Time `json:"expires_at"`
	Error         string    `json:"error,omitempty"`
}

type cloudflareUnderAttackInput struct {
	ZoneID     string `json:"zone_id"`
	TTLSeconds int    `json:"ttl_seconds"`
	Revision   int64  `json:"revision"`
}

type cloudflareUnderAttackCancel struct {
	ZoneID   string `json:"zone_id"`
	Revision int64  `json:"revision"`
}

type cloudflareUnderAttackRow struct {
	zoneID        string
	zoneName      string
	previousLevel string
	startedBy     string
	lastError     string
	confirmed     bool
	startedAt     time.Time
	expiresAt     time.Time
	current       string
}

type cloudflareUnderAttackPlan struct {
	token    string
	zoneName string
	previous string
	existing bool
}

type cloudflareUnderAttackAPI struct {
	client *cloudflareAPIClient
	token  string
}

// probeZoneSettings checks that the token can read a zone's security level.
// A read-only probe cannot tell Read from Edit, so the dashboard still asks
// for Zone Settings Edit, as it does for the other Edit permissions.
func (c *cloudflareAPIClient) probeZoneSettings(ctx context.Context, token, zoneID string) error {
	if e := cloudflareCheckID(zoneID, "zone"); e != nil {
		return e
	}
	status, _, e := c.get(ctx, token, "/zones/"+zoneID+"/settings/security_level")
	if e != nil {
		return e
	}
	if status == http.StatusUnauthorized || status == http.StatusForbidden {
		return errCloudflareDenied
	}
	return nil
}

func (p *cloudflareProbe) checkZoneSettings(ctx context.Context, used []cloudflareZone) error {
	denied := []string{}
	for _, zone := range p.probeZones(used) {
		e := p.client.probeZoneSettings(ctx, p.token, zone.ID)
		if errors.Is(e, errCloudflareDenied) {
			denied = append(denied, cloudflareShortText(zone.Name))
			continue
		}
		if e != nil {
			return e
		}
	}
	if len(denied) > 0 {
		p.setPermission("zone_settings_edit", "missing", "Denied on "+cloudflareNameList(denied))
		p.problem(p.permissionName("zone_settings_edit") + ": Cloudflare refused to read the security level for " + cloudflareNameList(denied) + ".")
		return nil
	}
	p.setPermission("zone_settings_edit", "ok", "")
	return nil
}

func (c *cloudflareAPIClient) securityLevel(ctx context.Context, token, zoneID string) (string, error) {
	if e := cloudflareCheckID(zoneID, "zone"); e != nil {
		return "", e
	}
	status, env, e := c.get(ctx, token, "/zones/"+zoneID+"/settings/security_level")
	if e != nil {
		return "", e
	}
	if e = cloudflareGetFailure(status); e != nil {
		return "", e
	}
	var result struct {
		Value string `json:"value"`
	}
	if e = json.Unmarshal(env.Result, &result); e != nil || !cloudflareSecurityLevels[result.Value] {
		return "", apiError{502, "Cloudflare returned an unreadable security level"}
	}
	return result.Value, nil
}

func (c *cloudflareAPIClient) setSecurityLevel(ctx context.Context, token, zoneID, level string) error {
	if e := cloudflareCheckID(zoneID, "zone"); e != nil {
		return e
	}
	if !cloudflareSecurityLevels[level] {
		return apiError{502, "Cloudflare security level is invalid"}
	}
	path := "/zones/" + zoneID + "/settings/security_level"
	status, _, e := c.request(ctx, token, http.MethodPatch, path, map[string]string{"value": level})
	if e != nil {
		return e
	}
	return cloudflareWriteFailure(status)
}

func cloudflareUnderAttackUnconnectedError() error {
	return refusedAt(409, cloudflareUnderAttackUnconnected, refusalProblem{Code: codePrecondition, Field: "connection", Hint: "connect Cloudflare before using Under Attack mode"})
}

func cloudflareUnderAttackZoneInvalid(zoneID string) error {
	return refused("zone_id must name a zone that holds an application taking part", refusalProblem{Code: codeInvalidValue, Field: "zone_id", Received: zoneID, Hint: "choose the zone of an application taking part in Cloudflare edge blocking"})
}

func cloudflareUnderAttackNotOnError(zoneID string) error {
	return refusedAt(409, "Under Attack mode is not on for this zone", refusalProblem{Code: codeConflict, Field: "zone_id", Received: zoneID, Hint: "turn it on first or wait for it to end"})
}

func cloudflareUnderAttackVanishedError(zoneID string) error {
	return refusedAt(409, "the Under Attack switch was removed while saving; reload and try again", refusalProblem{Code: codeConflict, Field: "zone_id", Received: zoneID, Hint: "reload the Cloudflare view and try again"})
}

func cloudflareUnderAttackBusyError() error {
	return refusedAt(409, "another Cloudflare operation is already running; try again", refusalProblem{Code: codeConflict, Field: "cloudflare", Hint: "wait for the running Cloudflare operation to finish"})
}

func cloudflareUnderAttackLimitError(active int) error {
	return refusedAt(409, fmt.Sprintf("Under Attack mode is already on for %d zones; the limit is %d", active, cloudflareUnderAttackMaxZones), refusalProblem{Code: codeTooMany, Field: "zone_id", Received: active, Limit: maxLimit(cloudflareUnderAttackMaxZones, "zones"), Hint: "restore one zone before turning on Under Attack mode for another"})
}

func validateCloudflareUnderAttackTTL(ttl int) error {
	if ttl < cloudflareUnderAttackMinSec || ttl > cloudflareUnderAttackMaxSec {
		return refused(fmt.Sprintf("ttl_seconds must be between %d and %d", cloudflareUnderAttackMinSec, cloudflareUnderAttackMaxSec), refusalProblem{Code: codeOutOfRange, Field: "ttl_seconds", Received: ttl, Limit: rangeLimit(cloudflareUnderAttackMinSec, cloudflareUnderAttackMaxSec), Hint: fmt.Sprintf("use ttl_seconds between %d and %d", cloudflareUnderAttackMinSec, cloudflareUnderAttackMaxSec)})
	}
	return nil
}

func normalizeCloudflareUnderAttackInput(in cloudflareUnderAttackInput) (cloudflareUnderAttackInput, error) {
	in.ZoneID = strings.TrimSpace(in.ZoneID)
	if !cloudflareEdgeIDPattern.MatchString(in.ZoneID) {
		return in, cloudflareUnderAttackZoneInvalid(in.ZoneID)
	}
	if e := validateCloudflareUnderAttackTTL(in.TTLSeconds); e != nil {
		return in, e
	}
	return in, nil
}

func cloudflareUnderAttackError(e error) error {
	switch {
	case errors.Is(e, errCloudflareInvalidToken):
		return apiError{502, "Cloudflare rejected the API token; replace it before using Under Attack mode"}
	case errors.Is(e, errCloudflareDenied):
		return apiError{502, "Cloudflare refused the request; the token needs Zone Settings Edit"}
	default:
		return e
	}
}

func cloudflareUnderAttackDefaults(view *cloudflareConnectionView) {
	view.UnderAttack = []cloudflareUnderAttackView{}
	view.UnderAttackWarning = cloudflareUnderAttackWarning
}

func (a *App) readCloudflareUnderAttack(ctx context.Context, view *cloudflareConnectionView) error {
	rows, e := a.db.Query(ctx, "SELECT zone_id,zone_name,previous_level,confirmed,started_at,started_by,expires_at,last_error FROM cloudflare_under_attack WHERE connection_id ORDER BY zone_name,zone_id")
	if e != nil {
		return e
	}
	defer rows.Close()
	for rows.Next() {
		var row cloudflareUnderAttackRow
		if e = rows.Scan(&row.zoneID, &row.zoneName, &row.previousLevel, &row.confirmed, &row.startedAt, &row.startedBy, &row.expiresAt, &row.lastError); e != nil {
			return e
		}
		view.UnderAttack = append(view.UnderAttack, cloudflareUnderAttackView{
			ZoneID: row.zoneID, ZoneName: row.zoneName, PreviousLevel: row.previousLevel,
			Confirmed: row.confirmed, StartedAt: row.startedAt, StartedBy: row.startedBy,
			ExpiresAt: row.expiresAt, Error: row.lastError,
		})
	}
	return rows.Err()
}

func (a *App) readCloudflareUnderAttackRow(ctx context.Context, q rowQuerier, zoneID string) (cloudflareUnderAttackRow, bool, error) {
	var row cloudflareUnderAttackRow
	e := q.QueryRow(ctx, "SELECT zone_id,zone_name,previous_level,confirmed,started_at,started_by,expires_at,last_error FROM cloudflare_under_attack WHERE connection_id AND zone_id=$1", zoneID).
		Scan(&row.zoneID, &row.zoneName, &row.previousLevel, &row.confirmed, &row.startedAt, &row.startedBy, &row.expiresAt, &row.lastError)
	if errors.Is(e, pgx.ErrNoRows) {
		return row, false, nil
	}
	if e != nil {
		return row, false, e
	}
	return row, true, nil
}

func (a *App) readCloudflareUnderAttackAllRows(ctx context.Context) ([]cloudflareUnderAttackRow, error) {
	query := "SELECT zone_id,zone_name,previous_level,confirmed,started_at,started_by,expires_at,last_error FROM cloudflare_under_attack WHERE connection_id ORDER BY expires_at,zone_id"
	return a.readCloudflareUnderAttackRows(ctx, query)
}

func (a *App) readCloudflareUnderAttackDueRows(ctx context.Context) ([]cloudflareUnderAttackRow, error) {
	query := "SELECT zone_id,zone_name,previous_level,confirmed,started_at,started_by,expires_at,last_error FROM cloudflare_under_attack WHERE connection_id AND (expires_at<=now() OR NOT confirmed OR last_error<>'') ORDER BY expires_at,zone_id"
	return a.readCloudflareUnderAttackRows(ctx, query)
}

func (a *App) readCloudflareUnderAttackRows(ctx context.Context, query string) ([]cloudflareUnderAttackRow, error) {
	rows, e := a.db.Query(ctx, query)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []cloudflareUnderAttackRow{}
	for rows.Next() {
		var row cloudflareUnderAttackRow
		if e = rows.Scan(&row.zoneID, &row.zoneName, &row.previousLevel, &row.confirmed, &row.startedAt, &row.startedBy, &row.expiresAt, &row.lastError); e != nil {
			return nil, e
		}
		out = append(out, row)
	}
	return out, rows.Err()
}

func cloudflareSelectedZoneName(apps []cloudflareSelectedApplication, zoneID string) (string, bool) {
	for _, app := range apps {
		if app.ZoneID == zoneID {
			return app.ZoneName, true
		}
	}
	return "", false
}

func (a *App) cloudflareConnectionToken(stored cloudflareStoredConnection) (string, error) {
	key, e := a.cfg.keyFor(stored.keyID)
	if e != nil {
		return "", apiError{500, "Cloudflare connection encryption key is unavailable"}
	}
	plain, e := open(key, stored.keyID+cloudflareSealContext, stored.cipher)
	if e != nil {
		return "", apiError{500, "Cloudflare connection token could not be decrypted"}
	}
	return string(plain), nil
}

func (a *App) cloudflareConnectedToken(ctx context.Context) (string, bool, error) {
	var cipher []byte
	var keyID string
	e := a.db.QueryRow(ctx, "SELECT token_cipher,key_id FROM cloudflare_connections WHERE id").Scan(&cipher, &keyID)
	if errors.Is(e, pgx.ErrNoRows) {
		return "", false, nil
	}
	if e != nil {
		return "", false, e
	}
	stored := cloudflareStoredConnection{cipher: cipher, keyID: keyID}
	token, e := a.cloudflareConnectionToken(stored)
	return token, true, e
}

func cloudflareUnderAttackRead(ctx context.Context, api cloudflareUnderAttackAPI, zoneID string) (string, error) {
	callCtx, cancel := context.WithTimeout(ctx, cloudflareUnderAttackTimeout)
	defer cancel()
	return api.client.securityLevel(callCtx, api.token, zoneID)
}

func cloudflareUnderAttackSet(ctx context.Context, api cloudflareUnderAttackAPI, zoneID, level string) error {
	callCtx, cancel := context.WithTimeout(ctx, cloudflareUnderAttackTimeout)
	defer cancel()
	return api.client.setSecurityLevel(callCtx, api.token, zoneID, level)
}

func (a *App) recordCloudflareUnderAttackError(ctx context.Context, zoneID string, cause error) {
	work, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	message := cloudflareSyncFailureText(cause)
	if _, e := a.db.Exec(work, "UPDATE cloudflare_under_attack SET last_error=$1,updated_at=now() WHERE connection_id AND zone_id=$2", message, zoneID); e != nil {
		slog.WarnContext(work, "Cloudflare Under Attack error could not be stored", "error", e)
	}
}

func (a *App) deleteCloudflareUnderAttackRow(ctx context.Context, zoneID string) {
	work, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if _, e := a.db.Exec(work, "DELETE FROM cloudflare_under_attack WHERE connection_id AND zone_id=$1", zoneID); e != nil {
		slog.WarnContext(work, "Cloudflare Under Attack pending row could not be removed", "error", e)
	}
}

func (a *App) cloudflareUnderAttackFailure(ctx context.Context, zoneID string, cause error) error {
	mapped := cloudflareUnderAttackError(cause)
	a.recordCloudflareUnderAttackError(ctx, zoneID, mapped)
	return mapped
}

func (a *App) confirmCloudflareUnderAttack(ctx context.Context, zoneID, actor string) error {
	tx, e := a.db.Begin(ctx)
	if e != nil {
		return e
	}
	defer rollbackCloudflareTx(ctx, tx)
	tag, e := tx.Exec(ctx, "UPDATE cloudflare_under_attack SET confirmed=true,last_error='',updated_at=now() WHERE connection_id AND zone_id=$1", zoneID)
	if e != nil {
		return e
	}
	if tag.RowsAffected() == 0 {
		return nil
	}
	if _, e = tx.Exec(ctx, "UPDATE cloudflare_connections SET revision=revision+1,updated_at=now() WHERE id"); e != nil {
		return e
	}
	if e = audit(ctx, tx, actor, "cloudflare.under_attack.enabled", "cloudflare"); e != nil {
		return e
	}
	return tx.Commit(ctx)
}

func (a *App) clearCloudflareUnderAttackError(ctx context.Context, zoneID string) error {
	_, e := a.db.Exec(ctx, "UPDATE cloudflare_under_attack SET confirmed=true,last_error='',updated_at=now() WHERE connection_id AND zone_id=$1", zoneID)
	return e
}

func (a *App) removeCloudflareUnderAttackRow(ctx context.Context, tx pgx.Tx, zoneID, actor, action string) (bool, error) {
	tag, e := tx.Exec(ctx, "DELETE FROM cloudflare_under_attack WHERE connection_id AND zone_id=$1", zoneID)
	if e != nil {
		return false, e
	}
	if tag.RowsAffected() == 0 {
		return false, nil
	}
	return true, audit(ctx, tx, actor, action, "cloudflare")
}

func (a *App) finishCloudflareUnderAttackRestore(ctx context.Context, zoneID, actor, action string) error {
	tx, e := a.db.Begin(ctx)
	if e != nil {
		return e
	}
	defer rollbackCloudflareTx(ctx, tx)
	removed, e := a.removeCloudflareUnderAttackRow(ctx, tx, zoneID, actor, action)
	if e != nil || !removed {
		return e
	}
	return tx.Commit(ctx)
}

func (a *App) finishCloudflareUnderAttackCancel(ctx context.Context, zoneID, actor string) error {
	tx, e := a.db.Begin(ctx)
	if e != nil {
		return e
	}
	defer rollbackCloudflareTx(ctx, tx)
	removed, e := a.removeCloudflareUnderAttackRow(ctx, tx, zoneID, actor, "cloudflare.under_attack.cancelled")
	if e != nil || !removed {
		return e
	}
	if _, e = tx.Exec(ctx, "UPDATE cloudflare_connections SET revision=revision+1,updated_at=now() WHERE id"); e != nil {
		return e
	}
	return tx.Commit(ctx)
}

func (a *App) planCloudflareUnderAttack(ctx context.Context, input cloudflareUnderAttackInput, stored cloudflareStoredConnection) (cloudflareUnderAttackPlan, error) {
	var plan cloudflareUnderAttackPlan
	zoneName, ok := cloudflareSelectedZoneName(stored.view.Applications, input.ZoneID)
	if !ok {
		return plan, cloudflareUnderAttackZoneInvalid(input.ZoneID)
	}
	token, e := a.cloudflareConnectionToken(stored)
	if e != nil {
		return plan, e
	}
	api := cloudflareUnderAttackAPI{client: a.cloudflareClient(), token: token}
	current, e := cloudflareUnderAttackRead(ctx, api, input.ZoneID)
	if e != nil {
		return plan, cloudflareUnderAttackError(e)
	}
	existing, exists, e := a.readCloudflareUnderAttackRow(ctx, a.db, input.ZoneID)
	if e != nil {
		return plan, e
	}
	if current == cloudflareUnderAttackLevel && !exists {
		return plan, refusedAt(409, "this zone is already in Under Attack mode at Cloudflare and Aegis did not turn it on", refusalProblem{Code: codeConflict, Field: "zone_id", Received: input.ZoneID, Hint: "turn it off at Cloudflare first, then let Aegis switch it on with an end time"})
	}
	previous := current
	if exists {
		previous = existing.previousLevel
	}
	return cloudflareUnderAttackPlan{token: token, zoneName: zoneName, previous: previous, existing: exists}, nil
}

func (a *App) saveCloudflareUnderAttackPlan(ctx context.Context, tx pgx.Tx, input cloudflareUnderAttackInput, plan cloudflareUnderAttackPlan, actor identity) error {
	var revision int64
	e := tx.QueryRow(ctx, "SELECT revision FROM cloudflare_connections WHERE id FOR UPDATE").Scan(&revision)
	if errors.Is(e, pgx.ErrNoRows) {
		return cloudflareUnderAttackUnconnectedError()
	}
	if e != nil {
		return e
	}
	if revision != input.Revision {
		return apiError{409, cloudflareUnderAttackStale}
	}
	var selected bool
	if e = tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM cloudflare_applications WHERE zone_id=$1)", input.ZoneID).Scan(&selected); e != nil {
		return e
	}
	if !selected {
		return cloudflareUnderAttackZoneInvalid(input.ZoneID)
	}
	if !plan.existing {
		var active int
		if e = tx.QueryRow(ctx, "SELECT count(*) FROM cloudflare_under_attack WHERE connection_id").Scan(&active); e != nil {
			return e
		}
		if active >= cloudflareUnderAttackMaxZones {
			return cloudflareUnderAttackLimitError(active)
		}
	}
	_, e = tx.Exec(ctx, "INSERT INTO cloudflare_under_attack(connection_id,zone_id,zone_name,previous_level,confirmed,started_at,started_by,expires_at,last_error,updated_at) VALUES(true,$1,$2,$3,false,now(),$4,now()+$5::integer*interval '1 second','',now()) ON CONFLICT(connection_id,zone_id) DO UPDATE SET zone_name=EXCLUDED.zone_name,previous_level=EXCLUDED.previous_level,confirmed=false,expires_at=EXCLUDED.expires_at,last_error='',updated_at=now()", input.ZoneID, plan.zoneName, plan.previous, actor.Username, input.TTLSeconds)
	return e
}

func (a *App) handleCloudflareUnderAttackApplyFailure(ctx context.Context, zoneID string, cause error) error {
	mapped := cloudflareUnderAttackError(cause)
	if errors.Is(cause, errCloudflareDenied) || errors.Is(cause, errCloudflareInvalidToken) {
		a.deleteCloudflareUnderAttackRow(ctx, zoneID)
		return mapped
	}
	a.recordCloudflareUnderAttackError(ctx, zoneID, mapped)
	return mapped
}

func (a *App) enableCloudflareUnderAttack(w http.ResponseWriter, r *http.Request, actor identity) error {
	var input cloudflareUnderAttackInput
	if e := decode(w, r, &input); e != nil {
		return e
	}
	input, e := normalizeCloudflareUnderAttackInput(input)
	if e != nil {
		return e
	}
	ctx := r.Context()
	stored, e := a.readCloudflareConnection(ctx)
	if e != nil {
		return e
	}
	if !stored.view.Configured {
		return cloudflareUnderAttackUnconnectedError()
	}
	conn, locked, e := a.tryCloudflareUnderAttackLock(ctx)
	if e != nil {
		return e
	}
	if !locked {
		return cloudflareUnderAttackBusyError()
	}
	defer a.releaseCloudflareUnderAttackLock(ctx, conn)
	return a.enableCloudflareUnderAttackLocked(ctx, w, input, stored, actor)
}

func (a *App) enableCloudflareUnderAttackLocked(ctx context.Context, w http.ResponseWriter, input cloudflareUnderAttackInput, stored cloudflareStoredConnection, actor identity) error {
	plan, e := a.planCloudflareUnderAttack(ctx, input, stored)
	if e != nil {
		return e
	}
	if e = a.change(ctx, func(tx pgx.Tx) error { return a.saveCloudflareUnderAttackPlan(ctx, tx, input, plan, actor) }); e != nil {
		return e
	}
	_, exists, e := a.readCloudflareUnderAttackRow(ctx, a.db, input.ZoneID)
	if e != nil {
		return e
	}
	if !exists {
		return cloudflareUnderAttackVanishedError(input.ZoneID)
	}
	api := cloudflareUnderAttackAPI{client: a.cloudflareClient(), token: plan.token}
	if e = cloudflareUnderAttackSet(ctx, api, input.ZoneID, cloudflareUnderAttackLevel); e != nil {
		return a.handleCloudflareUnderAttackApplyFailure(ctx, input.ZoneID, e)
	}
	if e = a.confirmCloudflareUnderAttack(ctx, input.ZoneID, actor.Username); e != nil {
		return e
	}
	return a.respondCloudflareConnectionView(ctx, w)
}

func (a *App) cancelCloudflareUnderAttack(w http.ResponseWriter, r *http.Request, actor identity) error {
	var body cloudflareUnderAttackCancel
	if e := decode(w, r, &body); e != nil {
		return e
	}
	zoneID := strings.TrimSpace(body.ZoneID)
	if !cloudflareEdgeIDPattern.MatchString(zoneID) {
		return cloudflareUnderAttackZoneInvalid(zoneID)
	}
	ctx := r.Context()
	stored, e := a.readCloudflareConnection(ctx)
	if e != nil {
		return e
	}
	if !stored.view.Configured {
		return cloudflareUnderAttackUnconnectedError()
	}
	if stored.view.Revision != body.Revision {
		return apiError{409, cloudflareUnderAttackStale}
	}
	token, e := a.cloudflareConnectionToken(stored)
	if e != nil {
		return e
	}
	conn, locked, e := a.tryCloudflareUnderAttackLock(ctx)
	if e != nil {
		return e
	}
	if !locked {
		return cloudflareUnderAttackBusyError()
	}
	defer a.releaseCloudflareUnderAttackLock(ctx, conn)
	return a.cancelCloudflareUnderAttackLocked(ctx, w, cloudflareUnderAttackAPI{client: a.cloudflareClient(), token: token}, zoneID, actor)
}

func (a *App) cancelCloudflareUnderAttackLocked(ctx context.Context, w http.ResponseWriter, api cloudflareUnderAttackAPI, zoneID string, actor identity) error {
	row, exists, e := a.readCloudflareUnderAttackRow(ctx, a.db, zoneID)
	if e != nil {
		return e
	}
	if !exists {
		return cloudflareUnderAttackNotOnError(zoneID)
	}
	current, e := cloudflareUnderAttackRead(ctx, api, zoneID)
	if e != nil {
		return a.cloudflareUnderAttackFailure(ctx, zoneID, e)
	}
	row.current = current
	if e = a.restoreCloudflareUnderAttackAt(ctx, api, row); e != nil {
		return a.cloudflareUnderAttackFailure(ctx, zoneID, e)
	}
	if e = a.finishCloudflareUnderAttackCancel(ctx, zoneID, actor.Username); e != nil {
		return e
	}
	return a.respondCloudflareConnectionView(ctx, w)
}

func (a *App) restoreCloudflareUnderAttackAt(ctx context.Context, api cloudflareUnderAttackAPI, row cloudflareUnderAttackRow) error {
	if row.current != cloudflareUnderAttackLevel {
		return nil
	}
	return cloudflareUnderAttackSet(ctx, api, row.zoneID, row.previousLevel)
}

func (a *App) settleCloudflareUnderAttackRow(ctx context.Context, row cloudflareUnderAttackRow) error {
	if !row.confirmed {
		return a.confirmCloudflareUnderAttack(ctx, row.zoneID, "system")
	}
	if row.lastError != "" {
		return a.clearCloudflareUnderAttackError(ctx, row.zoneID)
	}
	return nil
}

func (a *App) applyCloudflareUnderAttackRow(ctx context.Context, api cloudflareUnderAttackAPI, row cloudflareUnderAttackRow) error {
	if row.current != cloudflareUnderAttackLevel {
		if e := cloudflareUnderAttackSet(ctx, api, row.zoneID, cloudflareUnderAttackLevel); e != nil {
			return a.cloudflareUnderAttackFailure(ctx, row.zoneID, e)
		}
	}
	return a.settleCloudflareUnderAttackRow(ctx, row)
}

func (a *App) reconcileDueCloudflareUnderAttackRow(ctx context.Context, api cloudflareUnderAttackAPI, row cloudflareUnderAttackRow) error {
	if row.confirmed && row.current != cloudflareUnderAttackLevel {
		return nil
	}
	return a.applyCloudflareUnderAttackRow(ctx, api, row)
}

func (a *App) reconcileAllCloudflareUnderAttackRow(ctx context.Context, api cloudflareUnderAttackAPI, row cloudflareUnderAttackRow) error {
	return a.applyCloudflareUnderAttackRow(ctx, api, row)
}

func (a *App) restoreExpiredCloudflareUnderAttack(ctx context.Context, api cloudflareUnderAttackAPI, row cloudflareUnderAttackRow) (bool, error) {
	if row.expiresAt.After(time.Now()) {
		return false, nil
	}
	if e := a.restoreCloudflareUnderAttackAt(ctx, api, row); e != nil {
		return true, a.cloudflareUnderAttackFailure(ctx, row.zoneID, e)
	}
	return true, a.finishCloudflareUnderAttackRestore(ctx, row.zoneID, "system", "cloudflare.under_attack.restored")
}

func (a *App) processCloudflareUnderAttackRow(ctx context.Context, api cloudflareUnderAttackAPI, row cloudflareUnderAttackRow, next func(context.Context, cloudflareUnderAttackAPI, cloudflareUnderAttackRow) error) error {
	fresh, exists, e := a.readCloudflareUnderAttackRow(ctx, a.db, row.zoneID)
	if e != nil {
		return e
	}
	if !exists {
		return nil
	}
	row = fresh
	current, e := cloudflareUnderAttackRead(ctx, api, row.zoneID)
	if e != nil {
		return a.cloudflareUnderAttackFailure(ctx, row.zoneID, e)
	}
	row.current = current
	if expired, e := a.restoreExpiredCloudflareUnderAttack(ctx, api, row); e != nil || expired {
		return e
	}
	return next(ctx, api, row)
}

func (a *App) reconcileCloudflareUnderAttackList(ctx context.Context, api cloudflareUnderAttackAPI, rows []cloudflareUnderAttackRow, next func(context.Context, cloudflareUnderAttackAPI, cloudflareUnderAttackRow) error) error {
	var first error
	for _, row := range rows {
		if e := a.processCloudflareUnderAttackRow(ctx, api, row, next); e != nil {
			if first == nil {
				first = e
			}
			slog.WarnContext(ctx, "Cloudflare Under Attack switch could not be reconciled", "zone_id", row.zoneID, "error", e)
		}
	}
	return first
}

func (a *App) runCloudflareUnderAttackRows(ctx context.Context, rowsFn func(context.Context) ([]cloudflareUnderAttackRow, error), next func(context.Context, cloudflareUnderAttackAPI, cloudflareUnderAttackRow) error) error {
	token, configured, e := a.cloudflareConnectedToken(ctx)
	if e != nil || !configured {
		return e
	}
	rows, e := rowsFn(ctx)
	if e != nil || len(rows) == 0 {
		return e
	}
	api := cloudflareUnderAttackAPI{client: a.cloudflareClient(), token: token}
	return a.reconcileCloudflareUnderAttackList(ctx, api, rows, next)
}

func (a *App) runCloudflareUnderAttackDue(ctx context.Context) error {
	return a.runCloudflareUnderAttackRows(ctx, a.readCloudflareUnderAttackDueRows, a.reconcileDueCloudflareUnderAttackRow)
}

func (a *App) runCloudflareUnderAttackAll(ctx context.Context) error {
	return a.runCloudflareUnderAttackRows(ctx, a.readCloudflareUnderAttackAllRows, a.reconcileAllCloudflareUnderAttackRow)
}

func (a *App) tryCloudflareUnderAttackLock(ctx context.Context) (*pgxpool.Conn, bool, error) {
	conn, e := a.db.Acquire(ctx)
	if e != nil {
		return nil, false, e
	}
	var locked bool
	if e = conn.QueryRow(ctx, "SELECT pg_try_advisory_lock($1)", cloudflareUnderAttackLockKey).Scan(&locked); e != nil {
		conn.Release()
		return nil, false, e
	}
	if !locked {
		conn.Release()
		return nil, false, nil
	}
	return conn, true, nil
}

func (a *App) releaseCloudflareUnderAttackLock(ctx context.Context, conn *pgxpool.Conn) {
	unlockCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
	defer cancel()
	if _, e := conn.Exec(unlockCtx, "SELECT pg_advisory_unlock($1)", cloudflareUnderAttackLockKey); e != nil {
		slog.WarnContext(ctx, "Cloudflare Under Attack lock release failed", "error", e)
	}
	conn.Release()
}

func (a *App) restoreCloudflareUnderAttackForDisconnect(ctx context.Context, client *cloudflareAPIClient, token, actor string, rows []cloudflareUnderAttackRow) error {
	if len(rows) == 0 {
		return nil
	}
	api := cloudflareUnderAttackAPI{client: client, token: token}
	for _, row := range rows {
		current, e := cloudflareUnderAttackRead(ctx, api, row.zoneID)
		if e != nil {
			return cloudflareUnderAttackError(e)
		}
		row.current = current
		if e = a.restoreCloudflareUnderAttackAt(ctx, api, row); e != nil {
			return cloudflareUnderAttackError(e)
		}
		if e = a.finishCloudflareUnderAttackRestore(ctx, row.zoneID, actor, "cloudflare.under_attack.restored"); e != nil {
			return e
		}
	}
	return nil
}

func (a *App) reconcileCloudflareUnderAttack(ctx context.Context, run func(context.Context) error) error {
	work, cancel := context.WithTimeout(ctx, cloudflareBlocklistSyncTimeout)
	defer cancel()
	conn, locked, e := a.tryCloudflareUnderAttackLock(work)
	if e != nil || !locked {
		return e
	}
	defer a.releaseCloudflareUnderAttackLock(work, conn)
	return run(work)
}

func (a *App) reconcileCloudflareUnderAttackDue(ctx context.Context) error {
	return a.reconcileCloudflareUnderAttack(ctx, a.runCloudflareUnderAttackDue)
}

func (a *App) reconcileCloudflareUnderAttackAll(ctx context.Context) error {
	return a.reconcileCloudflareUnderAttack(ctx, a.runCloudflareUnderAttackAll)
}

// CloudflareUnderAttackWorker restores expired switches promptly and repairs
// drift while a switch is active every few minutes. A busy lock means another
// replica is doing the same work, which is safe to skip.
func (a *App) CloudflareUnderAttackWorker(ctx context.Context) {
	if !a.waitInitialized(ctx) {
		return
	}
	ticker := time.NewTicker(cloudflareUnderAttackTick)
	defer ticker.Stop()
	ticks := 0
	for ctx.Err() == nil {
		ticks++
		var e error
		if ticks%cloudflareUnderAttackDriftTks == 0 {
			e = a.reconcileCloudflareUnderAttackAll(ctx)
		} else {
			e = a.reconcileCloudflareUnderAttackDue(ctx)
		}
		if e != nil && ctx.Err() == nil {
			slog.WarnContext(ctx, "Cloudflare Under Attack reconciliation failed", "error", e)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func cloudflareEdgeUnderAttackAPI(a *App, m *http.ServeMux) {
	m.HandleFunc("PUT /api/cloudflare/under-attack", a.wrap(true, a.enableCloudflareUnderAttack))
	m.HandleFunc("DELETE /api/cloudflare/under-attack", a.wrap(true, a.cancelCloudflareUnderAttack))
}

func init() {
	registerRoutes(cloudflareEdgeUnderAttackAPI)
	cloudflareRequiredPermissions = append(cloudflareRequiredPermissions, cloudflarePermissionDef{
		Key: "zone_settings_edit", Name: "Zone → Zone Settings → Edit", Purpose: "Turn on Under Attack mode for a zone in an emergency.",
		templateKey: "zone_settings", templateType: "edit",
	})
}
