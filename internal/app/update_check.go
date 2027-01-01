package app

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// UpdateCheckResult is the plain-word outcome of a pre-update check.
type UpdateCheckResult string

const (
	// UpdateCheckFine means the update starts cleanly and changes nothing.
	UpdateCheckFine UpdateCheckResult = "fine"
	// UpdateCheckLookFirst means the update can proceed but changes stored
	// policies or settings that deserve a look before updating.
	UpdateCheckLookFirst UpdateCheckResult = "look at this first"
	// UpdateCheckDoNotUpdate means a start-up step would fail or a prerequisite
	// is missing.
	UpdateCheckDoNotUpdate UpdateCheckResult = "do not update"
)

const (
	// UpdateCheckExitFine is the exit code for a fine result.
	UpdateCheckExitFine = 0
	// UpdateCheckExitLookFirst is the exit code for look at this first.
	UpdateCheckExitLookFirst = 1
	// UpdateCheckExitDoNotUpdate is the exit code for do not update.
	UpdateCheckExitDoNotUpdate = 2
	// UpdateCheckExitError is the exit code when the check itself could not run.
	UpdateCheckExitError = 3
)

const (
	updateCheckMinPostgresMajor = 15
	updateCheckPGTargetMajor    = 18
	updateCheckHeadroomFraction = 4
	updateCheckMinHeadroomBytes = 256 << 20
	updateCheckTrialLockTimeout = "30s"
)

// UpdateCheckReport is everything a pre-update check found. It never carries a
// secret, address or host name.
type UpdateCheckReport struct {
	Result          UpdateCheckResult
	CurrentSchema   int
	TargetSchema    int
	NewDatabase     bool
	PendingSteps    []int
	PostgresMajor   int
	RightsLine      string
	FreeSpaceLine   string
	Elapsed         time.Duration
	Failed          bool
	Attention       bool
	ExpectedTime    string
	PolicyChanges   []PolicyChange
	UnknownSettings []UnknownSetting
	Problems        []string
	Notes           []string
}

// PolicyChange describes one policy whose rules or settings an update changes.
type PolicyChange struct {
	ID             int64
	Name           string
	AddedPolicy    bool
	RemovedPolicy  bool
	RulesBefore    int
	RulesAfter     int
	AddedRuleIDs   []int64
	RemovedRuleIDs []int64
	Settings       []SettingChange
}

// SettingChange is one setting path and its safe before and after rendering.
type SettingChange struct {
	Path   string
	Before string
	After  string
}

// UnknownSetting names stored keys this build no longer recognises. Values are
// never included.
type UnknownSetting struct {
	Scope string
	ID    int64
	Name  string
	Paths []string
}

// UpdateCheckExitCode maps a result to its script exit code.
func UpdateCheckExitCode(result UpdateCheckResult) int {
	switch result {
	case UpdateCheckLookFirst:
		return UpdateCheckExitLookFirst
	case UpdateCheckDoNotUpdate:
		return UpdateCheckExitDoNotUpdate
	default:
		return UpdateCheckExitFine
	}
}

// LoadUpdateCheckConfig builds the configuration the update check needs from
// the deployment environment, or from an explicit database URL. It clears the
// filesystem side-effect settings so a check never opens a spool or cache.
func LoadUpdateCheckConfig(databaseURL string) (Config, error) {
	if strings.TrimSpace(databaseURL) != "" {
		return updateCheckConfigFromURL(strings.TrimSpace(databaseURL))
	}
	cfg, e := LoadConfig()
	if e != nil {
		return cfg, e
	}
	cfg.SnapshotCacheFile = ""
	cfg.AccessSpoolDir = ""
	return cfg, nil
}

func updateCheckConfigFromURL(databaseURL string) (Config, error) {
	cfg := Config{DatabaseURL: databaseURL, KeyID: env("ENCRYPTION_KEY_ID", "primary")}
	cfg.DatabaseVolumePath = env("DATABASE_VOLUME_PATH", "")
	if cfg.DatabaseVolumePath != "" && !filepath.IsAbs(cfg.DatabaseVolumePath) {
		return cfg, errors.New("DATABASE_VOLUME_PATH must be an absolute path")
	}
	value, e := secret("ENCRYPTION_KEY")
	if e != nil {
		return cfg, e
	}
	if value != "" {
		if cfg.Key, e = decodeEncryptionKey(value); e != nil {
			return cfg, e
		}
	}
	previous, e := secret("ENCRYPTION_KEY_PREVIOUS")
	if e != nil {
		return cfg, e
	}
	if cfg.PreviousKeys, e = parsePreviousKeys(previous, cfg.KeyID); e != nil {
		return cfg, e
	}
	return cfg, nil
}

// CheckUpdate inspects the database and tries the start-up path in a rolled-back
// transaction. It returns an error only when the inspection itself cannot run;
// a start-up step that would fail is reported as "do not update".
func CheckUpdate(ctx context.Context, cfg Config) (UpdateCheckReport, error) {
	report := UpdateCheckReport{}
	a, e := New(ctx, cfg)
	if e != nil {
		return report, errors.New(SanitizeUpdateCheckText(e.Error(), cfg))
	}
	defer a.Close()
	if e = inspectUpdateCheck(ctx, a.db, cfg, &report); e != nil {
		if isUpdateCheckPermissionDenied(e) {
			report.Failed = true
			report.RightsLine = "missing rights"
			report.Problems = append(report.Problems, "missing database rights: "+SanitizeUpdateCheckText(e.Error(), cfg))
			finalizeUpdateCheckReport(&report)
			return report, nil
		}
		return report, errors.New(SanitizeUpdateCheckText(e.Error(), cfg))
	}
	if report.RightsLine == "missing rights" {
		report.Failed = true
		finalizeUpdateCheckReport(&report)
		return report, nil
	}
	checkUpdateSealedMaterial(ctx, cfg, a.db, &report)
	if e = runUpdateCheckTrial(ctx, a, cfg, &report); e != nil {
		return report, errors.New(SanitizeUpdateCheckText(e.Error(), cfg))
	}
	finalizeUpdateCheckReport(&report)
	return report, nil
}

func checkUpdateSealedMaterial(ctx context.Context, cfg Config, pool *pgxpool.Pool, report *UpdateCheckReport) {
	if len(cfg.Key) != 32 {
		report.Notes = append(report.Notes, "The encryption key check was not run: no encryption key is configured.")
		return
	}
	if report.NewDatabase {
		return
	}
	if e := verifySealedMaterial(ctx, cfg, pool); e != nil {
		report.Problems = append(report.Problems, "the start-up trial would fail: "+SanitizeUpdateCheckText(e.Error(), cfg))
	}
}

func runUpdateCheckTrial(ctx context.Context, a *App, cfg Config, report *UpdateCheckReport) (retErr error) {
	tx, e := a.db.Begin(ctx)
	if e != nil {
		return e
	}
	beforeSeq, e := readUpdateCheckSequences(ctx, tx)
	if e != nil {
		rollbackTx(context.WithoutCancel(ctx), tx, "update check trial")
		return e
	}
	defer func() {
		notes, restoreErr := finishUpdateCheckTrial(context.WithoutCancel(ctx), a, tx, beforeSeq)
		report.Notes = append(report.Notes, notes...)
		if retErr == nil {
			retErr = restoreErr
		}
	}()
	if e = prepareUpdateCheckTrial(ctx, tx); e != nil {
		return e
	}
	before, e := readStoredPolicyRows(ctx, tx)
	if e != nil {
		return e
	}
	start := time.Now()
	if initErr := withUpdateCheckSavepoint(ctx, tx, "update_check_initialize", func() error {
		if e := a.initializeTx(ctx, tx); e != nil {
			return e
		}
		return backfillCommunitySelectionMoved(ctx, tx)
	}); initErr != nil {
		report.Failed = true
		report.Elapsed = time.Since(start)
		recordUpdateCheckTrialFailure(report, cfg, "the start-up database steps failed", initErr)
		return nil
	}
	if snapshotErr := a.runUpdateCheckSnapshot(ctx, tx); snapshotErr != nil {
		report.Failed = true
		recordUpdateCheckTrialFailure(report, cfg, "the start-up configuration load failed", snapshotErr)
	} else {
		simulateUpdateCheckFollowSync(ctx, a, tx, cfg, report)
	}
	after, e := readStoredPolicyRows(ctx, tx)
	if e != nil {
		return e
	}
	report.PolicyChanges = diffStoredPolicies(before, after)
	report.Elapsed = time.Since(start)
	return nil
}

func prepareUpdateCheckTrial(ctx context.Context, tx pgx.Tx) error {
	if _, e := tx.Exec(ctx, "SET LOCAL statement_timeout = 0"); e != nil {
		return e
	}
	_, e := tx.Exec(ctx, "SET LOCAL lock_timeout = '"+updateCheckTrialLockTimeout+"'")
	return e
}

func (a *App) runUpdateCheckSnapshot(ctx context.Context, tx pgx.Tx) error {
	return withUpdateCheckSavepoint(ctx, tx, "update_check_snapshot", func() error {
		var version int64
		if e := tx.QueryRow(ctx, "SELECT version FROM config_version WHERE id").Scan(&version); e != nil {
			return e
		}
		_, e := a.buildSnapshot(ctx, tx, version)
		return e
	})
}

func simulateUpdateCheckFollowSync(ctx context.Context, a *App, tx pgx.Tx, cfg Config, report *UpdateCheckReport) {
	e := withUpdateCheckSavepoint(ctx, tx, "update_check_follow", func() error {
		return a.simulateFollowSync(ctx, tx)
	})
	if e != nil {
		report.Notes = append(report.Notes, "The first community rule sync could not be simulated: "+SanitizeUpdateCheckText(e.Error(), cfg))
	}
}

func withUpdateCheckSavepoint(ctx context.Context, tx pgx.Tx, name string, fn func() error) error {
	if _, e := tx.Exec(ctx, "SAVEPOINT "+name); e != nil {
		return e
	}
	err := fn()
	if err == nil {
		_, e := tx.Exec(ctx, "RELEASE SAVEPOINT "+name)
		return e
	}
	if _, e := tx.Exec(ctx, "ROLLBACK TO SAVEPOINT "+name); e != nil {
		return errors.Join(err, fmt.Errorf("rollback savepoint %s: %w", name, e))
	}
	if _, e := tx.Exec(ctx, "RELEASE SAVEPOINT "+name); e != nil {
		return errors.Join(err, fmt.Errorf("release savepoint %s: %w", name, e))
	}
	return err
}

func recordUpdateCheckTrialFailure(report *UpdateCheckReport, cfg Config, prefix string, err error) {
	message := SanitizeUpdateCheckText(err.Error(), cfg)
	if isUpdateCheckPermissionDenied(err) {
		report.Problems = append(report.Problems, "missing database rights: "+message)
		return
	}
	report.Problems = append(report.Problems, prefix+": "+message)
}

func isUpdateCheckPermissionDenied(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "42501"
}

func finalizeUpdateCheckReport(report *UpdateCheckReport) {
	if report.Failed {
		report.ExpectedTime = "not measured (the start-up trial failed)"
	} else {
		report.ExpectedTime = formatExpectedUpdateTime(report.Elapsed)
	}
	switch {
	case len(report.Problems) > 0:
		report.Result = UpdateCheckDoNotUpdate
	case len(report.PolicyChanges) > 0 || len(report.UnknownSettings) > 0 || report.Attention:
		report.Result = UpdateCheckLookFirst
	default:
		report.Result = UpdateCheckFine
	}
}

// simulateFollowSync runs the first official-feed reconciliation a follower
// would get right after start, inside the caller's transaction, so a policy
// whose rules the sync would narrow is reported before the update.
func (a *App) simulateFollowSync(ctx context.Context, tx pgx.Tx) error {
	var feedID *int64
	e := tx.QueryRow(ctx, "SELECT feed_id FROM built_in_rule_feeds WHERE key='aegis-community'").Scan(&feedID)
	if errors.Is(e, pgx.ErrNoRows) || feedID == nil {
		if errors.Is(e, pgx.ErrNoRows) {
			return nil
		}
		return e
	}
	var exists bool
	if e = tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM rule_feeds WHERE id=$1)", *feedID).Scan(&exists); e != nil || !exists {
		return e
	}
	_, e = a.followCommunityPolicies(ctx, tx, *feedID)
	return e
}
