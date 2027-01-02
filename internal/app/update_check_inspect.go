package app

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type updateCheckQuerier interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
	QueryRow(context.Context, string, ...any) pgx.Row
}

// inspectUpdateCheck runs the read-only part of the check in one read-only
// transaction, so the inspection itself can write nothing.
func inspectUpdateCheck(ctx context.Context, pool *pgxpool.Pool, cfg Config, report *UpdateCheckReport) error {
	tx, e := pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if e != nil {
		return e
	}
	defer rollbackTx(ctx, tx, "update check inspection")
	if e = inspectUpdateCheckDatabase(ctx, tx, cfg, report); e != nil {
		return e
	}
	if e = collectUnknownSettings(ctx, tx, report); e != nil {
		return e
	}
	if e = tx.Rollback(ctx); e != nil && !errors.Is(e, pgx.ErrTxClosed) {
		return e
	}
	return nil
}

func inspectUpdateCheckDatabase(ctx context.Context, tx updateCheckQuerier, cfg Config, report *UpdateCheckReport) error {
	if e := inspectUpdateCheckPostgres(ctx, tx, report); e != nil {
		return e
	}
	if e := inspectUpdateCheckSchemaSteps(ctx, tx, report); e != nil {
		return e
	}
	if e := inspectUpdateCheckRights(ctx, tx, report); e != nil {
		return e
	}
	return inspectUpdateCheckFreeSpace(ctx, tx, cfg, report)
}

func inspectUpdateCheckPostgres(ctx context.Context, q updateCheckQuerier, report *UpdateCheckReport) error {
	var number int
	if e := q.QueryRow(ctx, "SELECT current_setting('server_version_num')::int").Scan(&number); e != nil {
		return e
	}
	recordUpdateCheckPostgresVersion(report, number/10000)
	return nil
}

// recordUpdateCheckPostgresVersion records the version findings for one major
// PostgreSQL release.
func recordUpdateCheckPostgresVersion(report *UpdateCheckReport, major int) {
	report.PostgresMajor = major
	if major < updateCheckMinPostgresMajor {
		report.Problems = append(report.Problems, fmt.Sprintf("PostgreSQL version %d is too old: this build needs PostgreSQL %d or newer (PostgreSQL %d is the supported deployment).", major, updateCheckMinPostgresMajor, updateCheckPGTargetMajor))
		return
	}
	if major < updateCheckPGTargetMajor {
		report.Attention = true
		report.Notes = append(report.Notes, fmt.Sprintf("PostgreSQL %d is older than the supported PostgreSQL %d; the update can proceed and upgrading PostgreSQL is recommended.", major, updateCheckPGTargetMajor))
	}
}

func inspectUpdateCheckSchemaSteps(ctx context.Context, q updateCheckQuerier, report *UpdateCheckReport) error {
	versions, e := parseSchemaVersions(schema)
	if e != nil {
		return fmt.Errorf("embedded schema: %w", e)
	}
	report.TargetSchema = versions[len(versions)-1]
	var present bool
	if e = q.QueryRow(ctx, "SELECT to_regclass('schema_version') IS NOT NULL").Scan(&present); e != nil {
		return e
	}
	if !present {
		report.NewDatabase = true
		report.PendingSteps = versions
		return nil
	}
	applied, e := readAppliedSchemaVersions(ctx, q)
	if e != nil {
		return e
	}
	report.CurrentSchema = 0
	for version := range applied {
		if version > report.CurrentSchema {
			report.CurrentSchema = version
		}
	}
	pending := []int{}
	for _, version := range versions {
		if !applied[version] {
			pending = append(pending, version)
		}
	}
	report.PendingSteps = pending
	return nil
}

func readAppliedSchemaVersions(ctx context.Context, q updateCheckQuerier) (map[int]bool, error) {
	rows, e := q.Query(ctx, "SELECT version FROM schema_version ORDER BY version")
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	applied := map[int]bool{}
	for rows.Next() {
		var version int
		if e = rows.Scan(&version); e != nil {
			return nil, e
		}
		applied[version] = true
	}
	return applied, rows.Err()
}

func inspectUpdateCheckRights(ctx context.Context, q updateCheckQuerier, report *UpdateCheckReport) error {
	var user, currentSchema string
	var createOK bool
	if e := q.QueryRow(ctx, "SELECT current_user, current_schema(), has_schema_privilege(current_schema(), 'CREATE')").Scan(&user, &currentSchema, &createOK); e != nil {
		return e
	}
	problems := []string{}
	if len(report.PendingSteps) > 0 && !createOK {
		problems = append(problems, "missing database rights: the database user cannot create objects in the current schema")
	}
	owners, tables, sequences, e := readTableRightsCounts(ctx, q, user, currentSchema)
	if e != nil {
		return e
	}
	if len(report.PendingSteps) > 0 && owners > 0 {
		problems = append(problems, fmt.Sprintf("missing database rights: the database user cannot alter %d table(s) in the current schema", owners))
	}
	if tables > 0 {
		problems = append(problems, fmt.Sprintf("missing database rights: the database user cannot read and write %d table(s) in the current schema", tables))
	}
	if sequences > 0 {
		problems = append(problems, fmt.Sprintf("missing database rights: the database user cannot use %d sequence(s) in the current schema", sequences))
	}
	if len(problems) == 0 {
		report.RightsLine = "okay"
		return nil
	}
	report.RightsLine = "missing rights"
	report.Problems = append(report.Problems, problems...)
	return nil
}

func readTableRightsCounts(ctx context.Context, q updateCheckQuerier, user, currentSchema string) (owners, tables, sequences int, err error) {
	e := q.QueryRow(ctx, `SELECT
  (SELECT count(*) FROM pg_tables t WHERE t.schemaname=$2
     AND NOT EXISTS (SELECT 1 FROM pg_roles r WHERE r.rolname=$1 AND r.rolsuper)
     AND NOT pg_has_role($1, t.tableowner, 'USAGE')),
  (SELECT count(*) FROM pg_tables t WHERE t.schemaname=$2
     AND (NOT has_table_privilege(format('%I.%I', t.schemaname, t.tablename), 'SELECT')
       OR NOT has_table_privilege(format('%I.%I', t.schemaname, t.tablename), 'INSERT')
       OR NOT has_table_privilege(format('%I.%I', t.schemaname, t.tablename), 'UPDATE')
       OR NOT has_table_privilege(format('%I.%I', t.schemaname, t.tablename), 'DELETE'))),
  (SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
     WHERE c.relkind='S' AND n.nspname=$2
     AND (NOT has_sequence_privilege(c.oid, 'USAGE')
       OR NOT has_sequence_privilege(c.oid, 'SELECT')
       OR NOT has_sequence_privilege(c.oid, 'UPDATE')))`, user, currentSchema).Scan(&owners, &tables, &sequences)
	return owners, tables, sequences, e
}

func inspectUpdateCheckFreeSpace(ctx context.Context, q updateCheckQuerier, cfg Config, report *UpdateCheckReport) error {
	if strings.TrimSpace(cfg.DatabaseVolumePath) == "" {
		report.FreeSpaceLine = "not checked (DATABASE_VOLUME_PATH is not set, so the database volume is not readable from this container)"
		return nil
	}
	total, free, ok := readVolumeSpace(cfg.DatabaseVolumePath)
	if !ok {
		report.FreeSpaceLine = "not checked (the configured database volume path is not readable from this container)"
		return nil
	}
	var size int64
	if e := q.QueryRow(ctx, "SELECT pg_database_size(current_database())").Scan(&size); e != nil {
		return e
	}
	needed := requiredUpdateHeadroomBytes(size)
	report.FreeSpaceLine = fmt.Sprintf("%s free of %s; at least %s needed (database size %s)", formatByteCount(free), formatByteCount(total), formatByteCount(needed), formatByteCount(size))
	if free < needed {
		report.Problems = append(report.Problems, fmt.Sprintf("not enough free space on the database volume: %s free, at least %s needed", formatByteCount(free), formatByteCount(needed)))
	}
	return nil
}

func requiredUpdateHeadroomBytes(databaseSize int64) int64 {
	need := databaseSize / updateCheckHeadroomFraction
	if need < updateCheckMinHeadroomBytes {
		need = updateCheckMinHeadroomBytes
	}
	return need
}

func formatByteCount(bytes int64) string {
	const (
		mib = 1 << 20
		gib = 1 << 30
	)
	if bytes >= gib {
		return fmt.Sprintf("%.1f GiB", float64(bytes)/float64(gib))
	}
	if bytes >= mib {
		return fmt.Sprintf("%.0f MiB", float64(bytes)/float64(mib))
	}
	return fmt.Sprintf("%d KiB", bytes/1024)
}
