package app

import (
	"context"
	"errors"
	"fmt"
	"sort"

	"github.com/jackc/pgx/v5"
)

// sequenceState is one PostgreSQL sequence position. A rolled-back transaction
// still advances sequences, so the trial records them and puts them back.
type sequenceState struct {
	Last   int64
	Called bool
}

type sequenceRestore struct {
	Name   string
	Before sequenceState
	Trial  sequenceState
}

func readUpdateCheckSequences(ctx context.Context, q updateCheckQuerier) (map[string]sequenceState, error) {
	rows, e := q.Query(ctx, `SELECT n.nspname, c.relname
FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
WHERE c.relkind='S' AND n.nspname=current_schema()
ORDER BY n.nspname, c.relname`)
	if e != nil {
		return nil, e
	}
	names := []string{}
	for rows.Next() {
		var namespace, name string
		if e = rows.Scan(&namespace, &name); e != nil {
			rows.Close()
			return nil, e
		}
		names = append(names, qualifiedSequence(namespace, name))
	}
	e = rows.Err()
	rows.Close()
	if e != nil {
		return nil, e
	}
	states := map[string]sequenceState{}
	for _, name := range names {
		state, e := readUpdateCheckSequenceState(ctx, q, name)
		if e != nil {
			return nil, e
		}
		states[name] = state
	}
	return states, nil
}

func qualifiedSequence(namespace, name string) string {
	return pgx.Identifier{namespace, name}.Sanitize()
}

func readUpdateCheckSequenceState(ctx context.Context, q updateCheckQuerier, quoted string) (sequenceState, error) {
	var state sequenceState
	if e := q.QueryRow(ctx, "SELECT last_value, is_called FROM "+quoted).Scan(&state.Last, &state.Called); e != nil {
		return state, e
	}
	return state, nil
}

// finishUpdateCheckTrial rolls the trial back first, then restores the
// sequences it advanced. A sequence another session moved meanwhile is left
// alone so a concurrent write can never be rewound into a duplicate id.
func finishUpdateCheckTrial(ctx context.Context, a *App, tx pgx.Tx, before map[string]sequenceState) ([]string, error) {
	restores, e := collectUpdateCheckSequenceRestores(ctx, tx, before)
	if rollbackErr := tx.Rollback(ctx); rollbackErr != nil && !errors.Is(rollbackErr, pgx.ErrTxClosed) {
		return nil, fmt.Errorf("roll back update check trial: %w", rollbackErr)
	}
	if e != nil {
		return nil, e
	}
	notes := []string{}
	for _, restore := range restores {
		note, e := applyUpdateCheckSequenceRestore(ctx, a, restore)
		if note != "" {
			notes = append(notes, note)
		}
		if e != nil {
			return notes, e
		}
	}
	return notes, nil
}

func collectUpdateCheckSequenceRestores(ctx context.Context, tx pgx.Tx, before map[string]sequenceState) ([]sequenceRestore, error) {
	names, e := updateCheckAdvancedSequenceCandidates(ctx, tx)
	if e != nil {
		return nil, e
	}
	out := []sequenceRestore{}
	for _, name := range names {
		beforeState, ok := before[name]
		if !ok {
			continue
		}
		trialState, e := readUpdateCheckSequenceState(ctx, tx, name)
		if e != nil {
			return nil, e
		}
		if trialState == beforeState {
			continue
		}
		out = append(out, sequenceRestore{Name: name, Before: beforeState, Trial: trialState})
	}
	return out, nil
}

// updateCheckAdvancedSequenceCandidates lists sequences the trial may have
// advanced: those of tables it inserted into (transaction statistics), plus
// the sequences of the tables the start-up seeds write. The second set still
// finds an advanced sequence when a failed start-up step rolled its
// subtransaction back and discarded its row counters.
func updateCheckAdvancedSequenceCandidates(ctx context.Context, tx pgx.Tx) ([]string, error) {
	names := map[string]bool{}
	inserted, e := readUpdateCheckInsertedSequences(ctx, tx)
	if e != nil {
		return nil, e
	}
	for _, name := range inserted {
		names[name] = true
	}
	startup, e := readUpdateCheckStartupSequences(ctx, tx)
	if e != nil {
		return nil, e
	}
	for _, name := range startup {
		names[name] = true
	}
	out := make([]string, 0, len(names))
	for name := range names {
		out = append(out, name)
	}
	sort.Strings(out)
	return out, nil
}

func readUpdateCheckStartupSequences(ctx context.Context, q updateCheckQuerier) ([]string, error) {
	rows, e := q.Query(ctx, `SELECT DISTINCT ns.nspname, seq.relname
FROM pg_class seq JOIN pg_namespace ns ON ns.oid=seq.relnamespace
WHERE seq.relkind='S' AND (
  EXISTS (SELECT 1 FROM pg_depend d JOIN pg_class t ON t.oid=d.refobjid JOIN pg_namespace tn ON tn.oid=t.relnamespace
    WHERE d.classid='pg_class'::regclass AND d.objid=seq.oid AND d.refclassid='pg_class'::regclass AND d.deptype IN ('a','i')
      AND tn.nspname=current_schema() AND t.relname=ANY($1::text[]))
  OR EXISTS (SELECT 1 FROM pg_depend d JOIN pg_attrdef ad ON ad.oid=d.objid JOIN pg_class t ON t.oid=ad.adrelid JOIN pg_namespace tn ON tn.oid=t.relnamespace
    WHERE d.classid='pg_attrdef'::regclass AND d.refclassid='pg_class'::regclass AND d.refobjid=seq.oid
      AND tn.nspname=current_schema() AND t.relname=ANY($1::text[]))
)
ORDER BY 1,2`, []string{"policies", "audit_events", "rule_catalog", "rule_feeds", "alert_rules", "rules"})
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	names := []string{}
	for rows.Next() {
		var namespace, name string
		if e = rows.Scan(&namespace, &name); e != nil {
			return nil, e
		}
		names = append(names, qualifiedSequence(namespace, name))
	}
	return names, rows.Err()
}

func readUpdateCheckInsertedSequences(ctx context.Context, q updateCheckQuerier) ([]string, error) {
	rows, e := q.Query(ctx, `WITH inserted AS (SELECT relid FROM pg_stat_xact_user_tables WHERE n_tup_ins > 0)
SELECT DISTINCT ns.nspname, seq.relname
FROM pg_class seq JOIN pg_namespace ns ON ns.oid=seq.relnamespace
WHERE seq.relkind='S' AND (
  EXISTS (SELECT 1 FROM pg_depend d JOIN inserted x ON x.relid=d.refobjid
    WHERE d.classid='pg_class'::regclass AND d.objid=seq.oid AND d.refclassid='pg_class'::regclass AND d.deptype IN ('a','i'))
  OR EXISTS (SELECT 1 FROM pg_depend d JOIN pg_attrdef ad ON ad.oid=d.objid JOIN inserted x ON x.relid=ad.adrelid
    WHERE d.classid='pg_attrdef'::regclass AND d.refclassid='pg_class'::regclass AND d.refobjid=seq.oid)
)
ORDER BY 1,2`)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	names := []string{}
	for rows.Next() {
		var namespace, name string
		if e = rows.Scan(&namespace, &name); e != nil {
			return nil, e
		}
		names = append(names, qualifiedSequence(namespace, name))
	}
	return names, rows.Err()
}

func applyUpdateCheckSequenceRestore(ctx context.Context, a *App, restore sequenceRestore) (string, error) {
	current, e := readUpdateCheckSequenceState(ctx, a.db, restore.Name)
	if e != nil {
		return "", e
	}
	if current != restore.Trial {
		return "A database sequence changed during the check; its value was left unchanged.", nil
	}
	if current == restore.Before {
		return "", nil
	}
	if _, e = a.db.Exec(ctx, "SELECT setval($1::regclass, $2, $3)", restore.Name, restore.Before.Last, restore.Before.Called); e != nil {
		return "", fmt.Errorf("restore database sequence after the trial: %w", e)
	}
	return "", nil
}
