package app

import (
	"context"
	"crypto/tls"
	"sort"

	"github.com/jackc/pgx/v5"
)

// snapshotSection is one builder of a candidate snapshot (#407). Each area
// registers its builder from init in the file that owns its data, with the
// order its section needs relative to the others, so adding a snapshot
// section touches only that area's file and no shared list.
type snapshotSection struct {
	order int
	name  string
	build func(*App, context.Context, pgx.Tx, *snapshot) error
}

var snapshotSections []snapshotSection

// registerSnapshotSection adds one section builder to the snapshot build.
// Orders are spaced by ten so a later section can sit between existing ones.
func registerSnapshotSection(order int, name string, build func(*App, context.Context, pgx.Tx, *snapshot) error) {
	snapshotSections = append(snapshotSections, snapshotSection{order: order, name: name, build: build})
}

// appSnapshotSection adapts a section loader that needs no App receiver, and
// snapshotWiringSection adapts one that only wires loaded state, so each
// registers from its own file without new imports.
func appSnapshotSection(build func(context.Context, pgx.Tx, *snapshot) error) func(*App, context.Context, pgx.Tx, *snapshot) error {
	return func(_ *App, ctx context.Context, tx pgx.Tx, next *snapshot) error {
		return build(ctx, tx, next)
	}
}

func snapshotWiringSection(wire func(*snapshot)) func(*App, context.Context, pgx.Tx, *snapshot) error {
	return func(_ *App, _ context.Context, _ pgx.Tx, next *snapshot) error {
		wire(next)
		return nil
	}
}

// orderedSnapshotSections returns the registered builders in their declared
// order; sorting a copy leaves the registration slice untouched.
func orderedSnapshotSections() []snapshotSection {
	sections := append([]snapshotSection(nil), snapshotSections...)
	sort.SliceStable(sections, func(i, j int) bool { return sections[i].order < sections[j].order })
	return sections
}

// buildSnapshot compiles a complete candidate without committing database state
// or changing the active pointer. Refresh and offline simulation share it.
func (a *App) buildSnapshot(ctx context.Context, tx pgx.Tx, version int64) (*snapshot, error) {
	next := &snapshot{version: version, routes: map[string]*route{}, certificates: map[int64]*tls.Certificate{}, rulePool: newRuleCompilePool()}
	for _, section := range orderedSnapshotSections() {
		if e := section.build(a, ctx, tx, next); e != nil {
			return nil, e
		}
	}
	return next, nil
}
