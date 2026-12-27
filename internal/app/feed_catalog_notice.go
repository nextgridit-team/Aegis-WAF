package app

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"
)

// Catalogue change notices (#552): a successful sync names the rules it added
// or revised in its own result and records one audit event per changed rule.
// The change feed reads the audit trail, so a new rule is discoverable from a
// bounded cursor read without fetching the whole catalogue. Workspace
// catalogue rules carry no application, so the entries stay workspace-wide.

// catalogueChangeIDs maps a change list to the catalogue rule ids the sync
// result reports.
func catalogueChangeIDs(changes []catalogueRuleChange) []int64 {
	ids := make([]int64, 0, len(changes))
	for _, change := range changes {
		ids = append(ids, change.ID)
	}
	return ids
}

// auditCatalogueChanges records one audit event per added or revised rule in
// the sync's own transaction, so a failed sync leaves no notice behind.
func auditCatalogueChanges(ctx context.Context, tx pgx.Tx, actor string, feedID int64, changes catalogueChanges) error {
	for _, change := range changes.Added {
		if e := audit(ctx, tx, actor, "feed.rule_added", catalogueChangeResource(feedID, change)); e != nil {
			return e
		}
	}
	for _, change := range changes.Updated {
		if e := audit(ctx, tx, actor, "feed.rule_updated", catalogueChangeResource(feedID, change)); e != nil {
			return e
		}
	}
	return nil
}

// catalogueChangeResource names the source, catalogue id and stable entry id
// of one changed rule. The leading "feed:" form keeps the change feed from
// attributing the workspace-wide rule to an application.
func catalogueChangeResource(feedID int64, change catalogueRuleChange) string {
	return fmt.Sprintf("feed:%d rule:%d %s", feedID, change.ID, change.EntryID)
}
