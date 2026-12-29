package app

import (
	"errors"
	"strings"

	"github.com/jackc/pgx/v5"
)

// importRuleFeeds imports rule feed subscriptions. Catalogue content never
// travels in a bundle — it re-syncs from the source URL on schedule.
func (s *importScope) importRuleFeeds() error {
	for _, item := range s.bundle.RuleFeeds {
		if e := s.importRuleFeed(item); e != nil {
			return e
		}
	}
	return nil
}

// importRuleFeed imports one subscription: validate, upsert the feed row,
// then link any built-in key the bundle carries.
func (s *importScope) importRuleFeed(item exportRuleFeed) error {
	name, site, e := s.validateImportedRuleFeed(item)
	if e != nil {
		return e
	}
	id, created, e := s.upsertRuleFeed(item, name, site)
	if e != nil {
		return e
	}
	if created && site == 0 && (item.URL == communityFeedURL || item.URL == communityV1FeedURL) {
		if _, e = s.tx.Exec(s.ctx, "INSERT INTO built_in_rule_feeds(key,feed_id) VALUES('aegis-community',$1) ON CONFLICT(key) DO UPDATE SET feed_id=excluded.feed_id WHERE built_in_rule_feeds.feed_id IS NULL", id); e != nil {
			return e
		}
	}
	// A bundle carrying a built-in feed key links it when the target has
	// not already claimed that key with another feed.
	if item.BuiltIn != "" && item.BuiltIn != "aegis-community" {
		if _, e = s.tx.Exec(s.ctx, "INSERT INTO built_in_rule_feeds(key,feed_id) VALUES($1,$2) ON CONFLICT(key) DO UPDATE SET feed_id=excluded.feed_id WHERE built_in_rule_feeds.feed_id IS NULL", item.BuiltIn, id); e != nil {
			return e
		}
	}
	return nil
}

// validateImportedRuleFeed applies the feed API's field checks and resolves
// the optional site reference.
func (s *importScope) validateImportedRuleFeed(item exportRuleFeed) (string, int64, error) {
	name := strings.TrimSpace(item.Name)
	if len(name) < 1 || len(name) > 120 {
		return "", 0, invalid("provide a feed name of 1–120 bytes")
	}
	if _, e := feedURL(item.URL); e != nil {
		return "", 0, e
	}
	var site int64
	if item.Site != "" {
		id, ok := s.sites[item.Site]
		if !ok {
			return "", 0, invalid("rule feed references application '" + item.Site + "' that the bundle does not contain")
		}
		site = id
	}
	return name, site, nil
}

// upsertRuleFeed matches feeds on URL and site and returns the feed ID plus
// whether this import created it. The dashboard caps rule feeds at 20; a
// crafted bundle cannot exceed that cap either.
func (s *importScope) upsertRuleFeed(item exportRuleFeed, name string, site int64) (int64, bool, error) {
	var total int
	if e := s.tx.QueryRow(s.ctx, "SELECT count(*) FROM rule_feeds").Scan(&total); e != nil {
		return 0, false, e
	}
	if total >= 20 {
		return 0, false, apiError{409, "at most 20 rule feeds are supported"}
	}
	var id int64
	e := s.tx.QueryRow(s.ctx, "SELECT id FROM rule_feeds WHERE url=$1 AND coalesce(site_id,0)=$2", item.URL, site).Scan(&id)
	switch {
	case e == nil:
		s.report.record("rule_feeds", "skip", name, "catalogue content re-syncs from the source URL")
		return id, false, nil
	case errors.Is(e, pgx.ErrNoRows):
		if site == 0 {
			var exists bool
			if e = s.tx.QueryRow(s.ctx, "SELECT EXISTS(SELECT 1 FROM rule_feeds WHERE site_id IS NULL AND url=$1)", item.URL).Scan(&exists); e != nil {
				return 0, false, e
			}
			if exists {
				return 0, false, apiError{409, "this workspace source is already configured"}
			}
		}
		if e = s.tx.QueryRow(s.ctx, "INSERT INTO rule_feeds(name,url,site_id) VALUES($1,$2,nullif($3::bigint,0)) RETURNING id", name, item.URL, site).Scan(&id); e != nil {
			return 0, false, e
		}
		s.report.record("rule_feeds", "create", name, "catalogue content syncs from the source URL on schedule")
		return id, true, nil
	default:
		return 0, false, e
	}
}
