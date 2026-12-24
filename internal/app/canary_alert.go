package app

import (
	"context"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// canaryTripMatches evaluates a canary_trip alert rule: it counts the
// access rows whose signals carry a canary trip in the window and, for the
// alert details, names the placements that were tripped. Revoked canaries
// keep naming their placement (revoke marks the row revoked for exactly this
// history), but revoked rows never trip again — matching happens on the
// compiled binding, which drops them at the next policy change. A deleted
// policy cascades its canary rows away, so the count stands alone when no
// row survives to name.
func canaryTripMatches(ctx context.Context, tx pgx.Tx, start, now time.Time, site int64) (int64, string, error) {
	var count int64
	if e := tx.QueryRow(ctx, "SELECT count(*) FROM access_logs WHERE at>$1 AND at<=$2 AND ($3=0 OR site_id=$3) AND EXISTS (SELECT 1 FROM jsonb_array_elements_text(signals) s WHERE s LIKE 'canary_trip:%')", start, now, site).Scan(&count); e != nil {
		return 0, "", e
	}
	if count < 1 {
		return count, "", nil
	}
	rows, e := tx.Query(ctx, "SELECT DISTINCT c.placement FROM access_logs a CROSS JOIN LATERAL jsonb_array_elements_text(a.signals) s JOIN canary_credentials c ON ('canary_trip:'||c.id)=s.value WHERE a.at>$1 AND a.at<=$2 AND ($3=0 OR a.site_id=$3) ORDER BY c.placement LIMIT 4", start, now, site)
	if e != nil {
		return 0, "", e
	}
	defer rows.Close()
	var placements []string
	for rows.Next() {
		var placement string
		if e = rows.Scan(&placement); e != nil {
			return 0, "", e
		}
		placements = append(placements, placement)
	}
	if e = rows.Err(); e != nil {
		return 0, "", e
	}
	details := "harvested canary credential used"
	if len(placements) > 0 {
		details += " from placement " + strings.Join(placements, ", ")
		if count > int64(len(placements)) && len(placements) == 4 {
			details += " (and more)"
		}
	}
	return count, details, nil
}
