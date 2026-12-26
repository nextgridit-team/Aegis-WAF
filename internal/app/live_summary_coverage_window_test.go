package app

import (
	"testing"
	"time"
)

// The loss window follows the answer's own data window, not the assembly
// clock, so a slow computation or clock offset cannot shift it.
func TestLiveSummaryCoverageFollowsDataWindow(t *testing.T) {
	a := &App{}
	at := time.Now().Add(-2 * time.Second)
	from := at.Add(-5 * time.Minute)
	a.loss.recordAt(from.Add(time.Second), 3, 0, 0)
	a.loss.recordAt(at.Add(time.Second), 7, 0, 0)
	data := &liveSummaryData{at: at, from: from, retentionHours: 24}
	got := a.liveSummaryCoveragePart(data)
	if got.LostEvents != 3 || got.LostByCause.QueueFull != 3 || got.Complete {
		t.Fatalf("coverage loss = %+v, want 3 losses at the window start only", got)
	}
}
