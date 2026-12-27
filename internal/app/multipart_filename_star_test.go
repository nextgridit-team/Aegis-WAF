package app

import (
	"slices"
	"testing"
)

// TestMultipartFilenameStarInspection pins the multipart file name guarantee
// in docs/request-framing.md: an RFC 5987 extended "filename*" parameter is
// decoded and inspected as the part's file name, and when a part carries both
// "filename" and "filename*" both readings are inspected, so a payload in
// either name is visible to the rules. A part named only through "filename*"
// is refused by multipart strict validation.
func TestMultipartFilenameStarInspection(t *testing.T) {
	t.Parallel()
	a, runtime, options := proseRuntime(t, "block", nil)
	for _, tc := range []struct {
		label       string
		disposition string
		wantBlock   bool
		wantRule    int
	}{
		{
			label:       "attack in the extended name",
			disposition: `form-data; name="file"; filename="report.txt"; filename*=UTF-8''a%27%20OR%201%3D1--%20.sql`,
			wantBlock:   true,
		},
		{
			label:       "attack in the plain name beside a benign extended name",
			disposition: `form-data; name="file"; filename="a' OR 1=1-- .sql"; filename*=UTF-8''report.txt`,
			wantBlock:   true,
		},
		{
			label:       "plain and extended names both benign",
			disposition: `form-data; name="file"; filename="report.txt"; filename*=UTF-8''caf%C3%A9.txt`,
			wantBlock:   false,
		},
		{
			label:       "extended name only",
			disposition: `form-data; name="file"; filename*=UTF-8''report.txt`,
			wantBlock:   true,
			wantRule:    200003,
		},
	} {
		t.Run(tc.label, func(t *testing.T) {
			result, blocked := inspectUpload(t, a, runtime, options, tc.disposition)
			if blocked != tc.wantBlock {
				t.Errorf("blocked=%v, want %v", blocked, tc.wantBlock)
			}
			if tc.wantRule != 0 && !slices.Contains(result.RuleIDs, tc.wantRule) {
				t.Errorf("rule ids %v, want %d", result.RuleIDs, tc.wantRule)
			}
		})
	}
}
