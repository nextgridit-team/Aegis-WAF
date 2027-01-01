package main

import (
	"testing"

	"github.com/nextgridit-team/Aegis-WAF/internal/app"
)

func TestUpdateCheckCLIUsage(t *testing.T) {
	cases := []struct {
		args []string
		want int
	}{
		{args: []string{"-h"}, want: app.UpdateCheckExitFine},
		{args: []string{"--unknown"}, want: app.UpdateCheckExitError},
		{args: []string{"extra"}, want: app.UpdateCheckExitError},
	}
	for _, tc := range cases {
		if got := runUpdateCheck(tc.args); got != tc.want {
			t.Fatalf("runUpdateCheck(%v) = %d, want %d", tc.args, got, tc.want)
		}
	}
}
