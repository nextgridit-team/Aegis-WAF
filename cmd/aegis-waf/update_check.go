package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/nextgridit-team/Aegis-WAF/internal/app"
)

const (
	updateCheckUsage   = "usage: aegis-waf update-check [-database-url <url>]"
	updateCheckTimeout = 5 * time.Minute
)

// runUpdateCheck prints what an update would change for this installation and
// returns the script exit code: 0 fine, 1 look at this first, 2 do not update,
// 3 the check could not run.
func runUpdateCheck(args []string) int {
	fs := flag.NewFlagSet("update-check", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	database := fs.String("database-url", "", "PostgreSQL connection string (defaults to the deployment database settings)")
	if e := fs.Parse(args); e != nil {
		if errors.Is(e, flag.ErrHelp) {
			return writeUpdateCheckLine(updateCheckUsage, app.UpdateCheckExitFine)
		}
		return writeUpdateCheckLine(updateCheckUsage, app.UpdateCheckExitError)
	}
	if fs.NArg() != 0 {
		return writeUpdateCheckLine(updateCheckUsage, app.UpdateCheckExitError)
	}
	cfg, e := app.LoadUpdateCheckConfig(*database)
	if e != nil {
		return writeUpdateCheckLine("update-check: cannot read the deployment configuration: "+app.SanitizeUpdateCheckText(e.Error(), app.Config{}), app.UpdateCheckExitError)
	}
	ctx, cancel := context.WithTimeout(context.Background(), updateCheckTimeout)
	defer cancel()
	report, e := app.CheckUpdate(ctx, cfg)
	if e != nil {
		return writeUpdateCheckLine("update-check: the database could not be checked: "+app.SanitizeUpdateCheckText(e.Error(), cfg), app.UpdateCheckExitError)
	}
	text := app.SanitizeUpdateCheckText(app.RenderUpdateCheck(report), cfg)
	if _, e = fmt.Print(text); e != nil {
		return app.UpdateCheckExitError
	}
	return app.UpdateCheckExitCode(report.Result)
}

// writeUpdateCheckLine writes one line to stderr and returns the exit code for
// a failure to write.
func writeUpdateCheckLine(line string, code int) int {
	if _, e := fmt.Fprintln(os.Stderr, line); e != nil {
		return app.UpdateCheckExitError
	}
	return code
}
