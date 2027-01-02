package app

import (
	"net/http"
	"regexp"

	"github.com/corazawaf/coraza/v3/types"
)

// waiverModes builds the confirmation families and options for one request:
// prose confirmation with the set-derived command and mail patterns, and the
// other confirmation switches the managed inspection options enable.
func (d *managedInspection) waiverModes(inspected []byte) waiverModes {
	proseConfirm := d.options.ProseConfirmation == "on" && d.runtime.HasBlockingRule
	// The set-derived command and mail patterns ride the shared runtime
	// ungated (every policy with this engine key sees the same set), so the
	// prose gate main's compile-time runtime fields carried applies here,
	// per transaction: with prose confirmation off, the sentence and mail
	// confirmations that lean on those patterns stay off too.
	var unixCommands map[int]*regexp.Regexp
	var mailHeaders *regexp.Regexp
	var windowsCommands map[int]*regexp.Regexp
	if proseConfirm {
		unixCommands, mailHeaders, windowsCommands = d.runtime.UnixCommands, d.runtime.MailHeaders, d.runtime.WindowsCommands
	}
	return waiverModes{
		prose:               proseConfirm,
		decoded:             proseConfirm && d.options.ProseDecoded == "on",
		unixCommands:        unixCommands,
		mailHeaders:         mailHeaders,
		structured:          d.options.structuredText(),
		graphql:             d.options.GraphQLConfirmation == "on" && d.runtime.HasBlockingRule,
		graphqlLiterals:     d.runtime.HasBlockingRule,
		body:                inspected,
		files:               d.runtime.Set.Files,
		declarations:        requestDeclarationWaivers(d.request),
		markup:              d.options.MarkupConfirmation == "on",
		xmlDocuments:        d.options.XMLDocumentConfirmation == "on",
		xmlDocumentLiterals: d.runtime.HasBlockingRule,
		uploads:             d.options.UploadNames == "on",
		images:              d.options.ImageConfirmation == "on",
		templates:           d.options.TemplateConfirmation == "on",
		odata:               d.options.odataLiteralLimit(),
		domains:             d.options.DomainConfirmation == "on",
		windowsCommands:     windowsCommands,
		jsonSQL:             d.runtime.JSONSQL,
		pathArguments:       d.pathArguments,
	}
}

// decideThreshold applies the per-transaction threshold decision that
// replaces the engine's own 949110 block for every policy now that engines
// are shared: the engine compiles 949110 as pass unconditionally (the
// engine is shared across tuning, so the denial cannot live in it), CRS
// computes and logs the anomaly score, and the threshold set above (before
// any phase-1 rule ran) makes 949110's match carry this policy's limit.
// With no confirmation switch enabled no weight is waived, so the decision
// is exactly the engine's own deny. It returns the outcome so the literal
// pass can examine the confirmed values.
func (d *managedInspection) decideThreshold(tx types.Transaction, inspected []byte) (waiverOutcome, bool, int) {
	if !d.runtime.HasBlockingRule {
		return waiverOutcome{}, false, 0
	}
	score, scoreKnown := inboundAnomalyScore(tx)
	if scoreKnown {
		d.result.AnomalyScore = score
		d.result.AnomalyScoreKnown = true
	}
	modes := d.waiverModes(inspected)
	evaluated, block, outcome := proseDecision(tx, d.options.Threshold, modes)
	d.result.ProseWaived = outcome.waived
	d.result.SearchWaived = outcome.searchWaived
	d.result.PlaceholderWaived = outcome.quotedWaived
	d.result.GraphQLWaived = outcome.graphqlWaived
	d.result.RichTextWaived = outcome.richTextWaived
	d.result.FieldDeclarationWaivers = outcome.declarationWaivers
	d.result.MarkupWaived = outcome.markupWaived
	d.result.XMLDocumentWaived = outcome.xmlDocumentWaived
	d.result.ImageWaived = outcome.imageWaived
	d.result.ODataWaived = outcome.odataWaived
	d.result.DomainWaived = outcome.domainWaived
	d.result.TemplateWaived = outcome.templateWaived
	d.result.belowThreshold = evaluated && !block
	if block && d.options.Mode == "block" {
		return outcome, true, http.StatusForbidden
	}
	return outcome, false, 0
}
