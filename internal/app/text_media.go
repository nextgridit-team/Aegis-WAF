package app

import (
	"io"

	"github.com/corazawaf/coraza/v3/experimental/plugins"
	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
)

// textDocumentArgument is the POST argument that carries a CSV or TSV body.
const textDocumentArgument = "text_document"

// aegisTextBodyProcessor exposes a delimited-text body (CSV, TSV) as one POST
// argument, text_document, so every cell reaches the CRS argument detectors
// (SQLi, XSS, RCE, LFI, PHP, Java) exactly like a form field. Without it,
// Coraza falls back to the urlencoded reader: a file with no "=" becomes one
// argument name containing every line break, which 921150 refuses as header
// injection, while the cells themselves are never inspected as values
// (issue #182). One argument rather than one per record keeps a routine
// import (thousands of lines) inside the argument limit, and the body itself
// is already bounded by the policy's body limit, so cost stays linear in the
// body size with no per-record overhead.
type aegisTextBodyProcessor struct{}

func (aegisTextBodyProcessor) ProcessRequest(reader io.Reader, v plugintypes.TransactionVariables, _ plugintypes.BodyProcessorOptions) error {
	body, err := io.ReadAll(reader)
	if err != nil {
		return err
	}
	v.ArgsPost().Add(textDocumentArgument, string(body))
	return nil
}

func (aegisTextBodyProcessor) ProcessResponse(io.Reader, plugintypes.TransactionVariables, plugintypes.BodyProcessorOptions) error {
	return nil
}

// textMediaTypesDirectives defines the engine rule installed when the
// text_media_types setting is on. text/csv (RFC 4180) and
// text/tab-separated-values are documents, not markup smuggled into an opaque
// body. The rule accepts the media type so 920420 no longer refuses it and
// selects the engine text body processor, mirroring the XML rule 100002 and
// CRS 901370 (issue #182). Content-Type parameters are still checked by CRS
// 920470 as before.
func textMediaTypesDirectives(mode string) string {
	if mode != "on" {
		return ""
	}
	return `
SecRule REQUEST_HEADERS:Content-Type "@rx ^(text/(?:csv|tab-separated-values))(?:\s*;.*)?$" "id:100003,phase:1,pass,capture,t:none,t:lowercase,nolog,noauditlog,msg:'Enabling engine text body processor for CSV and TSV',ctl:requestBodyProcessor=AEGIS_TEXT,setvar:'tx.allowed_request_content_type=%{tx.allowed_request_content_type} |%{tx.1}|'"`
}

func init() {
	plugins.RegisterBodyProcessor("aegis_text", func() plugintypes.BodyProcessor {
		return aegisTextBodyProcessor{}
	})
}
