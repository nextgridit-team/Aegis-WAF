package app

import (
	"net/http"

	"github.com/corazawaf/coraza/v3/types"
)

// inspectXMLBody runs the XML/SOAP inspection on the inspected prefix.
func (d *managedInspection) inspectXMLBody(tx types.Transaction, inspected []byte) (bool, int) {
	if d.options.XMLInspection != "on" {
		return false, 0
	}
	finding, limit := inspectXML(tx, requestContentType(d.request), inspected, d.options.XMLInspectionStrict == "on")
	d.result.XML = finding
	if limit {
		d.result.Inspection = "xml_limit"
	}
	if (limit || (finding != nil && finding.blocks())) && d.options.Mode == "block" {
		return true, http.StatusForbidden
	}
	return false, 0
}
