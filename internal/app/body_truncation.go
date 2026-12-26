package app

import (
	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/types"
)

// markTruncatedRequestBody sets INBOUND_DATA_ERROR on the transaction when the
// connector cut the inspected body at the policy body limit. The engine's
// body processors read the flag to accept a body the limit cut (the XML
// reader accepts a document that ends before its root element closes only
// then); the engine cannot set it itself here because the connector trims
// the body before writing it, one byte under the engine's own limit.
func markTruncatedRequestBody(tx types.Transaction) {
	accessor, ok := tx.(interface {
		Variables() plugintypes.TransactionVariables
	})
	if !ok {
		return
	}
	setter, ok := accessor.Variables().InboundDataError().(interface{ Set(string) })
	if !ok {
		return
	}
	setter.Set("1")
}
