package app

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"testing"
)

// bulkOrders builds a JSON bulk import with at most values leaf values,
// shaped like the efficacy corpus's bulk order import (six leaves per order).
func bulkOrders(values int) (string, error) {
	orders := make([]map[string]any, 0, values/6)
	for i := 0; i < values/6; i++ {
		orders = append(orders, map[string]any{"id": 100000 + i, "sku": fmt.Sprintf("SKU-%04d", i%997), "qty": i%7 + 1,
			"price": "19.99", "note": "standard restock", "warehouse": fmt.Sprintf("wh-%d", i%12)})
	}
	body, e := json.Marshal(map[string]any{"orders": orders})
	if e != nil {
		return "", e
	}
	return string(body), nil
}

// BenchmarkArgumentCount measures managed inspection of a benign JSON body by
// its number of leaf values, with the argument limit at its maximum (10000),
// to price a higher argument-limit default (#181).
func BenchmarkArgumentCount(b *testing.B) {
	a, runtime, options := decodeRuntime(b, "block", func(o *managedSignatureOptions) { o.ArgumentLimit = 10000 })
	ip := netip.MustParseAddr("203.0.113.4")
	for _, values := range []int{1000, 5000, 10000} {
		body, e := bulkOrders(values)
		if e != nil {
			b.Fatal(e)
		}
		b.Run(fmt.Sprintf("values-%d", values), func(b *testing.B) {
			b.SetBytes(int64(len(body)))
			for i := 0; i < b.N; i++ {
				r := decodeRequest("POST", "/api/v1/imports/orders/bulk", "application/json", body, nil)
				result, blocked, _ := a.inspectManaged(runtime, options, r, ip)
				if blocked {
					b.Fatalf("a benign bulk import must not block: %s %v", result.Inspection, result.RuleIDs)
				}
				// The proxy closes the forwarded body, which releases the
				// inspection slot a buffered body holds; without this the
				// 64-slot test pool runs dry and later calls fail closed.
				r.Body.Close()
			}
		})
	}
}
