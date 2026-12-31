package app

import "github.com/prometheus/client_golang/prometheus"

// inspectionReservationGauges reports the replica's shared managed-signature
// inspection reservations. The inspection_saturation alert counts requests
// skipped because the pool was full; this gauge shows how much of the pool a
// workload or attack holds at scrape time.
func inspectionReservationGauges(a *App) []prometheus.Collector {
	return []prometheus.Collector{
		prometheus.NewGaugeFunc(prometheus.GaugeOpts{
			Name: "aegis_inspection_reservations_in_use",
			Help: "Shared managed-signature inspection reservations currently held on this replica, out of 64.",
		}, func() float64 { return float64(len(a.managedSlots)) }),
	}
}
