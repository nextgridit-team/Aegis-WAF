package app

import "github.com/prometheus/client_golang/prometheus"

var (
	storageSizeDesc              = prometheus.NewDesc("aegis_database_size_bytes", "Size of the current PostgreSQL database, sampled on the log-maintenance cycle.", nil, nil)
	storageVolumeTotalDesc       = prometheus.NewDesc("aegis_database_volume_total_bytes", "Total bytes of the configured database volume filesystem; absent when the volume is not readable.", nil, nil)
	storageVolumeFreeDesc        = prometheus.NewDesc("aegis_database_volume_free_bytes", "Available bytes on the configured database volume filesystem; absent when the volume is not readable.", nil, nil)
	storageVolumeUsedPercentDesc = prometheus.NewDesc("aegis_database_volume_used_percent", "Percent of the configured database volume filesystem in use; absent when the volume is not readable.", nil, nil)
	storageGrowthDesc            = prometheus.NewDesc("aegis_database_growth_bytes_per_hour", "Database growth per hour measured over the last hour of samples; absent until enough samples exist.", nil, nil)
	storageForecastDesc          = prometheus.NewDesc("aegis_database_expected_full_hours", "Hours until the configured database volume is full at the measured growth rate; absent without readable free space or upward growth.", nil, nil)
)

// storageCollector exposes the newest shared storage sample. It reads only the
// in-memory snapshot the log-maintenance worker refreshes, so a scrape never
// waits on the database; volume series are omitted while free space is
// unavailable rather than reported as zero.
type storageCollector struct{ app *App }

func newStorageCollector(a *App) prometheus.Collector {
	return storageCollector{app: a}
}

func (c storageCollector) Describe(ch chan<- *prometheus.Desc) {
	for _, desc := range []*prometheus.Desc{storageSizeDesc, storageVolumeTotalDesc, storageVolumeFreeDesc, storageVolumeUsedPercentDesc, storageGrowthDesc, storageForecastDesc} {
		ch <- desc
	}
}

func (c storageCollector) Collect(ch chan<- prometheus.Metric) {
	status := c.app.storageSnapshot.Load()
	if status == nil {
		return
	}
	ch <- prometheus.MustNewConstMetric(storageSizeDesc, prometheus.GaugeValue, float64(status.DatabaseBytes))
	collectStorageVolume(ch, status)
	if status.GrowthBytesPerHour != nil {
		ch <- prometheus.MustNewConstMetric(storageGrowthDesc, prometheus.GaugeValue, *status.GrowthBytesPerHour)
	}
	if status.ExpectedFullHours != nil {
		ch <- prometheus.MustNewConstMetric(storageForecastDesc, prometheus.GaugeValue, *status.ExpectedFullHours)
	}
}

func collectStorageVolume(ch chan<- prometheus.Metric, status *storageStatus) {
	if status.Volume != storageVolumeAvailable {
		return
	}
	if status.VolumeTotalBytes != nil {
		ch <- prometheus.MustNewConstMetric(storageVolumeTotalDesc, prometheus.GaugeValue, float64(*status.VolumeTotalBytes))
	}
	if status.VolumeFreeBytes != nil {
		ch <- prometheus.MustNewConstMetric(storageVolumeFreeDesc, prometheus.GaugeValue, float64(*status.VolumeFreeBytes))
	}
	if status.UsedPercent != nil {
		ch <- prometheus.MustNewConstMetric(storageVolumeUsedPercentDesc, prometheus.GaugeValue, *status.UsedPercent)
	}
}
