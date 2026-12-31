package app

func defaultTrafficSettings() TrafficSettings {
	return TrafficSettings{QueryKeys: []string{}, HeaderKeys: []string{}, JSONBodyKeys: []string{}, SampleEvery: 1, MaxPerMinute: 60, RetentionHours: 24}
}
