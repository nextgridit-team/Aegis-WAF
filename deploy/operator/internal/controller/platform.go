package controller

import "context"

// PlatformProbe reports which platform the cluster is, so the Operator sets the
// chart's okd.enabled the way a person installing with Helm would.
type PlatformProbe interface {
	// IsOpenShift reports whether the cluster is OKD or OpenShift.
	IsOpenShift(ctx context.Context) (bool, error)
}
