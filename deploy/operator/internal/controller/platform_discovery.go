package controller

import (
	"context"
	"fmt"

	"k8s.io/client-go/discovery"
	"k8s.io/client-go/rest"
)

// openShiftSecurityGroup is the API group OKD and OpenShift serve for their
// security context constraint policy, which plain Kubernetes does not have.
const openShiftSecurityGroup = "security.openshift.io"

// DiscoveryPlatform asks the API server which API groups it serves. API
// discovery is readable by every authenticated user, so the check needs no
// right of its own.
type DiscoveryPlatform struct {
	discovery discovery.DiscoveryInterface
}

// NewDiscoveryPlatform returns a probe over the API discovery client of the
// cluster.
func NewDiscoveryPlatform(config *rest.Config) (*DiscoveryPlatform, error) {
	client, err := discovery.NewDiscoveryClientForConfig(config)
	if err != nil {
		return nil, fmt.Errorf("create the API discovery client: %w", err)
	}
	return &DiscoveryPlatform{discovery: client}, nil
}

// IsOpenShift reports whether the cluster serves the OKD and OpenShift
// security API group.
func (p *DiscoveryPlatform) IsOpenShift(_ context.Context) (bool, error) {
	groups, err := p.discovery.ServerGroups()
	if err != nil {
		return false, fmt.Errorf("read the API groups of the cluster: %w", err)
	}
	for _, group := range groups.Groups {
		if group.Name == openShiftSecurityGroup {
			return true, nil
		}
	}
	return false, nil
}
