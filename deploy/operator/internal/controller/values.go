package controller

import (
	"helm.sh/helm/v3/pkg/chartutil"

	aegisv1alpha1 "github.com/nextgridit-team/Aegis-WAF/deploy/operator/api/v1alpha1"
)

// chartValues maps the AegisWAF settings onto the chart's values. Every value
// the Operator sets is a documented setting of deploy/helm/aegis-waf; the rest
// of the chart's defaults stay in place. okd.enabled follows the cluster
// platform: OKD and OpenShift assign their own user IDs under the restricted-v2
// policy, which the chart follows by leaving the fixed PostgreSQL user and
// group unset.
func chartValues(spec aegisv1alpha1.AegisWAFSpec, openShift bool) chartutil.Values {
	return chartutil.Values{
		"okd":     map[string]any{"enabled": openShift},
		"image":   map[string]any{"tag": spec.Image.Tag},
		"service": map[string]any{"type": spec.Service.Type},
		"postgres": map[string]any{
			"enabled":          spec.Postgres.PostgresEnabled(),
			"storage":          spec.Postgres.Storage,
			"storageClassName": spec.Postgres.StorageClassName,
		},
		"secrets": map[string]any{"existingSecret": spec.Secrets.ExistingSecret},
	}
}
