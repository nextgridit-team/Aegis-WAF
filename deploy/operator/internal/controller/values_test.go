package controller

import (
	"strings"
	"testing"

	"helm.sh/helm/v3/pkg/chart"
	"helm.sh/helm/v3/pkg/chart/loader"
	"helm.sh/helm/v3/pkg/chartutil"
	"helm.sh/helm/v3/pkg/engine"
	"sigs.k8s.io/yaml"

	aegisv1alpha1 "github.com/nextgridit-team/Aegis-WAF/deploy/operator/api/v1alpha1"
)

// testChart loads the chart the Operator ships from deploy/helm/aegis-waf.
func testChart(t *testing.T) *chart.Chart {
	t.Helper()
	loaded, err := loader.Load("../../../helm/aegis-waf")
	if err != nil {
		t.Fatalf("load the chart: %v", err)
	}
	return loaded
}

// renderChart renders the chart with the given values after checking them
// against the chart's values.schema.json, as Helm does on install and upgrade.
func renderChart(t *testing.T, chrt *chart.Chart, values chartutil.Values) map[string]string {
	t.Helper()
	options := chartutil.ReleaseOptions{Name: ReleaseName, Namespace: "aegis-waf", Revision: 1, IsInstall: true}
	renderValues, err := chartutil.ToRenderValuesWithSchemaValidation(chrt, values, options, chartutil.DefaultCapabilities, false)
	if err != nil {
		t.Fatalf("chart values do not satisfy values.schema.json: %v", err)
	}
	rendered, err := engine.Render(chrt, renderValues)
	if err != nil {
		t.Fatalf("render the chart: %v", err)
	}
	return rendered
}

// splitDocuments parses one rendered template into its YAML objects.
func splitDocuments(t *testing.T, text string) []map[string]any {
	t.Helper()
	objects := []map[string]any{}
	for _, chunk := range strings.Split(text, "\n---") {
		if strings.TrimSpace(chunk) == "" {
			continue
		}
		var object map[string]any
		if err := yaml.Unmarshal([]byte(chunk), &object); err != nil {
			t.Fatalf("parse rendered YAML: %v\n%s", err, chunk)
		}
		if len(object) > 0 {
			objects = append(objects, object)
		}
	}
	return objects
}

// nestedValue reads a dotted path from a parsed YAML object.
func nestedValue(t *testing.T, object map[string]any, path ...string) any {
	t.Helper()
	var current any = object
	for _, key := range path {
		next, ok := current.(map[string]any)
		if !ok {
			t.Fatalf("path %v: %q is not inside an object", path, key)
		}
		current, ok = next[key]
		if !ok {
			t.Fatalf("path %v: key %q is missing", path, key)
		}
	}
	return current
}

func TestChartValuesCarryTheSettings(t *testing.T) {
	spec := aegisv1alpha1.AegisWAFSpec{}.WithDefaults()
	spec.Image.Tag = "v1.0.0"
	spec.Service.Type = "ClusterIP"
	spec.Postgres.Storage = "20Gi"
	spec.Postgres.StorageClassName = "fast"

	values := chartValues(spec, true)

	if got := nestedValue(t, values, "image", "tag"); got != "v1.0.0" {
		t.Fatalf("image.tag = %v, want v1.0.0", got)
	}
	if got := nestedValue(t, values, "service", "type"); got != "ClusterIP" {
		t.Fatalf("service.type = %v, want ClusterIP", got)
	}
	if got := nestedValue(t, values, "postgres", "storage"); got != "20Gi" {
		t.Fatalf("postgres.storage = %v, want 20Gi", got)
	}
	if got := nestedValue(t, values, "okd", "enabled"); got != true {
		t.Fatalf("okd.enabled = %v, want true", got)
	}
}

func TestChartValuesDefaultsFollowTheChart(t *testing.T) {
	values := chartValues(aegisv1alpha1.AegisWAFSpec{}.WithDefaults(), false)

	want := map[string]any{
		"image.tag":                 "latest",
		"service.type":              "LoadBalancer",
		"postgres.enabled":          true,
		"postgres.storage":          "10Gi",
		"postgres.storageClassName": "",
		"secrets.existingSecret":    "",
		"okd.enabled":               false,
	}
	for path, expected := range want {
		keys := strings.Split(path, ".")
		if got := nestedValue(t, values, keys...); got != expected {
			t.Fatalf("%s = %v, want %v", path, got, expected)
		}
	}
}

func TestRenderedChartFollowsTheMappedValues(t *testing.T) {
	chrt := testChart(t)
	spec := aegisv1alpha1.AegisWAFSpec{}.WithDefaults()

	for _, testCase := range []struct {
		name      string
		openShift bool
		wantUser  any
	}{
		{name: "OpenShift leaves the PostgreSQL user unset", openShift: true, wantUser: nil},
		{name: "Kubernetes fixes the PostgreSQL user", openShift: false, wantUser: float64(70)},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			rendered := renderChart(t, chrt, chartValues(spec, testCase.openShift))
			database := splitDocuments(t, rendered["aegis-waf/templates/database.yaml"])[1]
			securityContext := nestedValue(t, database, "spec", "template", "spec", "securityContext")
			context, ok := securityContext.(map[string]any)
			if !ok {
				t.Fatalf("the PostgreSQL pod has no security context: %v", securityContext)
			}
			if got := context["runAsUser"]; got != testCase.wantUser {
				t.Fatalf("runAsUser = %v, want %v", got, testCase.wantUser)
			}
		})
	}
}

func TestRenderedChartUsesTheChosenImageAndService(t *testing.T) {
	chrt := testChart(t)
	spec := aegisv1alpha1.AegisWAFSpec{}.WithDefaults()
	spec.Image.Tag = "stable"
	spec.Service.Type = "ClusterIP"

	rendered := renderChart(t, chrt, chartValues(spec, false))

	deployment := splitDocuments(t, rendered["aegis-waf/templates/deployment.yaml"])[0]
	containers, ok := nestedValue(t, deployment, "spec", "template", "spec", "containers").([]any)
	if !ok || len(containers) != 1 {
		t.Fatalf("unexpected containers: %v", containers)
	}
	container, ok := containers[0].(map[string]any)
	if !ok {
		t.Fatalf("container is not an object: %v", containers[0])
	}
	image := nestedValue(t, container, "image")
	if image != "ghcr.io/nextgridit-team/aegis-waf:stable" {
		t.Fatalf("container image = %v, want ghcr.io/nextgridit-team/aegis-waf:stable", image)
	}
	service := splitDocuments(t, rendered["aegis-waf/templates/service.yaml"])[0]
	if got := nestedValue(t, service, "spec", "type"); got != "ClusterIP" {
		t.Fatalf("Service type = %v, want ClusterIP", got)
	}
}

func TestRenderedChartOmitsBundledDatabaseWhenDisabled(t *testing.T) {
	chrt := testChart(t)
	spec := aegisv1alpha1.AegisWAFSpec{}.WithDefaults()
	enabled := false
	spec.Postgres.Enabled = &enabled
	spec.Secrets.ExistingSecret = "aegis-waf-secrets"

	rendered := renderChart(t, chrt, chartValues(spec, false))

	if text := strings.TrimSpace(rendered["aegis-waf/templates/database.yaml"]); text != "" {
		t.Fatalf("database.yaml rendered with the bundled database disabled:\n%s", text)
	}
	if text := strings.TrimSpace(rendered["aegis-waf/templates/secret.yaml"]); text != "" {
		t.Fatalf("secret.yaml rendered for a named existing Secret:\n%s", text)
	}
}

func TestRenderedChartRefusesUnsupportedSettings(t *testing.T) {
	chrt := testChart(t)
	spec := aegisv1alpha1.AegisWAFSpec{}.WithDefaults()
	spec.Postgres.Storage = "10 gigabytes"

	values := chartValues(spec, false)
	options := chartutil.ReleaseOptions{Name: ReleaseName, Namespace: "aegis-waf", Revision: 1, IsInstall: true}
	if _, err := chartutil.ToRenderValuesWithSchemaValidation(chrt, values, options, chartutil.DefaultCapabilities, false); err == nil {
		t.Fatal("the chart accepted a storage value the Operator should have refused before")
	}
}
