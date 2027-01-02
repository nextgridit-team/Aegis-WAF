// Package tests carries the repository's cross-language test harnesses.
// The Helm chart check renders the chart and deploy/kubernetes with the real
// tools and requires them to produce the same objects, and renders every
// documented setting to check its effect and its validation. Machines without
// helm or kustomize skip it; the Helm chart workflow sets AEGIS_REQUIRE_HELM=1
// so a missing tool fails there.
package tests

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/goccy/go-yaml"
)

var (
	helmChartDocSeparator = regexp.MustCompile(`(?m)^---[ \t]*$`)
	helmChartSemver       = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$`)
	helmChartURLSafe64    = regexp.MustCompile(`^[A-Za-z0-9]{64}$`)
)

type helmChartTools struct {
	helm      string
	kustomize string
}

func helmChartToolsAvailable(t *testing.T) helmChartTools {
	t.Helper()
	helm, err := exec.LookPath("helm")
	if err != nil {
		if os.Getenv("AEGIS_REQUIRE_HELM") == "1" {
			t.Fatalf("helm is required when AEGIS_REQUIRE_HELM=1: %v", err)
		}
		t.Skip("helm not found in PATH")
	}
	kustomize, err := exec.LookPath("kustomize")
	if err != nil {
		if os.Getenv("AEGIS_REQUIRE_HELM") == "1" {
			t.Fatalf("kustomize is required when AEGIS_REQUIRE_HELM=1: %v", err)
		}
		t.Skip("kustomize not found in PATH")
	}
	return helmChartTools{helm: helm, kustomize: kustomize}
}

func helmChartRender(tools helmChartTools, t *testing.T, values ...string) (string, error) {
	t.Helper()
	args := []string{"template", "aegis-waf", "../deploy/helm/aegis-waf", "--namespace", "aegis-waf", "--no-hooks"}
	for _, value := range values {
		args = append(args, "--set", value)
	}
	cmd := exec.CommandContext(t.Context(), tools.helm, args...)
	output, err := cmd.CombinedOutput()
	return string(output), err
}

func helmChartMustRender(tools helmChartTools, t *testing.T, values ...string) []map[string]any {
	t.Helper()
	output, err := helmChartRender(tools, t, values...)
	if err != nil {
		t.Fatalf("helm template %v failed: %v\n%s", values, err, output)
	}
	return helmChartParse(t, output)
}

func helmChartRenderError(tools helmChartTools, t *testing.T, values ...string) string {
	t.Helper()
	output, err := helmChartRender(tools, t, values...)
	if err == nil {
		t.Fatalf("helm template %v succeeded, expected a refusal:\n%s", values, output)
	}
	return output
}

func helmChartKustomize(tools helmChartTools, t *testing.T, directory string) []map[string]any {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), tools.kustomize, "build", directory)
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("kustomize build %s failed: %v\n%s", directory, err, output)
	}
	return helmChartParse(t, string(output))
}

func helmChartParse(t *testing.T, text string) []map[string]any {
	t.Helper()
	docs := []map[string]any{}
	for _, chunk := range helmChartDocSeparator.Split(text, -1) {
		trimmed := strings.TrimSpace(chunk)
		if trimmed == "" {
			continue
		}
		var obj map[string]any
		if err := yaml.Unmarshal([]byte(chunk), &obj); err != nil {
			t.Fatalf("parse rendered YAML: %v\n%s", err, chunk)
		}
		if len(obj) == 0 {
			continue
		}
		canonical, ok := helmChartCanonical(t, obj).(map[string]any)
		if !ok {
			t.Fatalf("rendered document is not an object: %v", obj)
		}
		docs = append(docs, canonical)
	}
	return docs
}

func helmChartJSON(t *testing.T, value any) string {
	t.Helper()
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		t.Fatalf("encode value as JSON: %v", err)
	}
	return string(data)
}

func helmChartCanonical(t *testing.T, value any) any {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("encode value as JSON: %v", err)
	}
	var out any
	if err := json.Unmarshal(data, &out); err != nil {
		t.Fatalf("decode value as JSON: %v", err)
	}
	return out
}

func helmChartNormalize(t *testing.T, doc map[string]any) map[string]any {
	t.Helper()
	canonical, ok := helmChartCanonical(t, doc).(map[string]any)
	if !ok {
		t.Fatalf("rendered document is not an object: %v", doc)
	}
	if metadata, ok := canonical["metadata"].(map[string]any); ok {
		delete(metadata, "namespace")
	}
	return canonical
}

func helmChartResourceMap(t *testing.T, docs []map[string]any) map[string]any {
	t.Helper()
	objects := map[string]any{}
	for _, doc := range docs {
		normalized := helmChartNormalize(t, doc)
		metadata, ok := normalized["metadata"].(map[string]any)
		if !ok {
			t.Fatalf("rendered document has no metadata: %s", helmChartJSON(t, normalized))
		}
		key := fmt.Sprintf("%v/%v", normalized["kind"], metadata["name"])
		if _, exists := objects[key]; exists {
			t.Fatalf("rendered document %s appears twice", key)
		}
		objects[key] = normalized
	}
	return objects
}

func helmChartFind(t *testing.T, docs []map[string]any, kind, name string) map[string]any {
	t.Helper()
	for _, doc := range docs {
		if doc["kind"] == kind {
			if metadata, ok := doc["metadata"].(map[string]any); ok && metadata["name"] == name {
				return doc
			}
		}
	}
	t.Fatalf("no %s named %s in rendered manifests", kind, name)
	return nil
}

func helmChartGet(t *testing.T, value any, path ...string) any {
	t.Helper()
	current := value
	for _, key := range path {
		object, ok := current.(map[string]any)
		if !ok {
			t.Fatalf("path %v: %q is not inside an object", path, key)
		}
		current, ok = object[key]
		if !ok {
			t.Fatalf("path %v: key %q is missing", path, key)
		}
	}
	return current
}

func helmChartIndex(t *testing.T, value any, index int) any {
	t.Helper()
	items, ok := value.([]any)
	if !ok || index >= len(items) {
		t.Fatalf("cannot read index %d of %v", index, value)
	}
	return items[index]
}

func helmChartObject(t *testing.T, value any) map[string]any {
	t.Helper()
	object, ok := value.(map[string]any)
	if !ok {
		t.Fatalf("value is not an object: %v", value)
	}
	return object
}

func helmChartString(t *testing.T, value any) string {
	t.Helper()
	text, ok := value.(string)
	if !ok {
		t.Fatalf("value is not a string: %v", value)
	}
	return text
}

func helmChartCompare(t *testing.T, rendered, expected []map[string]any, label string) {
	t.Helper()
	got := helmChartResourceMap(t, rendered)
	for key := range got {
		if strings.HasPrefix(key, "Secret/") {
			delete(got, key)
		}
	}
	want := helmChartResourceMap(t, expected)
	if len(got) != len(want) {
		t.Fatalf("%s: chart renders %d objects, deploy renders %d\nchart: %v\ndeploy: %v",
			label, len(got), len(want), helmChartSortedKeys(got), helmChartSortedKeys(want))
	}
	for key, wantDoc := range want {
		gotDoc, ok := got[key]
		if !ok {
			t.Fatalf("%s: chart does not render %s", label, key)
		}
		if !reflect.DeepEqual(gotDoc, wantDoc) {
			t.Fatalf("%s: %s differs\ndeploy:\n%s\nchart:\n%s",
				label, key, helmChartJSON(t, wantDoc), helmChartJSON(t, gotDoc))
		}
	}
}

func helmChartSortedKeys(objects map[string]any) []string {
	keys := make([]string, 0, len(objects))
	for key := range objects {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func helmChartCheckSecret(t *testing.T, docs []map[string]any) {
	t.Helper()
	secret := helmChartFind(t, docs, "Secret", "aegis-waf-secrets")
	if got := helmChartGet(t, secret, "metadata", "annotations", "helm.sh/resource-policy"); got != "keep" {
		t.Fatalf("generated Secret retention annotation is %v, expected keep", got)
	}
	data, ok := secret["data"].(map[string]any)
	if !ok {
		t.Fatalf("generated Secret has no data: %s", helmChartJSON(t, secret))
	}
	keys := make([]string, 0, len(data))
	for key := range data {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	wantKeys := []string{"bootstrap_secret", "database_url", "encryption_key", "postgres_password"}
	if !reflect.DeepEqual(keys, wantKeys) {
		t.Fatalf("generated Secret keys are %v, expected %v", keys, wantKeys)
	}
	decoded := map[string]string{}
	for key, value := range data {
		encoded, ok := value.(string)
		if !ok {
			t.Fatalf("generated Secret %s is not a string", key)
		}
		raw, err := base64.StdEncoding.DecodeString(encoded)
		if err != nil {
			t.Fatalf("generated Secret %s is not base64: %v", key, err)
		}
		decoded[key] = string(raw)
	}
	if !helmChartURLSafe64.MatchString(decoded["bootstrap_secret"]) {
		t.Fatalf("bootstrap_secret is not 64 URL-safe characters (%d chars)", len(decoded["bootstrap_secret"]))
	}
	encryptionKey, err := base64.StdEncoding.DecodeString(decoded["encryption_key"])
	if err != nil || len(encryptionKey) != 32 {
		t.Fatalf("encryption_key does not decode to 32 bytes: %v (%d bytes)", err, len(encryptionKey))
	}
	password := decoded["postgres_password"]
	if len(password) < 32 {
		t.Fatalf("postgres_password is only %d characters", len(password))
	}
	wantURL := "postgres://aegis_waf:" + password + "@db:5432/aegis_waf?sslmode=disable"
	if decoded["database_url"] != wantURL {
		t.Fatalf("database_url does not embed the generated password: %q", decoded["database_url"])
	}
}

// TestHelmChartMatchesDeployManifests requires the chart's default render and
// its OKD render to produce the same objects as deploy/kubernetes and
// deploy/okd.
func TestHelmChartMatchesDeployManifests(t *testing.T) {
	tools := helmChartToolsAvailable(t)
	t.Run("kubernetes", func(t *testing.T) {
		rendered := helmChartMustRender(tools, t)
		helmChartCompare(t, rendered, helmChartKustomize(tools, t, "../deploy/kubernetes"), "deploy/kubernetes")
		helmChartCheckSecret(t, rendered)
	})
	t.Run("okd", func(t *testing.T) {
		rendered := helmChartMustRender(tools, t, "okd.enabled=true")
		helmChartCompare(t, rendered, helmChartKustomize(tools, t, "../deploy/okd"), "deploy/okd")
		statefulset := helmChartFind(t, rendered, "StatefulSet", "aegis-waf-db")
		context := helmChartGet(t, statefulset, "spec", "template", "spec", "securityContext")
		for _, field := range []string{"runAsUser", "runAsGroup", "fsGroup"} {
			if _, found := helmChartObject(t, context)[field]; found {
				t.Fatalf("okd.enabled=true still sets %s on the database pod", field)
			}
		}
	})
}

// TestHelmChartRendersEverySetting renders each documented setting and checks
// its effect and its refusal message for wrong values.
func TestHelmChartRendersEverySetting(t *testing.T) {
	tools := helmChartToolsAvailable(t)
	t.Run("external database", func(t *testing.T) {
		url := "postgres://user:pass@db.example.com:5433/aegis_waf?sslmode=verify-full"
		rendered := helmChartMustRender(tools, t, "postgres.enabled=false", "externalDatabase.url="+url)
		objects := helmChartResourceMap(t, rendered)
		for _, absent := range []string{"StatefulSet/aegis-waf-db", "Service/db", "NetworkPolicy/aegis-waf-db"} {
			if _, found := objects[absent]; found {
				t.Fatalf("external database render still contains %s", absent)
			}
		}
		secret := helmChartFind(t, rendered, "Secret", "aegis-waf-secrets")
		data := helmChartObject(t, secret["data"])
		keys := make([]string, 0, len(data))
		for key := range data {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		if !reflect.DeepEqual(keys, []string{"bootstrap_secret", "database_url", "encryption_key"}) {
			t.Fatalf("external database Secret keys are %v", keys)
		}
		raw, err := base64.StdEncoding.DecodeString(helmChartString(t, data["database_url"]))
		if err != nil || string(raw) != url {
			t.Fatalf("external database_url is %q (%v), expected the configured URL", raw, err)
		}
		deployment := helmChartFind(t, rendered, "Deployment", "aegis-waf")
		command := helmChartGet(t, deployment, "spec", "template", "spec", "initContainers")
		first := helmChartObject(t, helmChartIndex(t, command, 0))
		shell := helmChartString(t, helmChartIndex(t, first["command"], 2))
		if !strings.Contains(shell, "nc -z -w 2 db.example.com 5433") {
			t.Fatalf("init container does not wait for the external database host and port: %s", shell)
		}
	})
	t.Run("external database default port", func(t *testing.T) {
		rendered := helmChartMustRender(tools, t, "postgres.enabled=false",
			"externalDatabase.url=postgres://user:pass@db.example.com/aegis_waf?sslmode=disable")
		deployment := helmChartFind(t, rendered, "Deployment", "aegis-waf")
		init := helmChartObject(t, helmChartIndex(t, helmChartGet(t, deployment, "spec", "template", "spec", "initContainers"), 0))
		shell := helmChartString(t, helmChartIndex(t, init["command"], 2))
		if !strings.Contains(shell, "nc -z -w 2 db.example.com 5432") {
			t.Fatalf("init container does not wait on port 5432 by default: %s", shell)
		}
	})
	t.Run("existing secret", func(t *testing.T) {
		rendered := helmChartMustRender(tools, t, "secrets.existingSecret=my-secret")
		for _, doc := range rendered {
			if doc["kind"] == "Secret" {
				t.Fatal("chart rendered its own Secret while secrets.existingSecret is set")
			}
		}
		deployment := helmChartFind(t, rendered, "Deployment", "aegis-waf")
		volume := helmChartIndex(t, helmChartGet(t, deployment, "spec", "template", "spec", "volumes"), 0)
		if got := helmChartGet(t, volume, "secret", "secretName"); got != "my-secret" {
			t.Fatalf("application mounts secret %v, expected my-secret", got)
		}
		statefulset := helmChartFind(t, rendered, "StatefulSet", "aegis-waf-db")
		volume = helmChartIndex(t, helmChartGet(t, statefulset, "spec", "template", "spec", "volumes"), 2)
		if got := helmChartGet(t, volume, "secret", "secretName"); got != "my-secret" {
			t.Fatalf("database mounts secret %v, expected my-secret", got)
		}
	})
	t.Run("image tag and pull policy", func(t *testing.T) {
		rendered := helmChartMustRender(tools, t, "image.tag=v1.0.0", "image.pullPolicy=IfNotPresent")
		deployment := helmChartFind(t, rendered, "Deployment", "aegis-waf")
		init := helmChartObject(t, helmChartIndex(t, helmChartGet(t, deployment, "spec", "template", "spec", "initContainers"), 0))
		if init["image"] != "ghcr.io/nextgridit-team/aegis-waf:v1.0.0" || init["imagePullPolicy"] != "IfNotPresent" {
			t.Fatalf("init container image is %v with pull policy %v", init["image"], init["imagePullPolicy"])
		}
		container := helmChartObject(t, helmChartIndex(t, helmChartGet(t, deployment, "spec", "template", "spec", "containers"), 0))
		if container["image"] != "ghcr.io/nextgridit-team/aegis-waf:v1.0.0" || container["imagePullPolicy"] != "IfNotPresent" {
			t.Fatalf("application image is %v with pull policy %v", container["image"], container["imagePullPolicy"])
		}
		statefulset := helmChartFind(t, rendered, "StatefulSet", "aegis-waf-db")
		database := helmChartObject(t, helmChartIndex(t, helmChartGet(t, statefulset, "spec", "template", "spec", "containers"), 0))
		if database["image"] != "postgres:18-alpine" {
			t.Fatalf("database image changed with the application tag: %v", database["image"])
		}
	})
	t.Run("service settings", func(t *testing.T) {
		rendered := helmChartMustRender(tools, t, "service.type=ClusterIP", "service.httpPort=8088", "service.httpsPort=8448")
		service := helmChartFind(t, rendered, "Service", "aegis-waf")
		if got := helmChartGet(t, service, "spec", "type"); got != "ClusterIP" {
			t.Fatalf("service type is %v", got)
		}
		if _, found := helmChartObject(t, service["spec"])["externalTrafficPolicy"]; found {
			t.Fatal("ClusterIP service still sets externalTrafficPolicy")
		}
		ports := helmChartGet(t, service, "spec", "ports")
		if got := helmChartGet(t, helmChartIndex(t, ports, 0), "port"); got != float64(8088) {
			t.Fatalf("http service port is %v", got)
		}
		if got := helmChartGet(t, helmChartIndex(t, ports, 1), "port"); got != float64(8448) {
			t.Fatalf("https service port is %v", got)
		}
	})
	t.Run("extra environment", func(t *testing.T) {
		rendered := helmChartMustRender(tools, t, "extraEnv[0].name=MANAGED_ENGINE_MEMORY", "extraEnv[0].value=2Gi")
		deployment := helmChartFind(t, rendered, "Deployment", "aegis-waf")
		container := helmChartObject(t, helmChartIndex(t, helmChartGet(t, deployment, "spec", "template", "spec", "containers"), 0))
		env, ok := container["env"].([]any)
		if !ok || len(env) != 9 {
			t.Fatalf("application env has %d entries, expected 8 chart settings and 1 extra", len(env))
		}
		extra := helmChartObject(t, env[8])
		if extra["name"] != "MANAGED_ENGINE_MEMORY" || extra["value"] != "2Gi" {
			t.Fatalf("extra environment entry is %v", extra)
		}
	})
}

// TestHelmChartRefusesWrongSettings checks the clear refusal messages for
// invalid combinations and invalid values.
func TestHelmChartRefusesWrongSettings(t *testing.T) {
	tools := helmChartToolsAvailable(t)
	cases := []struct {
		name   string
		values []string
		want   string
	}{
		{
			name:   "external database without url",
			values: []string{"postgres.enabled=false"},
			want:   "postgres.enabled is false: set externalDatabase.url",
		},
		{
			name:   "url while postgres is included",
			values: []string{"externalDatabase.url=postgres://user:pass@db.example.com/aegis_waf"},
			want:   "externalDatabase.url is set while postgres.enabled is true",
		},
		{
			name:   "external url scheme",
			values: []string{"postgres.enabled=false", "externalDatabase.url=mysql://user:pass@db.example.com/aegis_waf"},
			want:   "externalDatabase.url must start with postgres:// or postgresql://",
		},
		{
			name:   "external url port out of range",
			values: []string{"postgres.enabled=false", "externalDatabase.url=postgres://user:pass@db.example.com:99999/aegis_waf"},
			want:   "externalDatabase.url port 99999 must be between 1 and 65535",
		},
		{
			name:   "external url port not numeric",
			values: []string{"postgres.enabled=false", "externalDatabase.url=postgres://user:pass@db.example.com:abc/aegis_waf"},
			want:   `externalDatabase.url port "abc" must be a number between 1 and 65535`,
		},
		{
			name:   "extra env chart setting",
			values: []string{"extraEnv[0].name=HTTP_ADDR", "extraEnv[0].value=:9999"},
			want:   `extraEnv name "HTTP_ADDR" is already set by the chart`,
		},
		{
			name: "extra env duplicate",
			values: []string{
				"extraEnv[0].name=A", "extraEnv[0].value=one",
				"extraEnv[1].name=A", "extraEnv[1].value=two",
			},
			want: `extraEnv name "A" appears more than once`,
		},
		{
			name:   "service type schema",
			values: []string{"service.type=Ingress"},
			want:   "/service/type",
		},
		{
			name:   "service port schema",
			values: []string{"service.httpPort=70000"},
			want:   "/service/httpPort",
		},
		{
			name:   "storage schema",
			values: []string{"postgres.storage=10GB"},
			want:   "/postgres/storage",
		},
		{
			name:   "unknown value",
			values: []string{"unexpected=1"},
			want:   "unexpected",
		},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			output := helmChartRenderError(tools, t, testCase.values...)
			if !strings.Contains(output, testCase.want) {
				t.Fatalf("refusal does not name %q:\n%s", testCase.want, output)
			}
		})
	}
}

// TestHelmChartMetadataAndNotes checks the chart metadata the public catalogs
// read, the values schema coverage and the fixed invariants of the notes and
// test hook.
func TestHelmChartMetadataAndNotes(t *testing.T) {
	chartDir := "../deploy/helm/aegis-waf"
	raw, err := os.ReadFile(chartDir + "/Chart.yaml")
	if err != nil {
		t.Fatalf("read Chart.yaml: %v", err)
	}
	var chart map[string]any
	if err := yaml.Unmarshal(raw, &chart); err != nil {
		t.Fatalf("parse Chart.yaml: %v", err)
	}
	if chart["apiVersion"] != "v2" || chart["name"] != "aegis-waf" || chart["type"] != "application" {
		t.Fatalf("chart identity is unexpected: %s", helmChartJSON(t, chart))
	}
	version := helmChartString(t, chart["version"])
	if !helmChartSemver.MatchString(version) {
		t.Fatalf("chart version %q is not a semantic version", version)
	}
	kubeVersion := helmChartString(t, chart["kubeVersion"])
	if !strings.HasPrefix(kubeVersion, ">=1.27") {
		t.Fatalf("kubeVersion is %q, expected the tested 1.27 range", kubeVersion)
	}
	icon := helmChartString(t, chart["icon"])
	if !strings.HasPrefix(icon, "https://") {
		t.Fatalf("chart icon is %q", icon)
	}
	annotations := helmChartObject(t, chart["annotations"])
	if annotations["charts.openshift.io/name"] != "Aegis WAF" {
		t.Fatalf("OpenShift chart name annotation is %v", annotations["charts.openshift.io/name"])
	}
	if annotations["artifacthub.io/license"] != "AGPL-3.0-only" {
		t.Fatalf("Artifact Hub license annotation is %v", annotations["artifacthub.io/license"])
	}
	helmChartCheckValuesSchema(t, chartDir)
	helmChartCheckNotes(t, chartDir)
	helmChartCheckTestHook(t)
}

func helmChartCheckValuesSchema(t *testing.T, chartDir string) {
	t.Helper()
	rawValues, err := os.ReadFile(chartDir + "/values.yaml")
	if err != nil {
		t.Fatalf("read values.yaml: %v", err)
	}
	var values map[string]any
	if err := yaml.Unmarshal(rawValues, &values); err != nil {
		t.Fatalf("parse values.yaml: %v", err)
	}
	rawSchema, err := os.ReadFile(chartDir + "/values.schema.json")
	if err != nil {
		t.Fatalf("read values.schema.json: %v", err)
	}
	var schema map[string]any
	if err := yaml.Unmarshal(rawSchema, &schema); err != nil {
		t.Fatalf("parse values.schema.json: %v", err)
	}
	if schema["additionalProperties"] != false {
		t.Fatal("values.schema.json must refuse unknown top-level values")
	}
	properties, ok := schema["properties"].(map[string]any)
	if !ok {
		t.Fatal("values.schema.json has no properties")
	}
	valueKeys := make([]string, 0, len(values))
	for key := range values {
		valueKeys = append(valueKeys, key)
	}
	schemaKeys := make([]string, 0, len(properties))
	for key := range properties {
		schemaKeys = append(schemaKeys, key)
	}
	sort.Strings(valueKeys)
	sort.Strings(schemaKeys)
	if !reflect.DeepEqual(valueKeys, schemaKeys) {
		t.Fatalf("values.yaml keys %v do not match values.schema.json properties %v", valueKeys, schemaKeys)
	}
}

func helmChartCheckNotes(t *testing.T, chartDir string) {
	t.Helper()
	raw, err := os.ReadFile(chartDir + "/templates/NOTES.txt")
	if err != nil {
		t.Fatalf("read NOTES.txt: %v", err)
	}
	notes := string(raw)
	for _, required := range []string{
		"port-forward deployment/aegis-waf 9090:9090",
		"helm uninstall",
		"delete secret aegis-waf-secrets",
		"delete pvc data-aegis-waf-db-0",
		"rollout restart deployment/aegis-waf",
	} {
		if !strings.Contains(notes, required) {
			t.Fatalf("NOTES.txt is missing %q", required)
		}
	}
	for _, forbidden := range []string{"b64dec", "randAlpha", "randBytes", "externalDatabase.url", "postgres://"} {
		if strings.Contains(notes, forbidden) {
			t.Fatalf("NOTES.txt must not print secret material or URLs (found %q)", forbidden)
		}
	}
}

func helmChartCheckTestHook(t *testing.T) {
	t.Helper()
	raw, err := os.ReadFile("../deploy/helm/aegis-waf/templates/tests/connection-test.yaml")
	if err != nil {
		t.Fatalf("read chart test hook: %v", err)
	}
	hook := string(raw)
	for _, required := range []string{"helm.sh/hook: test", "runAsNonRoot: true", "allowPrivilegeEscalation: false", "readOnlyRootFilesystem: true"} {
		if !strings.Contains(hook, required) {
			t.Fatalf("chart test hook is missing %q", required)
		}
	}
	if strings.Contains(strings.ToLower(hook), "privileged: true") {
		t.Fatal("chart test hook requests a privileged container")
	}
}
