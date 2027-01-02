// Package tests carries the repository's cross-language test harnesses.
// The Operator checks hold the pieces of deploy/operator together without a
// cluster: the image carries the chart from deploy/helm/aegis-waf and no copy
// of it, the CSV's rights are the Role's rights and no wildcard, the bundle
// matches the kustomize config it is generated from, the catalog submission
// package matches the bundle, the guide lists every right, and the Operator
// workflow keeps its pinned actions and its checks.
package tests

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/goccy/go-yaml"
)

const (
	operatorDirectory     = "../deploy/operator"
	operatorBundleDir     = operatorDirectory + "/bundle"
	operatorSubmissionDir = operatorDirectory + "/submission"
	operatorChartDir      = "../deploy/helm/aegis-waf"
	operatorImage         = "ghcr.io/nextgridit-team/aegis-waf-operator"
	operatorVersion       = "0.1.0"
	operatorPackage       = "aegis-waf-operator"
	operatorWorkflow      = "../.github/workflows/operator.yml"
)

var (
	operatorCommitSHA = regexp.MustCompile(`^[0-9a-f]{40}$`)
	operatorNumber    = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+$`)
	operatorJobHeader = regexp.MustCompile(`^  [a-z][a-z-]*:$`)
)

func operatorRead(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return string(data)
}

func operatorYAML(t *testing.T, path string) map[string]any {
	t.Helper()
	var object map[string]any
	if err := yaml.Unmarshal([]byte(operatorRead(t, path)), &object); err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
	canonical, ok := operatorCanonical(t, object).(map[string]any)
	if !ok {
		t.Fatalf("%s is not a YAML object", path)
	}
	return canonical
}

func operatorCanonical(t *testing.T, value any) any {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("encode value: %v", err)
	}
	var out any
	if err := json.Unmarshal(data, &out); err != nil {
		t.Fatalf("decode value: %v", err)
	}
	return out
}

func operatorPath(t *testing.T, value any, path ...string) any {
	t.Helper()
	current := value
	for _, key := range path {
		object, ok := current.(map[string]any)
		if !ok {
			t.Fatalf("path %v: %q is not inside an object", path, key)
		}
		if current, ok = object[key]; !ok {
			t.Fatalf("path %v: key %q is missing", path, key)
		}
	}
	return current
}

func operatorStrings(t *testing.T, value any) []string {
	t.Helper()
	items, ok := value.([]any)
	if !ok {
		t.Fatalf("value is not a list: %v", value)
	}
	out := make([]string, 0, len(items))
	for _, item := range items {
		text, ok := item.(string)
		if !ok {
			t.Fatalf("list entry is not a string: %v", item)
		}
		out = append(out, text)
	}
	return out
}

func TestOperatorImageCarriesTheChartFromItsOneFolder(t *testing.T) {
	dockerfile := operatorRead(t, filepath.Join(operatorDirectory, "Dockerfile"))
	if !strings.Contains(dockerfile, "COPY deploy/helm/aegis-waf/ /opt/aegis-waf/chart/") {
		t.Fatalf("the Operator Dockerfile does not copy deploy/helm/aegis-waf into the image:\n%s", dockerfile)
	}
	if !strings.Contains(dockerfile, "USER 10001:10001") {
		t.Fatal("the Operator image does not run as the non-root user 10001")
	}
	err := filepath.Walk(operatorDirectory, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if !info.IsDir() && info.Name() == "Chart.yaml" {
			t.Errorf("the Operator folder holds its own copy of a chart: %s", path)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk the Operator folder: %v", err)
	}
	defaultPath := operatorRead(t, filepath.Join(operatorDirectory, "config", "default", "kustomization.yaml"))
	if !strings.Contains(defaultPath, "../manager") {
		t.Fatalf("config/default does not render the Operator Deployment:\n%s", defaultPath)
	}
}

func TestOperatorImageUpgradesTheAlpineBase(t *testing.T) {
	dockerfile := operatorRead(t, filepath.Join(operatorDirectory, "Dockerfile"))
	stage := strings.Index(dockerfile, "FROM alpine:")
	if stage < 0 {
		t.Fatal("the Operator Dockerfile has no Alpine final stage")
	}
	if !strings.Contains(dockerfile[stage:], "apk upgrade --no-cache") {
		t.Fatal("the Operator Dockerfile does not upgrade the Alpine base packages; the image scan fails on fixable high CVEs")
	}
}

func TestOperatorChartPathMatchesTheImageDefault(t *testing.T) {
	main := operatorRead(t, filepath.Join(operatorDirectory, "main.go"))
	if !strings.Contains(main, `chartDirectory = "/opt/aegis-waf/chart"`) {
		t.Fatal("main.go does not default the chart path to /opt/aegis-waf/chart")
	}
	args := operatorContainerArgs(t)
	want := "--chart-path=/opt/aegis-waf/chart"
	found := false
	for _, arg := range args {
		if arg == want {
			found = true
		}
	}
	if !found {
		t.Fatalf("the Operator Deployment args %v do not pass %s", args, want)
	}
}

// operatorContainerArgs returns the args of the Operator Deployment's one
// container.
func operatorContainerArgs(t *testing.T) []string {
	t.Helper()
	docs := operatorDocuments(t, filepath.Join(operatorDirectory, "config", "manager", "manager.yaml"))
	for _, doc := range docs {
		if doc["kind"] != "Deployment" {
			continue
		}
		containers, ok := operatorPath(t, doc, "spec", "template", "spec", "containers").([]any)
		if !ok || len(containers) != 1 {
			t.Fatalf("the Operator Deployment has %d containers", len(containers))
		}
		args, ok := containers[0].(map[string]any)["args"].([]any)
		if !ok {
			return nil
		}
		return operatorStrings(t, args)
	}
	t.Fatal("no Deployment in config/manager/manager.yaml")
	return nil
}

// operatorDocuments parses every YAML document of a file.
func operatorDocuments(t *testing.T, path string) []map[string]any {
	t.Helper()
	docs := []map[string]any{}
	for _, chunk := range strings.Split(operatorRead(t, path), "\n---") {
		if strings.TrimSpace(chunk) == "" {
			continue
		}
		var object map[string]any
		if err := yaml.Unmarshal([]byte(chunk), &object); err != nil {
			t.Fatalf("parse %s: %v", path, err)
		}
		if len(object) == 0 {
			continue
		}
		canonical, ok := operatorCanonical(t, object).(map[string]any)
		if !ok {
			t.Fatalf("%s holds a document that is not an object", path)
		}
		docs = append(docs, canonical)
	}
	return docs
}

func TestOperatorRoleHoldsOnlyChartRightsWithoutWildcards(t *testing.T) {
	role := operatorYAML(t, filepath.Join(operatorDirectory, "config", "rbac", "role.yaml"))
	if role["kind"] != "Role" {
		t.Fatalf("the Operator right is a %v, want a namespaced Role", role["kind"])
	}
	rules, ok := role["rules"].([]any)
	if !ok || len(rules) == 0 {
		t.Fatal("the Operator Role has no rules")
	}
	want := map[string]string{
		"aegis.nextgridit.com/aegiswafs":        "get,list,watch,update,patch",
		"aegis.nextgridit.com/aegiswafs/status": "get,update,patch",
		"/secrets":                              "get,list,watch,create,update,patch,delete",
		"/services":                             "get,list,watch,create,update,patch,delete",
		"apps/deployments":                      "get,list,watch,create,update,patch,delete",
		"apps/statefulsets":                     "get,list,watch,create,update,patch,delete",
		"networking.k8s.io/networkpolicies":     "get,list,watch,create,update,patch,delete",
		"/events":                               "create,patch",
	}
	seen := map[string]string{}
	for _, entry := range rules {
		rule, ok := entry.(map[string]any)
		if !ok {
			t.Fatalf("rule is not an object: %v", entry)
		}
		groups := operatorStrings(t, rule["apiGroups"])
		resources := operatorStrings(t, rule["resources"])
		verbs := operatorStrings(t, rule["verbs"])
		if len(groups) != 1 || len(resources) != 1 {
			t.Fatalf("rule must name one API group and one resource, got %v and %v", groups, resources)
		}
		for _, name := range append(append([]string{}, resources...), verbs...) {
			if name == "*" {
				t.Fatalf("rule %v uses a wildcard", rule)
			}
		}
		seen[groups[0]+"/"+resources[0]] = strings.Join(verbs, ",")
	}
	if !reflect.DeepEqual(seen, want) {
		t.Fatalf("the Operator Role grants\n%v\nwant\n%v", seen, want)
	}
}

func TestOperatorClusterServiceVersion(t *testing.T) {
	csv := operatorYAML(t, filepath.Join(operatorBundleDir, "manifests", operatorPackage+".clusterserviceversion.yaml"))
	if got := operatorPath(t, csv, "metadata", "name"); got != operatorPackage+".v"+operatorVersion {
		t.Fatalf("CSV name = %v, want %s.v%s", got, operatorPackage, operatorVersion)
	}
	annotations, ok := operatorPath(t, csv, "metadata", "annotations").(map[string]any)
	if !ok {
		t.Fatal("the CSV has no annotations")
	}
	if got := annotations["containerImage"]; got != operatorImage+":v"+operatorVersion {
		t.Fatalf("containerImage = %v, want %s:v%s (the fixed Operator version)", got, operatorImage, operatorVersion)
	}
	for _, name := range []string{"alm-examples", "capabilities", "categories", "description", "repository", "support"} {
		if text, ok := annotations[name].(string); !ok || strings.TrimSpace(text) == "" {
			t.Fatalf("CSV annotation %q is missing or empty", name)
		}
	}
	if got := operatorPath(t, csv, "spec", "version"); got != operatorVersion || !operatorNumber.MatchString(operatorVersion) {
		t.Fatalf("CSV version = %v, want %s", got, operatorVersion)
	}
	if got := operatorPath(t, csv, "spec", "minKubeVersion"); got != "1.27.0" {
		t.Fatalf("minKubeVersion = %v, want 1.27.0 as the chart requires", got)
	}
	operatorCheckCSVInstallModes(t, csv)
	operatorCheckCSVRights(t, csv)
	operatorCheckCSVDeployment(t, csv)
	operatorCheckCSVExample(t, csv)
}

// operatorCheckCSVInstallModes requires the namespaced modes only: the Operator
// holds no cluster-wide right, so it cannot serve all namespaces.
func operatorCheckCSVInstallModes(t *testing.T, csv map[string]any) {
	t.Helper()
	modes, ok := operatorPath(t, csv, "spec", "installModes").([]any)
	if !ok || len(modes) == 0 {
		t.Fatal("the CSV declares no install modes")
	}
	want := map[string]bool{"OwnNamespace": true, "SingleNamespace": true, "MultiNamespace": false, "AllNamespaces": false}
	seen := map[string]bool{}
	for _, entry := range modes {
		mode, ok := entry.(map[string]any)
		if !ok {
			t.Fatalf("install mode is not an object: %v", entry)
		}
		name, ok := mode["type"].(string)
		if !ok {
			t.Fatalf("install mode has no type: %v", mode)
		}
		supported, ok := mode["supported"].(bool)
		if !ok {
			t.Fatalf("install mode %q has no supported flag: %v", name, mode)
		}
		seen[name] = supported
	}
	if !reflect.DeepEqual(seen, want) {
		t.Fatalf("install modes = %v, want %v", seen, want)
	}
}

// operatorCheckCSVRights requires the CSV's namespaced permissions to be the
// Role's rules, and no cluster-wide permission at all.
func operatorCheckCSVRights(t *testing.T, csv map[string]any) {
	t.Helper()
	role := operatorYAML(t, filepath.Join(operatorDirectory, "config", "rbac", "role.yaml"))
	permissions, ok := operatorPath(t, csv, "spec", "install", "spec", "permissions").([]any)
	if !ok || len(permissions) != 1 {
		t.Fatalf("the CSV carries %d permission sets, want 1", len(permissions))
	}
	permission, ok := permissions[0].(map[string]any)
	if !ok {
		t.Fatalf("permission set is not an object: %v", permissions[0])
	}
	if got := permission["serviceAccountName"]; got != operatorPackage+"-controller-manager" {
		t.Fatalf("permission serviceAccountName = %v", got)
	}
	if !reflect.DeepEqual(operatorCanonical(t, permission["rules"]), operatorCanonical(t, role["rules"])) {
		t.Fatalf("the CSV permissions differ from config/rbac/role.yaml:\n%v\n%v", permission["rules"], role["rules"])
	}
	install, ok := operatorPath(t, csv, "spec", "install", "spec").(map[string]any)
	if !ok {
		t.Fatal("the CSV has no install spec")
	}
	if cluster, present := install["clusterPermissions"]; present {
		list, ok := cluster.([]any)
		if !ok || len(list) != 0 {
			t.Fatalf("the CSV declares %v cluster-wide permissions; the Operator must hold none", cluster)
		}
	}
}

// operatorCheckCSVDeployment requires the Operator Deployment to meet the
// restricted pod security profile and to run one pinned image.
func operatorCheckCSVDeployment(t *testing.T, csv map[string]any) {
	t.Helper()
	deployments, ok := operatorPath(t, csv, "spec", "install", "spec", "deployments").([]any)
	if !ok || len(deployments) != 1 {
		t.Fatalf("the CSV carries %d deployments, want 1", len(deployments))
	}
	spec, ok := operatorPath(t, deployments[0], "spec").(map[string]any)
	if !ok {
		t.Fatalf("deployment is not an object: %v", deployments[0])
	}
	if spec["replicas"] != float64(1) {
		t.Fatalf("replicas = %v, want 1", spec["replicas"])
	}
	if strategy, ok := spec["strategy"].(map[string]any); !ok || strategy["type"] != "Recreate" {
		t.Fatalf("strategy = %v, want Recreate so an update never runs two Operators", spec["strategy"])
	}
	pod := operatorPath(t, spec, "template", "spec")
	operatorCheckPodSecurity(t, pod)
	containers, ok := operatorPath(t, pod, "containers").([]any)
	if !ok || len(containers) != 1 {
		t.Fatalf("the Operator Deployment has %d containers, want 1", len(containers))
	}
	container, ok := containers[0].(map[string]any)
	if !ok {
		t.Fatalf("container is not an object: %v", containers[0])
	}
	if got := container["image"]; got != operatorImage+":v"+operatorVersion {
		t.Fatalf("Operator image = %v, want %s:v%s", got, operatorImage, operatorVersion)
	}
	if got := container["imagePullPolicy"]; got != "IfNotPresent" {
		t.Fatalf("imagePullPolicy = %v, want IfNotPresent on the fixed version tag", got)
	}
	if got := operatorPath(t, pod, "serviceAccountName"); got != operatorPackage+"-controller-manager" {
		t.Fatalf("serviceAccountName = %v", got)
	}
	operatorCheckCSVWatchNamespace(t, container)
}

// operatorCheckCSVWatchNamespace requires the OLM-projected namespace list:
// OLM sets no WATCH_NAMESPACE variable itself and instead projects the
// OperatorGroup's target namespaces onto the pod template annotation.
func operatorCheckCSVWatchNamespace(t *testing.T, container map[string]any) {
	t.Helper()
	env, ok := container["env"].([]any)
	if !ok {
		t.Fatal("the Operator container has no env; WATCH_NAMESPACE must come from the olm.targetNamespaces annotation")
	}
	var found map[string]any
	for _, entry := range env {
		item, ok := entry.(map[string]any)
		if !ok {
			t.Fatalf("container env entry is not an object: %v", entry)
		}
		if item["name"] == "WATCH_NAMESPACE" {
			found = item
		}
	}
	if found == nil {
		t.Fatal("the Operator container has no WATCH_NAMESPACE env")
	}
	fieldPath := operatorPath(t, found, "valueFrom", "fieldRef", "fieldPath")
	if fieldPath != "metadata.annotations['olm.targetNamespaces']" {
		t.Fatalf("WATCH_NAMESPACE fieldPath = %v, want the olm.targetNamespaces annotation", fieldPath)
	}
}

// operatorCheckPodSecurity requires the restricted pod profile on the Operator.
func operatorCheckPodSecurity(t *testing.T, pod any) {
	t.Helper()
	if got := operatorPath(t, pod, "securityContext", "runAsNonRoot"); got != true {
		t.Fatalf("pod runAsNonRoot = %v, want true", got)
	}
	if got := operatorPath(t, pod, "securityContext", "seccompProfile", "type"); got != "RuntimeDefault" {
		t.Fatalf("pod seccompProfile = %v, want RuntimeDefault", got)
	}
	containers, ok := operatorPath(t, pod, "containers").([]any)
	if !ok || len(containers) == 0 {
		t.Fatalf("containers = %v, want one container", containers)
	}
	container, ok := containers[0].(map[string]any)
	if !ok {
		t.Fatalf("container is not an object: %v", containers[0])
	}
	security, ok := container["securityContext"].(map[string]any)
	if !ok {
		t.Fatal("the Operator container has no securityContext")
	}
	if security["allowPrivilegeEscalation"] != false || security["readOnlyRootFilesystem"] != true {
		t.Fatalf("container securityContext = %v, want allowPrivilegeEscalation false and readOnlyRootFilesystem true", security)
	}
	if got := operatorStrings(t, operatorPath(t, security, "capabilities", "drop")); !reflect.DeepEqual(got, []string{"ALL"}) {
		t.Fatalf("dropped capabilities = %v, want ALL", got)
	}
}

// operatorCheckCSVExample requires the CRD's example in alm-examples to be one
// AegisWAF resource with the documented settings.
func operatorCheckCSVExample(t *testing.T, csv map[string]any) {
	t.Helper()
	annotations, ok := operatorPath(t, csv, "metadata", "annotations").(map[string]any)
	if !ok {
		t.Fatal("the CSV has no annotations")
	}
	text, ok := annotations["alm-examples"].(string)
	if !ok {
		t.Fatal("the CSV has no alm-examples annotation")
	}
	var examples []map[string]any
	if err := json.Unmarshal([]byte(text), &examples); err != nil {
		t.Fatalf("alm-examples is not JSON: %v", err)
	}
	if len(examples) != 1 {
		t.Fatalf("alm-examples holds %d examples, want 1", len(examples))
	}
	example := examples[0]
	if example["kind"] != "AegisWAF" || example["apiVersion"] != "aegis.nextgridit.com/v1alpha1" {
		t.Fatalf("the example is %v, want an AegisWAF of aegis.nextgridit.com/v1alpha1", example)
	}
	if got := operatorPath(t, example, "spec", "image", "tag"); got != "latest" {
		t.Fatalf("example image.tag = %v, want latest", got)
	}
}

func TestOperatorBundleMatchesItsSources(t *testing.T) {
	operatorCheckBundleCRD(t)
	annotations := operatorYAML(t, filepath.Join(operatorBundleDir, "metadata", "annotations.yaml"))
	values, ok := annotations["annotations"].(map[string]any)
	if !ok {
		t.Fatal("bundle/metadata/annotations.yaml has no annotations")
	}
	want := map[string]string{
		"operators.operatorframework.io.bundle.mediatype.v1":       "registry+v1",
		"operators.operatorframework.io.bundle.manifests.v1":       "manifests/",
		"operators.operatorframework.io.bundle.metadata.v1":        "metadata/",
		"operators.operatorframework.io.bundle.package.v1":         operatorPackage,
		"operators.operatorframework.io.bundle.channels.v1":        "stable",
		"operators.operatorframework.io.bundle.channel.default.v1": "stable",
	}
	for key, expected := range want {
		if values[key] != expected {
			t.Fatalf("bundle annotation %q = %v, want %s", key, values[key], expected)
		}
	}
	dockerfile := operatorRead(t, filepath.Join(operatorDirectory, "bundle.Dockerfile"))
	for _, line := range []string{"COPY bundle/manifests /manifests/", "COPY bundle/metadata /metadata/"} {
		if !strings.Contains(dockerfile, line) {
			t.Fatalf("bundle.Dockerfile lacks %q:\n%s", line, dockerfile)
		}
	}
}

// operatorCheckBundleCRD requires the CRD in the bundle to be the CRD from
// config/crd/bases. The bundle generator lets kustomize render it, which adds
// an empty status and creationTimestamp; those two are ignored.
func operatorCheckBundleCRD(t *testing.T) {
	t.Helper()
	bundleCRD := operatorYAML(t, filepath.Join(operatorBundleDir, "manifests", "aegis.nextgridit.com_aegiswafs.yaml"))
	configCRD := operatorYAML(t, filepath.Join(operatorDirectory, "config", "crd", "bases", "aegis.nextgridit.com_aegiswafs.yaml"))
	if operatorPath(t, bundleCRD, "metadata", "name") != operatorPath(t, configCRD, "metadata", "name") {
		t.Fatal("the bundle CRD names a different resource than config/crd/bases")
	}
	if !reflect.DeepEqual(bundleCRD["spec"], configCRD["spec"]) {
		t.Fatal("the bundle CRD spec differs from config/crd/bases; regenerate the bundle with make bundle")
	}
}

func TestOperatorSubmissionMatchesBundle(t *testing.T) {
	bundleFiles := map[string]string{
		"manifests/" + operatorPackage + ".clusterserviceversion.yaml": operatorRead(t, filepath.Join(operatorBundleDir, "manifests", operatorPackage+".clusterserviceversion.yaml")),
		"manifests/aegis.nextgridit.com_aegiswafs.yaml":                operatorRead(t, filepath.Join(operatorBundleDir, "manifests", "aegis.nextgridit.com_aegiswafs.yaml")),
		"metadata/annotations.yaml":                                    operatorRead(t, filepath.Join(operatorBundleDir, "metadata", "annotations.yaml")),
	}
	for _, catalog := range []string{"community-operators-prod", "operatorhub-io"} {
		versionDir := filepath.Join(operatorSubmissionDir, catalog, "operators", operatorPackage, operatorVersion)
		for name, content := range bundleFiles {
			if got := operatorRead(t, filepath.Join(versionDir, name)); got != content {
				t.Fatalf("%s/%s differs from bundle/%s; copy the regenerated bundle into the submission package", catalog, name, name)
			}
		}
		ci := operatorYAML(t, filepath.Join(operatorSubmissionDir, catalog, "operators", operatorPackage, "ci.yaml"))
		reviewers, ok := ci["reviewers"].([]any)
		if !ok || len(reviewers) == 0 {
			t.Fatalf("%s ci.yaml lists no reviewers", catalog)
		}
	}
	operatorCheckFBCSubmission(t)
}

// operatorCheckFBCSubmission checks the file-based catalog pieces of the
// community-operators-prod package.
func operatorCheckFBCSubmission(t *testing.T) {
	t.Helper()
	operatorDir := filepath.Join(operatorSubmissionDir, "community-operators-prod", "operators", operatorPackage)
	ci := operatorYAML(t, filepath.Join(operatorDir, "ci.yaml"))
	if got := operatorPath(t, ci, "fbc", "enabled"); got != true {
		t.Fatalf("ci.yaml fbc.enabled = %v, want true", got)
	}
	template := operatorRead(t, filepath.Join(operatorDir, "catalog-templates", "basic.yaml"))
	wantImage := "image: quay.io/community-operator-pipeline-prod/" + operatorPackage + ":" + operatorVersion
	if !strings.Contains(template, wantImage) {
		t.Fatalf("the catalog template lacks %q:\n%s", wantImage, template)
	}
	if !strings.Contains(template, "name: "+operatorPackage+".v"+operatorVersion) {
		t.Fatalf("the catalog template does not name the bundle version:\n%s", template)
	}
	release := operatorYAML(t, filepath.Join(operatorDir, operatorVersion, "release-config.yaml"))
	templates, ok := release["catalog_templates"].([]any)
	if !ok || len(templates) != 1 {
		t.Fatalf("release-config.yaml lists %v catalog templates, want 1", release["catalog_templates"])
	}
	if got := operatorPath(t, templates[0], "template_name"); got != "basic.yaml" {
		t.Fatalf("template_name = %v, want basic.yaml", got)
	}
}

func TestOperatorGuideListsEveryRight(t *testing.T) {
	guide := operatorRead(t, "../docs/operator.md")
	role := operatorYAML(t, filepath.Join(operatorDirectory, "config", "rbac", "role.yaml"))
	rules, ok := role["rules"].([]any)
	if !ok {
		t.Fatal("the Operator Role has no rules")
	}
	for _, entry := range rules {
		rule, ok := entry.(map[string]any)
		if !ok {
			t.Fatalf("rule is not an object: %v", entry)
		}
		group := operatorStrings(t, rule["apiGroups"])[0]
		resource := operatorStrings(t, rule["resources"])[0]
		label := resource
		if group != "" {
			label = group + "/" + resource
		}
		if !strings.Contains(guide, "| `"+label+"` |") {
			t.Fatalf("docs/operator.md has no rights-table row for %s", label)
		}
	}
	if !strings.Contains(guide, "`deploy/operator`") || !strings.Contains(guide, "deploy/operator/submission") {
		t.Fatal("docs/operator.md does not point at the Operator folder and the submission package")
	}
	index := operatorRead(t, "../docs/README.md")
	if !strings.Contains(index, "(operator.md)") {
		t.Fatal("docs/README.md does not link the Operator guide")
	}
	kubernetes := operatorRead(t, "../docs/kubernetes.md")
	if !strings.Contains(kubernetes, "(operator.md)") {
		t.Fatal("docs/kubernetes.md does not link the Operator guide")
	}
}

func TestOperatorWorkflowPinsItsActionsAndChecks(t *testing.T) {
	text := operatorRead(t, operatorWorkflow)
	references, err := operatorActionReferences(text)
	if err != nil {
		t.Fatalf("parse the Operator workflow: %v", err)
	}
	if len(references) == 0 {
		t.Fatal("the Operator workflow names no action references")
	}
	for _, reference := range references {
		if !operatorActionPinned(reference) {
			t.Fatalf("workflow action %q is not pinned to a commit", reference)
		}
	}
	for _, needed := range []string{
		"go test", "govulncheck", "operator-sdk bundle validate", "cosign sign",
		"linux/amd64", "linux/arm64", "tests/operator_olm_e2e.py", "trivy",
	} {
		if !strings.Contains(text, needed) {
			t.Fatalf("the Operator workflow has no step for %q", needed)
		}
	}
	if !strings.Contains(text, "permissions:") {
		t.Fatal("the Operator workflow declares no permissions")
	}
	if got := strings.Count(text, "go-version: 1.26.x"); got != 2 {
		t.Fatalf("the Operator workflow pins the latest 1.26 patch in %d setup-go steps, want 2 (operator-sdk v1.42.3 needs go >= 1.26.3)", got)
	}
	if strings.Contains(text, "go-version-file:") {
		t.Fatal("the Operator workflow pins setup-go to a go.mod directive; operator-sdk v1.42.3 needs go >= 1.26.3")
	}
	operatorCheckSDKPrerequisites(t, text)
}

// operatorActionReferences returns every `uses` value a workflow declares.
// It parses the document instead of scanning lines so a reference is found in
// every spelling a step can use: the list-item form, a plain mapping value, a
// quoted scalar and a flow mapping. Comments and text inside a run script
// carry no `uses` key and are not returned.
func operatorActionReferences(text string) ([]string, error) {
	var workflow any
	if err := yaml.Unmarshal([]byte(text), &workflow); err != nil {
		return nil, err
	}
	references := []string{}
	pending := []any{workflow}
	for len(pending) > 0 {
		node := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		switch value := node.(type) {
		case map[string]any:
			for key, child := range value {
				if key == "uses" {
					if reference, ok := child.(string); ok {
						references = append(references, reference)
					}
					continue
				}
				pending = append(pending, child)
			}
		case []any:
			pending = append(pending, value...)
		}
	}
	sort.Strings(references)
	return references, nil
}

// operatorActionPinned reports whether a workflow action reference names a
// full commit id. A local reusable workflow in the same repository (./...)
// carries no pin and needs none.
func operatorActionPinned(reference string) bool {
	if strings.HasPrefix(reference, "./") {
		return true
	}
	name, commit, found := strings.Cut(reference, "@")
	return found && name != "" && operatorCommitSHA.MatchString(commit)
}

// TestOperatorActionPinCheckRefusesAnUnpinnedReference proves the pin check
// bites on every spelling a workflow step can use. The committed workflow
// names only pinned references, so the refusal direction needs synthetic
// documents: a check that cannot see the list-item form must fail here.
func TestOperatorActionPinCheckRefusesAnUnpinnedReference(t *testing.T) {
	const pinned = "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1"
	cases := []struct {
		name     string
		workflow string
		unpinned []string
	}{
		{
			name:     "pinned list item",
			workflow: "jobs:\n  verify:\n    steps:\n      - uses: " + pinned + " # v7.0.1\n",
		},
		{
			name:     "pinned mapping value",
			workflow: "jobs:\n  verify:\n    steps:\n      - name: build\n        uses: " + pinned + "\n",
		},
		{
			name:     "local reusable workflow",
			workflow: "jobs:\n  scope:\n    uses: ./.github/workflows/change-scope.yml\n",
		},
		{
			name:     "commented out reference",
			workflow: "jobs:\n  verify:\n    steps:\n      # - uses: actions/checkout@v7\n      - name: check\n        run: echo ok\n",
		},
		{
			name:     "uses text inside a run script",
			workflow: "jobs:\n  verify:\n    steps:\n      - name: check\n        run: |\n          echo \"uses: actions/checkout@v7\"\n",
		},
		{
			name:     "unpinned list item",
			workflow: "jobs:\n  verify:\n    steps:\n      - uses: actions/checkout@v7\n",
			unpinned: []string{"actions/checkout@v7"},
		},
		{
			name:     "unpinned mapping value",
			workflow: "jobs:\n  verify:\n    steps:\n      - name: build\n        uses: actions/checkout@v7\n",
			unpinned: []string{"actions/checkout@v7"},
		},
		{
			name:     "unpinned quoted list item",
			workflow: "jobs:\n  verify:\n    steps:\n      - uses: \"actions/checkout@v7\"\n",
			unpinned: []string{"actions/checkout@v7"},
		},
		{
			name:     "unpinned flow mapping",
			workflow: "jobs:\n  verify:\n    steps:\n      - { name: build, uses: actions/checkout@v7 }\n",
			unpinned: []string{"actions/checkout@v7"},
		},
		{
			name:     "short commit",
			workflow: "jobs:\n  verify:\n    steps:\n      - uses: actions/checkout@3d3c42e5aac5\n",
			unpinned: []string{"actions/checkout@3d3c42e5aac5"},
		},
		{
			name:     "no commit at all",
			workflow: "jobs:\n  verify:\n    steps:\n      - uses: actions/checkout\n",
			unpinned: []string{"actions/checkout"},
		},
		{
			name:     "pinned beside unpinned",
			workflow: "jobs:\n  verify:\n    steps:\n      - uses: " + pinned + "\n      - uses: actions/setup-go@v7\n",
			unpinned: []string{"actions/setup-go@v7"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			references, err := operatorActionReferences(tc.workflow)
			if err != nil {
				t.Fatalf("parse workflow: %v", err)
			}
			var unpinned []string
			for _, reference := range references {
				if !operatorActionPinned(reference) {
					unpinned = append(unpinned, reference)
				}
			}
			if !reflect.DeepEqual(unpinned, tc.unpinned) {
				t.Fatalf("unpinned references = %v, want %v (all references: %v)", unpinned, tc.unpinned, references)
			}
		})
	}
	if _, err := operatorActionReferences("jobs:\n  verify: [unclosed\n"); err == nil {
		t.Fatal("an unparseable workflow was accepted")
	}
}

// operatorCheckSDKPrerequisites requires every job that compiles operator-sdk
// to install pkg-config and the gpgme headers first: the build compiles
// github.com/proglottis/gpgme with cgo, which fails on a runner without them.
func operatorCheckSDKPrerequisites(t *testing.T, text string) {
	t.Helper()
	lines := strings.Split(text, "\n")
	installs := 0
	for index, line := range lines {
		if !strings.Contains(line, "github.com/operator-framework/operator-sdk/cmd/operator-sdk@") {
			continue
		}
		installs++
		if !operatorJobHasSDKPrerequisites(lines[:index]) {
			t.Fatalf("line %d installs operator-sdk without libgpgme-dev and pkg-config earlier in the same job", index+1)
		}
	}
	if installs != 2 {
		t.Fatalf("the Operator workflow installs operator-sdk in %d jobs, want 2", installs)
	}
}

func operatorJobHasSDKPrerequisites(lines []string) bool {
	for index := len(lines) - 1; index >= 0; index-- {
		line := lines[index]
		if operatorJobHeader.MatchString(line) {
			return false
		}
		if strings.Contains(line, "apt-get install") && strings.Contains(line, "libgpgme-dev") && strings.Contains(line, "pkg-config") {
			return true
		}
	}
	return false
}

func TestOperatorIconMatchesTheChart(t *testing.T) {
	svg := operatorRead(t, filepath.Join(operatorChartDir, "icon.svg"))
	csv := operatorYAML(t, filepath.Join(operatorBundleDir, "manifests", operatorPackage+".clusterserviceversion.yaml"))
	icons, ok := operatorPath(t, csv, "spec", "icon").([]any)
	if !ok || len(icons) != 1 {
		t.Fatalf("the CSV carries %d icons, want 1", len(icons))
	}
	icon, ok := icons[0].(map[string]any)
	if !ok {
		t.Fatalf("icon is not an object: %v", icons[0])
	}
	if icon["mediatype"] != "image/svg+xml" {
		t.Fatalf("icon mediatype = %v, want image/svg+xml", icon["mediatype"])
	}
	encoded, ok := icon["base64data"].(string)
	if !ok {
		t.Fatalf("icon base64data is not a string: %v", icon["base64data"])
	}
	decoded, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		t.Fatalf("decode icon: %v", err)
	}
	if string(decoded) != svg {
		t.Fatal("the CSV icon differs from deploy/helm/aegis-waf/icon.svg")
	}
}
