package controller

import (
	"context"
	"errors"
	"strings"
	"testing"

	helmclient "github.com/operator-framework/helm-operator-plugins/pkg/client"
	"helm.sh/helm/v3/pkg/action"
	"helm.sh/helm/v3/pkg/chart"
	"helm.sh/helm/v3/pkg/chartutil"
	"helm.sh/helm/v3/pkg/release"
	"helm.sh/helm/v3/pkg/storage/driver"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	ctrl "sigs.k8s.io/controller-runtime"
	k8sclient "sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	aegisv1alpha1 "github.com/nextgridit-team/Aegis-WAF/deploy/operator/api/v1alpha1"
)

const (
	testNamespace = "aegis-waf"
	testName      = "aegis-waf"
)

// fakeHelm stands in for the Helm action client and records what the
// reconciler asked it to do.
type fakeHelm struct {
	current    *release.Release
	installs   []chartutil.Values
	upgrades   []chartutil.Values
	reconciled int
	uninstalls int

	getErr       error
	installErr   error
	upgradeErr   error
	uninstallErr error
	reconcileErr error
}

func (f *fakeHelm) ActionClientFor(context.Context, k8sclient.Object) (helmclient.ActionInterface, error) {
	return f, nil
}

func (f *fakeHelm) Get(string, ...helmclient.GetOption) (*release.Release, error) {
	if f.getErr != nil {
		return nil, f.getErr
	}
	if f.current == nil {
		return nil, driver.ErrReleaseNotFound
	}
	return f.current, nil
}

func (f *fakeHelm) History(string, ...helmclient.HistoryOption) ([]*release.Release, error) {
	if f.current == nil {
		return nil, nil
	}
	return []*release.Release{f.current}, nil
}

func (f *fakeHelm) Install(_ string, _ string, _ *chart.Chart, values map[string]any, _ ...helmclient.InstallOption) (*release.Release, error) {
	if f.installErr != nil {
		return nil, f.installErr
	}
	f.installs = append(f.installs, values)
	f.current = &release.Release{Name: ReleaseName, Namespace: testNamespace, Version: 1, Info: &release.Info{Status: release.StatusDeployed}}
	return f.current, nil
}

func (f *fakeHelm) Upgrade(_ string, _ string, _ *chart.Chart, values map[string]any, _ ...helmclient.UpgradeOption) (*release.Release, error) {
	if f.upgradeErr != nil {
		return nil, f.upgradeErr
	}
	f.upgrades = append(f.upgrades, values)
	version := 2
	if f.current != nil {
		version = f.current.Version + 1
	}
	f.current = &release.Release{Name: ReleaseName, Namespace: testNamespace, Version: version, Info: &release.Info{Status: release.StatusDeployed}}
	return f.current, nil
}

func (f *fakeHelm) Uninstall(string, ...helmclient.UninstallOption) (*release.UninstallReleaseResponse, error) {
	f.uninstalls++
	if f.uninstallErr != nil {
		return nil, f.uninstallErr
	}
	if f.current == nil {
		return nil, driver.ErrReleaseNotFound
	}
	f.current = nil
	return &release.UninstallReleaseResponse{Release: &release.Release{Name: ReleaseName}}, nil
}

func (f *fakeHelm) Reconcile(*release.Release) error {
	f.reconciled++
	return f.reconcileErr
}

func (f *fakeHelm) Config() *action.Configuration { return nil }

// fakePlatform reports a fixed platform answer.
type fakePlatform struct {
	openShift bool
	err       error
}

func (p fakePlatform) IsOpenShift(context.Context) (bool, error) {
	return p.openShift, p.err
}

// harness holds a reconciler over a fake API client and the fake Helm client.
type harness struct {
	t          *testing.T
	reconciler *AegisWAFReconciler
	helm       *fakeHelm
	platform   *fakePlatform
}

func newHarness(t *testing.T, objects ...k8sclient.Object) *harness {
	t.Helper()
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{clientgoscheme.AddToScheme, appsv1.AddToScheme, corev1.AddToScheme, aegisv1alpha1.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatalf("build the scheme: %v", err)
		}
	}
	apiClient := fake.NewClientBuilder().
		WithScheme(scheme).
		WithStatusSubresource(&aegisv1alpha1.AegisWAF{}).
		WithObjects(objects...).
		Build()
	h := &harness{t: t, helm: &fakeHelm{}, platform: &fakePlatform{openShift: true}}
	h.reconciler = &AegisWAFReconciler{
		Client:   apiClient,
		Scheme:   scheme,
		Chart:    testChart(t),
		Releases: h.helm,
		Platform: h.platform,
	}
	return h
}

// resource returns a minimal AegisWAF resource.
func resource(name string) *aegisv1alpha1.AegisWAF {
	return &aegisv1alpha1.AegisWAF{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: testNamespace, Generation: 1},
	}
}

// reconcile runs one reconcile for the test resource.
func (h *harness) reconcile() ctrl.Result {
	h.t.Helper()
	result, err := h.reconciler.Reconcile(context.Background(), ctrl.Request{NamespacedName: types.NamespacedName{Namespace: testNamespace, Name: testName}})
	if err != nil {
		h.t.Fatalf("Reconcile returned an error: %v", err)
	}
	return result
}

// current reads the test resource back from the fake API server.
func (h *harness) current() *aegisv1alpha1.AegisWAF {
	h.t.Helper()
	instance := &aegisv1alpha1.AegisWAF{}
	if err := h.reconciler.Get(context.Background(), types.NamespacedName{Namespace: testNamespace, Name: testName}, instance); err != nil {
		h.t.Fatalf("read the resource back: %v", err)
	}
	return instance
}

// readyCondition returns the Ready condition of the test resource.
func (h *harness) readyCondition() *metav1.Condition {
	h.t.Helper()
	return meta.FindStatusCondition(h.current().Status.Conditions, aegisv1alpha1.ConditionReady)
}

// markReady stores a ready application Deployment and database StatefulSet.
func (h *harness) markReady() {
	h.t.Helper()
	deployment := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Name: appDeploymentName, Namespace: testNamespace, Generation: 1},
		Status:     appsv1.DeploymentStatus{ObservedGeneration: 1, ReadyReplicas: 1},
	}
	statefulSet := &appsv1.StatefulSet{
		ObjectMeta: metav1.ObjectMeta{Name: databaseStatefulSet, Namespace: testNamespace, Generation: 1},
		Status:     appsv1.StatefulSetStatus{ObservedGeneration: 1, ReadyReplicas: 1},
	}
	for _, object := range []k8sclient.Object{deployment, statefulSet} {
		if err := h.reconciler.Create(context.Background(), object); err != nil && !strings.Contains(err.Error(), "already exists") {
			h.t.Fatalf("store the workload: %v", err)
		}
	}
}

func TestReconcileInstallsOnceAndReportsProgressing(t *testing.T) {
	h := newHarness(t, resource(testName))

	result := h.reconcile()

	if len(h.helm.installs) != 1 {
		t.Fatalf("installs = %d, want 1", len(h.helm.installs))
	}
	if result.RequeueAfter == 0 {
		t.Fatal("a progressing installation should be requeued")
	}
	instance := h.current()
	if !containsFinalizer(instance, Finalizer) {
		t.Fatalf("finalizers = %v, want %s", instance.GetFinalizers(), Finalizer)
	}
	if instance.Annotations[AppliedAnnotation] == "" {
		t.Fatalf("annotations = %v, want the applied release marker", instance.Annotations)
	}
	if got := nestedValue(t, h.helm.installs[0], "okd", "enabled"); got != true {
		t.Fatalf("okd.enabled = %v, want true on OpenShift", got)
	}
	condition := h.readyCondition()
	if condition == nil || condition.Status != metav1.ConditionFalse || condition.Reason != aegisv1alpha1.ReasonProgressing {
		t.Fatalf("Ready condition = %+v, want False/Progressing", condition)
	}
	if !strings.Contains(condition.Message, "the Deployment aegis-waf is not created yet") {
		t.Fatalf("message = %q, want the missing Deployment named", condition.Message)
	}
	if instance.Status.Platform != PlatformOpenShift || instance.Status.Version != "latest" || instance.Status.SecretName != aegisv1alpha1.DefaultedSecretName {
		t.Fatalf("status = %+v", instance.Status)
	}
}

func TestReconcileReportsReadyWithoutSecondRelease(t *testing.T) {
	h := newHarness(t, resource(testName))
	h.reconcile()
	h.markReady()

	h.reconcile()

	if len(h.helm.installs) != 1 || len(h.helm.upgrades) != 0 {
		t.Fatalf("installs = %d, upgrades = %d, want 1 and 0", len(h.helm.installs), len(h.helm.upgrades))
	}
	if h.helm.reconciled != 1 {
		t.Fatalf("reconciled = %d, want the stored release manifest applied once", h.helm.reconciled)
	}
	condition := h.readyCondition()
	if condition == nil || condition.Status != metav1.ConditionTrue || condition.Reason != aegisv1alpha1.ReasonProvisioned {
		t.Fatalf("Ready condition = %+v, want True/Provisioned", condition)
	}
	wantMessage := "Aegis WAF is running with image tag latest on OpenShift. Open the dashboard with kubectl -n aegis-waf port-forward deployment/aegis-waf 9090:9090 and read the setup code from Secret aegis-waf-secrets."
	if condition.Message != wantMessage {
		t.Fatalf("message = %q, want %q", condition.Message, wantMessage)
	}
}

func TestReconcileUpgradesWhenASettingChanges(t *testing.T) {
	h := newHarness(t, resource(testName))
	h.reconcile()
	h.markReady()

	instance := h.current()
	instance.Spec.Image.Tag = "stable"
	if err := h.reconciler.Update(context.Background(), instance); err != nil {
		t.Fatalf("update the resource: %v", err)
	}
	h.reconcile()

	if len(h.helm.upgrades) != 1 {
		t.Fatalf("upgrades = %d, want 1", len(h.helm.upgrades))
	}
	if got := nestedValue(t, h.helm.upgrades[0], "image", "tag"); got != "stable" {
		t.Fatalf("image.tag = %v, want stable", got)
	}
	if got := h.current().Status.Version; got != "stable" {
		t.Fatalf("status.version = %q, want stable", got)
	}
	condition := h.readyCondition()
	if condition == nil || !strings.HasPrefix(condition.Message, "Aegis WAF is upgraded with image tag stable") {
		t.Fatalf("Ready condition = %+v, want the upgrade named", condition)
	}
}

func TestReconcileUpgradesAFailedRelease(t *testing.T) {
	h := newHarness(t, resource(testName))
	h.reconcile()
	h.helm.current.Info.Status = release.StatusFailed

	h.reconcile()

	if len(h.helm.upgrades) != 1 {
		t.Fatalf("upgrades = %d, want 1 for a failed release", len(h.helm.upgrades))
	}
}

func TestReconcileRefusesInvalidSettings(t *testing.T) {
	h := newHarness(t, resource(testName))
	instance := h.current()
	instance.Spec.Image.Tag = "nightly"
	if err := h.reconciler.Update(context.Background(), instance); err != nil {
		t.Fatalf("update the resource: %v", err)
	}

	h.reconcile()

	if len(h.helm.installs) != 0 {
		t.Fatalf("installs = %d, want none for an invalid setting", len(h.helm.installs))
	}
	condition := h.readyCondition()
	if condition == nil || condition.Reason != aegisv1alpha1.ReasonInvalidSpec {
		t.Fatalf("Ready condition = %+v, want InvalidSpec", condition)
	}
	if !strings.Contains(condition.Message, `spec.image.tag "nightly" is not latest, stable or a version tag`) {
		t.Fatalf("message = %q", condition.Message)
	}
}

func TestReconcileRefusesExistingDatabaseWithoutSecret(t *testing.T) {
	h := newHarness(t, resource(testName))
	instance := h.current()
	disabled := false
	instance.Spec.Postgres.Enabled = &disabled
	if err := h.reconciler.Update(context.Background(), instance); err != nil {
		t.Fatalf("update the resource: %v", err)
	}

	h.reconcile()

	condition := h.readyCondition()
	if condition == nil || condition.Reason != aegisv1alpha1.ReasonInvalidSpec {
		t.Fatalf("Ready condition = %+v, want InvalidSpec", condition)
	}
	if !strings.Contains(condition.Message, "spec.postgres.enabled is false and spec.secrets.existingSecret is empty") {
		t.Fatalf("message = %q", condition.Message)
	}
}

func TestReconcileReportsInstallFailure(t *testing.T) {
	h := newHarness(t, resource(testName))
	h.helm.installErr = errors.New("rendered manifests contain a resource that already exists")

	h.reconcile()

	condition := h.readyCondition()
	if condition == nil || condition.Status != metav1.ConditionFalse || condition.Reason != aegisv1alpha1.ReasonInstallFailed {
		t.Fatalf("Ready condition = %+v, want False/InstallFailed", condition)
	}
	if !strings.Contains(condition.Message, "rendered manifests contain a resource that already exists") {
		t.Fatalf("message = %q, want the Helm error included", condition.Message)
	}
}

func TestReconcileReportsUpgradeFailure(t *testing.T) {
	h := newHarness(t, resource(testName))
	h.reconcile()
	h.helm.upgradeErr = errors.New("upgrade failed")

	instance := h.current()
	instance.Spec.Service.Type = "ClusterIP"
	if err := h.reconciler.Update(context.Background(), instance); err != nil {
		t.Fatalf("update the resource: %v", err)
	}
	h.reconcile()

	condition := h.readyCondition()
	if condition == nil || condition.Reason != aegisv1alpha1.ReasonUpgradeFailed {
		t.Fatalf("Ready condition = %+v, want UpgradeFailed", condition)
	}
}

func TestReconcileReportsPlatformDetectionFailure(t *testing.T) {
	h := newHarness(t, resource(testName))
	h.platform.err = errors.New("the API server did not answer")

	h.reconcile()

	if len(h.helm.installs) != 0 {
		t.Fatalf("installs = %d, want none without the platform", len(h.helm.installs))
	}
	condition := h.readyCondition()
	if condition == nil || condition.Reason != aegisv1alpha1.ReasonPlatformDetectionFailed {
		t.Fatalf("Ready condition = %+v, want PlatformDetectionFailed", condition)
	}
}

func TestReconcileRefusesASecondResourceInTheNamespace(t *testing.T) {
	older := resource("aegis")
	older.CreationTimestamp = metav1.Unix(1700000000, 0)
	newer := resource(testName)
	newer.CreationTimestamp = metav1.Unix(1700000100, 0)
	h := newHarness(t, older, newer)

	h.reconcile()

	if len(h.helm.installs) != 0 {
		t.Fatalf("installs = %d, want none for the second resource", len(h.helm.installs))
	}
	condition := h.readyCondition()
	if condition == nil || condition.Reason != aegisv1alpha1.ReasonMultipleInstances {
		t.Fatalf("Ready condition = %+v, want MultipleInstances", condition)
	}
	if !strings.Contains(condition.Message, "aegis already owns it") {
		t.Fatalf("message = %q, want the owning resource named", condition.Message)
	}
}

func TestReconcileDeletesTheReleaseAndRemovesTheFinalizer(t *testing.T) {
	instance := resource(testName)
	instance.Finalizers = []string{Finalizer}
	h := newHarness(t, instance)
	h.helm.current = &release.Release{Name: ReleaseName, Namespace: testNamespace, Info: &release.Info{Status: release.StatusDeployed}}
	if err := h.reconciler.Delete(context.Background(), h.current()); err != nil {
		t.Fatalf("mark the resource for deletion: %v", err)
	}

	h.reconcile()

	if h.helm.uninstalls != 1 {
		t.Fatalf("uninstalls = %d, want 1", h.helm.uninstalls)
	}
	remaining := &aegisv1alpha1.AegisWAF{}
	err := h.reconciler.Get(context.Background(), types.NamespacedName{Namespace: testNamespace, Name: testName}, remaining)
	if !isNotFound(err) {
		t.Fatalf("the resource is still present after the finalizer was removed: %v", err)
	}
}

func TestReconcileKeepsTheFinalizerWhenUninstallFails(t *testing.T) {
	instance := resource(testName)
	instance.Finalizers = []string{Finalizer}
	h := newHarness(t, instance)
	h.helm.uninstallErr = errors.New("the release storage is unreachable")
	if err := h.reconciler.Delete(context.Background(), h.current()); err != nil {
		t.Fatalf("mark the resource for deletion: %v", err)
	}

	_, err := h.reconciler.Reconcile(context.Background(), ctrl.Request{NamespacedName: types.NamespacedName{Namespace: testNamespace, Name: testName}})
	if err == nil {
		t.Fatal("Reconcile returned no error when the uninstall failed")
	}
	if !containsFinalizer(h.current(), Finalizer) {
		t.Fatal("the finalizer was removed although the release is still installed")
	}
	condition := h.readyCondition()
	if condition == nil || condition.Reason != aegisv1alpha1.ReasonUninstallFailed {
		t.Fatalf("Ready condition = %+v, want UninstallFailed", condition)
	}
}

func TestReconcileRemovesTheFinalizerWhenTheReleaseIsAlreadyGone(t *testing.T) {
	instance := resource(testName)
	instance.Finalizers = []string{Finalizer}
	h := newHarness(t, instance)
	if err := h.reconciler.Delete(context.Background(), h.current()); err != nil {
		t.Fatalf("mark the resource for deletion: %v", err)
	}

	h.reconcile()

	if h.helm.uninstalls != 1 {
		t.Fatalf("uninstalls = %d, want 1", h.helm.uninstalls)
	}
	remaining := &aegisv1alpha1.AegisWAF{}
	if err := h.reconciler.Get(context.Background(), types.NamespacedName{Namespace: testNamespace, Name: testName}, remaining); !isNotFound(err) {
		t.Fatal("the resource is still present after its release was already gone")
	}
}

func TestReleaseMarkerChangesWithSettingsAndChartVersion(t *testing.T) {
	values := chartValues(aegisv1alpha1.AegisWAFSpec{}.WithDefaults(), false)
	marker, err := releaseMarker("0.1.0", values)
	if err != nil {
		t.Fatalf("releaseMarker: %v", err)
	}
	same, err := releaseMarker("0.1.0", values)
	if err != nil || same != marker {
		t.Fatalf("releaseMarker is not stable (%q vs %q, %v)", same, marker, err)
	}
	otherChart, err := releaseMarker("0.2.0", values)
	if err != nil || otherChart == marker {
		t.Fatalf("a new chart version kept marker %q (%v)", otherChart, err)
	}
	changed := chartValues(aegisv1alpha1.AegisWAFSpec{}.WithDefaults(), true)
	otherValues, err := releaseMarker("0.1.0", changed)
	if err != nil || otherValues == marker {
		t.Fatalf("a changed setting kept marker %q (%v)", otherValues, err)
	}
}

// containsFinalizer reports whether the finalizer is on the resource.
func containsFinalizer(instance *aegisv1alpha1.AegisWAF, finalizer string) bool {
	for _, entry := range instance.GetFinalizers() {
		if entry == finalizer {
			return true
		}
	}
	return false
}

// isNotFound reports whether err is the API's not-found error.
func isNotFound(err error) bool {
	return err != nil && k8sclient.IgnoreNotFound(err) == nil
}
