// Package controller reconciles AegisWAF resources by installing the Aegis WAF
// Helm chart with the settings of the resource.
package controller

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	helmclient "github.com/operator-framework/helm-operator-plugins/pkg/client"
	"helm.sh/helm/v3/pkg/chart"
	"helm.sh/helm/v3/pkg/chartutil"
	"helm.sh/helm/v3/pkg/release"
	"helm.sh/helm/v3/pkg/storage/driver"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/events"
	ctrl "sigs.k8s.io/controller-runtime"
	k8sclient "sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	aegisv1alpha1 "github.com/nextgridit-team/Aegis-WAF/deploy/operator/api/v1alpha1"
)

const (
	// ReleaseName is the Helm release name the chart is installed under. The
	// chart creates fixed resource names (aegis-waf, aegis-waf-db, db,
	// aegis-waf-secrets), so one AegisWAF resource owns a namespace.
	ReleaseName = "aegis-waf"
	// Finalizer keeps the resource until the Helm release is removed.
	Finalizer = "aegis.nextgridit.com/helm-release"
	// AppliedAnnotation records the chart version and a digest of the values
	// the release was last installed or upgraded with, so an unchanged
	// resource does not run another release and a new operator chart does.
	AppliedAnnotation = "aegis.nextgridit.com/applied-release"

	appDeploymentName       = "aegis-waf"
	databaseStatefulSet     = "aegis-waf-db"
	requeueWhileProgressing = 15 * time.Second
	requeueReady            = 10 * time.Minute
	requeueForOtherOwner    = time.Minute
)

// Platform names written into the status.
const (
	PlatformOpenShift  = "OpenShift"
	PlatformKubernetes = "Kubernetes"
)

// AegisWAFReconciler reconciles AegisWAF resources against the Aegis WAF Helm
// chart.
type AegisWAFReconciler struct {
	k8sclient.Client
	Scheme *runtime.Scheme
	// Chart is the loaded chart from deploy/helm/aegis-waf, the only
	// description of the installation.
	Chart *chart.Chart
	// Releases hands out the Helm action client for a resource, which stores
	// the release in the resource's namespace and adds the resource as owner of
	// the objects the chart creates.
	Releases helmclient.ActionClientGetter
	// Platform reports whether the cluster is OKD or OpenShift.
	Platform PlatformProbe
	// Recorder records events on the resource; nil records none.
	Recorder events.EventRecorder
}

// SetupWithManager registers the controller and watches the objects the chart
// creates through their owner references, so a rollout change reconciles the
// resource again.
func (r *AegisWAFReconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		For(&aegisv1alpha1.AegisWAF{}).
		Owns(&appsv1.Deployment{}).
		Owns(&appsv1.StatefulSet{}).
		Owns(&corev1.Service{}).
		Named("aegiswaf").
		Complete(r)
}

// Reconcile installs, upgrades or removes the chart for one AegisWAF resource.
func (r *AegisWAFReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	instance := &aegisv1alpha1.AegisWAF{}
	if err := r.Get(ctx, req.NamespacedName, instance); err != nil {
		return ctrl.Result{}, k8sclient.IgnoreNotFound(err)
	}
	if !instance.DeletionTimestamp.IsZero() {
		return r.deleteResource(ctx, instance)
	}
	if !controllerutil.ContainsFinalizer(instance, Finalizer) {
		if err := r.addFinalizer(ctx, instance); err != nil {
			return ctrl.Result{}, err
		}
	}
	return r.applyResource(ctx, instance)
}

// applyResource maps the settings onto the chart, runs the Helm release and
// reports the rollout state in the status.
func (r *AegisWAFReconciler) applyResource(ctx context.Context, instance *aegisv1alpha1.AegisWAF) (ctrl.Result, error) {
	other, err := r.otherOwner(ctx, instance)
	if err != nil {
		return r.notReady(ctx, instance, aegisv1alpha1.ReasonReconcileFailed, err.Error(), ctrl.Result{})
	}
	if other != "" {
		message := fmt.Sprintf("only one AegisWAF can run in namespace %s because the chart uses fixed names; %s already owns it. Remove this resource or the other one.", instance.Namespace, other)
		return r.notReady(ctx, instance, aegisv1alpha1.ReasonMultipleInstances, message, ctrl.Result{RequeueAfter: requeueForOtherOwner})
	}

	spec := instance.Spec.WithDefaults()
	describe(instance, spec, "")
	if err := spec.Validate(); err != nil {
		return r.notReady(ctx, instance, aegisv1alpha1.ReasonInvalidSpec, err.Error(), ctrl.Result{})
	}

	openShift, err := r.Platform.IsOpenShift(ctx)
	if err != nil {
		return r.notReady(ctx, instance, aegisv1alpha1.ReasonPlatformDetectionFailed, err.Error(), ctrl.Result{})
	}
	platform := PlatformKubernetes
	if openShift {
		platform = PlatformOpenShift
	}
	values := chartValues(spec, openShift)

	actionClient, err := r.Releases.ActionClientFor(ctx, instance)
	if err != nil {
		return r.notReady(ctx, instance, aegisv1alpha1.ReasonReconcileFailed, fmt.Sprintf("could not open the Helm release storage: %v", err), ctrl.Result{})
	}
	action, reason, err := r.ensureRelease(ctx, actionClient, instance, values)
	if err != nil {
		return r.notReady(ctx, instance, reason, err.Error(), ctrl.Result{})
	}
	// Recording the release marker rewrites the resource and its status is
	// empty again, so the summary fields are set after the release ran.
	describe(instance, spec, platform)

	ready, detail, err := r.rolloutState(ctx, instance, spec)
	if err != nil {
		return ctrl.Result{}, err
	}
	if !ready {
		return r.notReady(ctx, instance, aegisv1alpha1.ReasonProgressing, detail, ctrl.Result{RequeueAfter: requeueWhileProgressing})
	}
	return r.ready(ctx, instance, readyMessage(instance.Namespace, action, spec, platform))
}

// ensureRelease installs the chart, upgrades the release when the settings or
// the chart version changed, and otherwise re-applies the stored release
// manifest. It returns the action taken, or a status reason with the error.
func (r *AegisWAFReconciler) ensureRelease(ctx context.Context, actionClient helmclient.ActionInterface, instance *aegisv1alpha1.AegisWAF, values chartutil.Values) (string, string, error) {
	marker, err := releaseMarker(r.Chart.Metadata.Version, values)
	if err != nil {
		return "", aegisv1alpha1.ReasonReconcileFailed, err
	}
	current, err := actionClient.Get(ReleaseName)
	if errors.Is(err, driver.ErrReleaseNotFound) {
		action, err := r.installRelease(ctx, actionClient, instance, values)
		if err != nil {
			return "", aegisv1alpha1.ReasonInstallFailed, err
		}
		return action, "", r.recordApplied(ctx, instance, marker)
	}
	if err != nil {
		return "", aegisv1alpha1.ReasonReconcileFailed, fmt.Errorf("read the Helm release %s: %w", ReleaseName, err)
	}
	if releaseNeedsUpgrade(current, instance.Annotations[AppliedAnnotation], marker) {
		action, err := r.upgradeRelease(ctx, actionClient, instance, values)
		if err != nil {
			return "", aegisv1alpha1.ReasonUpgradeFailed, err
		}
		return action, "", r.recordApplied(ctx, instance, marker)
	}
	if err := actionClient.Reconcile(current); err != nil {
		return "", aegisv1alpha1.ReasonReconcileFailed, fmt.Errorf("apply the stored release manifest: %w", err)
	}
	return "running", "", nil
}

// releaseNeedsUpgrade reports whether the release must be upgraded: the
// recorded chart version or settings differ, or the last release failed.
func releaseNeedsUpgrade(current *release.Release, recorded, marker string) bool {
	if recorded != marker {
		return true
	}
	return current.Info != nil && current.Info.Status == release.StatusFailed
}

// installRelease installs the chart as a new Helm release.
func (r *AegisWAFReconciler) installRelease(_ context.Context, actionClient helmclient.ActionInterface, instance *aegisv1alpha1.AegisWAF, values chartutil.Values) (string, error) {
	if _, err := actionClient.Install(ReleaseName, instance.Namespace, r.Chart, values); err != nil {
		return "", fmt.Errorf("install the chart as release %s: %w", ReleaseName, err)
	}
	r.event(instance, corev1.EventTypeNormal, "Installed", "Installed Helm release %s (chart %s)", ReleaseName, r.Chart.Metadata.Version)
	return "installed", nil
}

// upgradeRelease upgrades the existing release with the new settings.
func (r *AegisWAFReconciler) upgradeRelease(_ context.Context, actionClient helmclient.ActionInterface, instance *aegisv1alpha1.AegisWAF, values chartutil.Values) (string, error) {
	if _, err := actionClient.Upgrade(ReleaseName, instance.Namespace, r.Chart, values); err != nil {
		return "", fmt.Errorf("upgrade release %s: %w", ReleaseName, err)
	}
	r.event(instance, corev1.EventTypeNormal, "Upgraded", "Upgraded Helm release %s (chart %s)", ReleaseName, r.Chart.Metadata.Version)
	return "upgraded", nil
}

// deleteResource removes the Helm release and keeps its finalizer until the
// release is gone. The chart keeps the Secret with the encryption key and the
// database volume on its own.
func (r *AegisWAFReconciler) deleteResource(ctx context.Context, instance *aegisv1alpha1.AegisWAF) (ctrl.Result, error) {
	if !controllerutil.ContainsFinalizer(instance, Finalizer) {
		return ctrl.Result{}, nil
	}
	actionClient, err := r.Releases.ActionClientFor(ctx, instance)
	if err != nil {
		return r.uninstallFailed(ctx, instance, fmt.Errorf("could not open the Helm release storage: %w", err))
	}
	if _, err := actionClient.Uninstall(ReleaseName); err != nil && !errors.Is(err, driver.ErrReleaseNotFound) {
		return r.uninstallFailed(ctx, instance, fmt.Errorf("remove Helm release %s: %w", ReleaseName, err))
	}
	controllerutil.RemoveFinalizer(instance, Finalizer)
	if err := r.Update(ctx, instance); err != nil {
		return ctrl.Result{}, fmt.Errorf("remove the finalizer from %s: %w", instance.Name, err)
	}
	return ctrl.Result{}, nil
}

// uninstallFailed writes the failure into the status and asks for a retry.
func (r *AegisWAFReconciler) uninstallFailed(ctx context.Context, instance *aegisv1alpha1.AegisWAF, cause error) (ctrl.Result, error) {
	r.event(instance, corev1.EventTypeWarning, aegisv1alpha1.ReasonUninstallFailed, "%s", cause.Error())
	if err := r.updateStatus(ctx, instance, metav1.ConditionFalse, aegisv1alpha1.ReasonUninstallFailed, cause.Error()); err != nil {
		return ctrl.Result{}, errors.Join(cause, err)
	}
	return ctrl.Result{}, cause
}

// addFinalizer adds the release finalizer and refreshes the resource.
func (r *AegisWAFReconciler) addFinalizer(ctx context.Context, instance *aegisv1alpha1.AegisWAF) error {
	controllerutil.AddFinalizer(instance, Finalizer)
	if err := r.Update(ctx, instance); err != nil {
		return fmt.Errorf("add the finalizer to %s: %w", instance.Name, err)
	}
	return nil
}

// recordApplied stores the release marker on the resource.
func (r *AegisWAFReconciler) recordApplied(ctx context.Context, instance *aegisv1alpha1.AegisWAF, marker string) error {
	if instance.Annotations[AppliedAnnotation] == marker {
		return nil
	}
	if instance.Annotations == nil {
		instance.Annotations = map[string]string{}
	}
	instance.Annotations[AppliedAnnotation] = marker
	if err := r.Update(ctx, instance); err != nil {
		return fmt.Errorf("record the applied release on %s: %w", instance.Name, err)
	}
	return nil
}

// releaseMarker returns the chart version and a digest of the values, so a
// changed setting, a changed platform or a new chart version upgrades the
// release while an unchanged resource does not run another one.
func releaseMarker(chartVersion string, values chartutil.Values) (string, error) {
	encoded, err := json.Marshal(values)
	if err != nil {
		return "", fmt.Errorf("encode the chart values: %w", err)
	}
	sum := sha256.Sum256(encoded)
	return chartVersion + "-" + hex.EncodeToString(sum[:8]), nil
}

// otherOwner names the oldest other AegisWAF resource in the namespace that is
// still present, because the chart's resource names allow one installation per
// namespace.
func (r *AegisWAFReconciler) otherOwner(ctx context.Context, instance *aegisv1alpha1.AegisWAF) (string, error) {
	list := &aegisv1alpha1.AegisWAFList{}
	if err := r.List(ctx, list, k8sclient.InNamespace(instance.Namespace)); err != nil {
		return "", fmt.Errorf("list the AegisWAF resources in namespace %s: %w", instance.Namespace, err)
	}
	var owner *aegisv1alpha1.AegisWAF
	for index := range list.Items {
		other := &list.Items[index]
		if !ownsNamespaceBefore(other, instance) {
			continue
		}
		if owner == nil || ownsNamespaceBefore(other, owner) {
			owner = other
		}
	}
	if owner == nil {
		return "", nil
	}
	return owner.Name, nil
}

// ownsNamespaceBefore reports whether other is still present and was created
// before instance (by name when both carry the same timestamp).
func ownsNamespaceBefore(other, instance *aegisv1alpha1.AegisWAF) bool {
	if other.Name == instance.Name || !other.DeletionTimestamp.IsZero() {
		return false
	}
	if !other.CreationTimestamp.Equal(&instance.CreationTimestamp) {
		return other.CreationTimestamp.Before(&instance.CreationTimestamp)
	}
	return other.Name < instance.Name
}

// describe fills the status summary fields from the settings and the detected
// platform.
func describe(instance *aegisv1alpha1.AegisWAF, spec aegisv1alpha1.AegisWAFSpec, platform string) {
	instance.Status.Version = spec.Image.Tag
	instance.Status.SecretName = spec.Secrets.SecretName()
	instance.Status.Platform = platform
}

// rolloutState reports whether the installation the chart created is ready.
func (r *AegisWAFReconciler) rolloutState(ctx context.Context, instance *aegisv1alpha1.AegisWAF, spec aegisv1alpha1.AegisWAFSpec) (bool, string, error) {
	ready, detail, err := r.deploymentReady(ctx, instance.Namespace)
	if err != nil || !ready {
		return ready, detail, err
	}
	if !spec.Postgres.PostgresEnabled() {
		return true, "", nil
	}
	return r.databaseReady(ctx, instance.Namespace)
}

// deploymentReady reports whether the Aegis WAF Deployment has a ready pod.
func (r *AegisWAFReconciler) deploymentReady(ctx context.Context, namespace string) (bool, string, error) {
	deployment := &appsv1.Deployment{}
	key := types.NamespacedName{Namespace: namespace, Name: appDeploymentName}
	if err := r.Get(ctx, key, deployment); err != nil {
		return r.readWorkloadResult("read the Deployment "+appDeploymentName, err, "the Deployment aegis-waf is not created yet")
	}
	if deployment.Status.ObservedGeneration < deployment.Generation {
		return false, "the Deployment aegis-waf is updating", nil
	}
	if deployment.Status.ReadyReplicas < 1 {
		return false, "waiting for the aegis-waf pod to pass its readiness check", nil
	}
	return true, "", nil
}

// databaseReady reports whether the bundled PostgreSQL StatefulSet has a ready
// pod.
func (r *AegisWAFReconciler) databaseReady(ctx context.Context, namespace string) (bool, string, error) {
	statefulSet := &appsv1.StatefulSet{}
	key := types.NamespacedName{Namespace: namespace, Name: databaseStatefulSet}
	if err := r.Get(ctx, key, statefulSet); err != nil {
		return r.readWorkloadResult("read the StatefulSet "+databaseStatefulSet, err, "the StatefulSet aegis-waf-db is not created yet")
	}
	if statefulSet.Status.ObservedGeneration < statefulSet.Generation || statefulSet.Status.ReadyReplicas < 1 {
		return false, "waiting for the PostgreSQL pod aegis-waf-db-0 to pass its readiness check", nil
	}
	return true, "", nil
}

// readWorkloadResult turns a missing workload into a waiting message and any
// other read error into an error.
func (r *AegisWAFReconciler) readWorkloadResult(action string, err error, missing string) (bool, string, error) {
	if apierrors.IsNotFound(err) {
		return false, missing, nil
	}
	return false, "", fmt.Errorf("%s: %w", action, err)
}

// readyMessage is the Ready message: what the Operator did, where the
// dashboard is reachable and which Secret holds the setup code.
func readyMessage(namespace, action string, spec aegisv1alpha1.AegisWAFSpec, platform string) string {
	return fmt.Sprintf("Aegis WAF is %s with image tag %s on %s. Open the dashboard with kubectl -n %s port-forward deployment/aegis-waf 9090:9090 and read the setup code from Secret %s.",
		actionWord(action), spec.Image.Tag, platform, namespace, spec.Secrets.SecretName())
}

// actionWord turns the release action into the sentence word of the message.
func actionWord(action string) string {
	switch action {
	case "installed":
		return "installed"
	case "upgraded":
		return "upgraded"
	default:
		return "running"
	}
}

// ready writes the Ready condition as true.
func (r *AegisWAFReconciler) ready(ctx context.Context, instance *aegisv1alpha1.AegisWAF, message string) (ctrl.Result, error) {
	if err := r.updateStatus(ctx, instance, metav1.ConditionTrue, aegisv1alpha1.ReasonProvisioned, message); err != nil {
		return ctrl.Result{}, err
	}
	return ctrl.Result{RequeueAfter: requeueReady}, nil
}

// notReady writes the Ready condition as false and returns the given result.
func (r *AegisWAFReconciler) notReady(ctx context.Context, instance *aegisv1alpha1.AegisWAF, reason, message string, result ctrl.Result) (ctrl.Result, error) {
	if eventType := eventTypeFor(reason); eventType != "" {
		r.event(instance, eventType, reason, "%s", message)
	}
	if err := r.updateStatus(ctx, instance, metav1.ConditionFalse, reason, message); err != nil {
		return ctrl.Result{}, err
	}
	return result, nil
}

// eventTypeFor returns Warning for a failure reason and no event type for a
// waiting or invalid-spec message.
func eventTypeFor(reason string) string {
	switch reason {
	case aegisv1alpha1.ReasonInstallFailed, aegisv1alpha1.ReasonUpgradeFailed, aegisv1alpha1.ReasonReconcileFailed,
		aegisv1alpha1.ReasonUninstallFailed, aegisv1alpha1.ReasonPlatformDetectionFailed, aegisv1alpha1.ReasonMultipleInstances:
		return corev1.EventTypeWarning
	default:
		return ""
	}
}

// updateStatus writes the Ready condition and the observed generation.
func (r *AegisWAFReconciler) updateStatus(ctx context.Context, instance *aegisv1alpha1.AegisWAF, status metav1.ConditionStatus, reason, message string) error {
	meta.SetStatusCondition(&instance.Status.Conditions, metav1.Condition{
		Type:               aegisv1alpha1.ConditionReady,
		Status:             status,
		Reason:             reason,
		Message:            message,
		ObservedGeneration: instance.Generation,
	})
	instance.Status.ObservedGeneration = instance.Generation
	if err := r.Status().Update(ctx, instance); err != nil {
		return fmt.Errorf("write the status of %s: %w", instance.Name, err)
	}
	return nil
}

// event records one event on the resource when a recorder is configured.
func (r *AegisWAFReconciler) event(instance *aegisv1alpha1.AegisWAF, eventType, reason, message string, args ...any) {
	if r.Recorder == nil {
		return
	}
	r.Recorder.Eventf(instance, nil, eventType, reason, reason, message, args...)
}
