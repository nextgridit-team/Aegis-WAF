// Command operator runs the Aegis WAF Operator. It reconciles AegisWAF
// resources by installing the Aegis WAF Helm chart that is shipped in the image
// from deploy/helm/aegis-waf.
package main

import (
	"flag"
	"fmt"
	"os"
	"strings"

	helmclient "github.com/operator-framework/helm-operator-plugins/pkg/client"
	"helm.sh/helm/v3/pkg/chart"
	"helm.sh/helm/v3/pkg/chart/loader"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/runtime"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/healthz"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"

	aegisv1alpha1 "github.com/nextgridit-team/Aegis-WAF/deploy/operator/api/v1alpha1"
	"github.com/nextgridit-team/Aegis-WAF/deploy/operator/internal/controller"
)

const (
	// chartDirectory is where the image carries the chart.
	chartDirectory = "/opt/aegis-waf/chart"
	// serviceAccountNamespaceFile names the Operator's own namespace when
	// WATCH_NAMESPACE is not set.
	serviceAccountNamespaceFile = "/var/run/secrets/kubernetes.io/serviceaccount/namespace"
)

// options are the command-line settings of the Operator.
type options struct {
	chartPath      string
	metricsAddr    string
	probeAddr      string
	watchNamespace string
}

func main() {
	opts := options{}
	flag.StringVar(&opts.chartPath, "chart-path", chartDirectory, "directory that holds the aegis-waf Helm chart")
	flag.StringVar(&opts.metricsAddr, "metrics-bind-address", "0", "address the metrics endpoint listens on; 0 turns it off")
	flag.StringVar(&opts.probeAddr, "health-probe-bind-address", ":8081", "address the health probes listen on")
	flag.StringVar(&opts.watchNamespace, "watch-namespace", os.Getenv("WATCH_NAMESPACE"), "comma-separated namespaces to watch; empty watches the Operator's own namespace, or all when that cannot be read")
	zapOptions := zap.Options{}
	zapOptions.BindFlags(flag.CommandLine)
	flag.Parse()

	ctrl.SetLogger(zap.New(zap.UseFlagOptions(&zapOptions)))
	if err := run(opts); err != nil {
		ctrl.Log.Error(err, "the Operator stopped")
		os.Exit(1)
	}
}

// run loads the chart, builds the manager and runs it until it is stopped.
func run(opts options) error {
	helmChart, err := loader.Load(opts.chartPath)
	if err != nil {
		return fmt.Errorf("load the Aegis WAF Helm chart from %s: %w", opts.chartPath, err)
	}
	namespaces := watchNamespaces(opts.watchNamespace, serviceAccountNamespaceFile)
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{
		clientgoscheme.AddToScheme,
		aegisv1alpha1.AddToScheme,
		appsv1.AddToScheme,
		corev1.AddToScheme,
	} {
		utilruntime.Must(add(scheme))
	}

	mgr, err := ctrl.NewManager(ctrl.GetConfigOrDie(), ctrl.Options{
		Scheme:                 scheme,
		Metrics:                metricsserver.Options{BindAddress: opts.metricsAddr},
		HealthProbeBindAddress: opts.probeAddr,
		Cache:                  cache.Options{DefaultNamespaces: namespaces},
	})
	if err != nil {
		return fmt.Errorf("build the manager: %w", err)
	}
	reconciler, err := newReconciler(mgr, helmChart)
	if err != nil {
		return err
	}
	if err := reconciler.SetupWithManager(mgr); err != nil {
		return fmt.Errorf("register the AegisWAF controller: %w", err)
	}
	if err := mgr.AddHealthzCheck("healthz", healthz.Ping); err != nil {
		return fmt.Errorf("add the health check: %w", err)
	}
	if err := mgr.AddReadyzCheck("readyz", healthz.Ping); err != nil {
		return fmt.Errorf("add the readiness check: %w", err)
	}
	if err := mgr.Start(ctrl.SetupSignalHandler()); err != nil {
		return fmt.Errorf("run the manager: %w", err)
	}
	return nil
}

// newReconciler wires the AegisWAF reconciler to the manager's client, the Helm
// release storage in the resource's namespace and the platform probe.
func newReconciler(mgr ctrl.Manager, helmChart *chart.Chart) (*controller.AegisWAFReconciler, error) {
	actionConfig, err := helmclient.NewActionConfigGetter(mgr.GetConfig(), mgr.GetRESTMapper())
	if err != nil {
		return nil, fmt.Errorf("create the Helm action configuration: %w", err)
	}
	releases, err := helmclient.NewActionClientGetter(actionConfig)
	if err != nil {
		return nil, fmt.Errorf("create the Helm release client: %w", err)
	}
	platform, err := controller.NewDiscoveryPlatform(mgr.GetConfig())
	if err != nil {
		return nil, err
	}
	return &controller.AegisWAFReconciler{
		Client:   mgr.GetClient(),
		Scheme:   mgr.GetScheme(),
		Chart:    helmChart,
		Releases: releases,
		Platform: platform,
		Recorder: mgr.GetEventRecorderFor("aegis-waf-operator"),
	}, nil
}

// watchNamespaces returns the namespaces the manager caches. A list from
// WATCH_NAMESPACE (OLM sets it from the OperatorGroup) or the Operator's own
// namespace keeps the cache inside the rights the Operator has; nil watches the
// whole cluster, which needs cluster-wide read rights and is meant for a local
// run against a test cluster only.
func watchNamespaces(env, namespaceFile string) map[string]cache.Config {
	names := strings.Split(env, ",")
	cacheNamespaces := map[string]cache.Config{}
	for _, name := range names {
		if trimmed := strings.TrimSpace(name); trimmed != "" {
			cacheNamespaces[trimmed] = cache.Config{}
		}
	}
	if len(cacheNamespaces) > 0 {
		return cacheNamespaces
	}
	// The path is the fixed service account file, never input from a caller.
	own, err := os.ReadFile(namespaceFile) //nolint:gosec // fixed service account namespace file
	if err == nil && strings.TrimSpace(string(own)) != "" {
		return map[string]cache.Config{strings.TrimSpace(string(own)): {}}
	}
	return nil
}
