// Package v1alpha1 holds the AegisWAF API types that the Operator reconciles.
package v1alpha1

import metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

// Default values of the AegisWAF settings. They match the defaults of the Helm
// chart in deploy/helm/aegis-waf.
const (
	// DefaultImageTag follows the newest build of the main branch.
	DefaultImageTag = "latest"
	// DefaultServiceType publishes the http and https listeners through a
	// load balancer, as the chart does.
	DefaultServiceType = "LoadBalancer"
	// DefaultPostgresStorage is the size of the bundled PostgreSQL volume.
	DefaultPostgresStorage = "10Gi"
	// DefaultPostgresEnabled installs the bundled PostgreSQL.
	DefaultPostgresEnabled = true
	// DefaultedSecretName is the Secret the chart creates once and keeps when
	// secrets.existingSecret is empty.
	DefaultedSecretName = "aegis-waf-secrets"
)

// AegisWAFSpec defines the settings a user chooses for one Aegis WAF
// installation. Everything else follows the chart in deploy/helm/aegis-waf.
// The empty-string check uses size(...) > 0 rather than an empty literal
// because gofmt rewrites two single quotes in a doc comment into a typographic
// quote, which the CEL parser rejects.
// +kubebuilder:validation:XValidation:rule="!has(self.postgres) || !has(self.postgres.enabled) || self.postgres.enabled || (has(self.secrets) && has(self.secrets.existingSecret) && size(self.secrets.existingSecret) > 0)",message="spec.postgres.enabled is false: set spec.secrets.existingSecret to a Secret that holds database_url, or leave postgres.enabled true to use the bundled PostgreSQL"
type AegisWAFSpec struct {
	// Image selects the Aegis WAF image tag.
	// +optional
	Image ImageSpec `json:"image,omitempty"`

	// Service selects how the public http and https listeners are published.
	// +optional
	Service ServiceSpec `json:"service,omitempty"`

	// Postgres selects the bundled PostgreSQL or an existing database.
	// +optional
	Postgres PostgresSpec `json:"postgres,omitempty"`

	// Secrets selects the Secret that holds the encryption key and database
	// password.
	// +optional
	Secrets SecretsSpec `json:"secrets,omitempty"`
}

// ImageSpec chooses the Aegis WAF image.
type ImageSpec struct {
	// Tag is the Aegis WAF image tag: latest (the default) follows the newest
	// build, stable the newest finished release, and a version tag such as
	// v1.0.0 stays on that release.
	// +optional
	// +kubebuilder:default=latest
	// +kubebuilder:validation:Pattern=`^(latest|stable|v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z]+(\.[0-9A-Za-z]+)*)?)$`
	Tag string `json:"tag,omitempty"`
}

// ServiceSpec chooses how the public listeners are published.
type ServiceSpec struct {
	// Type is the Service type of the public http and https listeners.
	// NodePort publishes fixed ports on every node; ClusterIP publishes no
	// address outside the cluster.
	// +optional
	// +kubebuilder:default=LoadBalancer
	// +kubebuilder:validation:Enum=LoadBalancer;NodePort;ClusterIP
	Type string `json:"type,omitempty"`
}

// PostgresSpec chooses the database.
type PostgresSpec struct {
	// Enabled installs the bundled PostgreSQL with a volume. Set it to false
	// together with secrets.existingSecret to use an existing database.
	// +optional
	// +kubebuilder:default=true
	Enabled *bool `json:"enabled,omitempty"`

	// Storage is the size of the PostgreSQL volume, for example 10Gi or 500Mi.
	// It applies only while the bundled PostgreSQL is enabled.
	// +optional
	// +kubebuilder:default=10Gi
	// +kubebuilder:validation:Pattern=`^[1-9][0-9]*(\.[0-9]+)?(Ki|Mi|Gi|Ti|Pi|Ei)$`
	Storage string `json:"storage,omitempty"`

	// StorageClassName names the storage class of the PostgreSQL volume. Empty
	// uses the cluster's default storage class.
	// +optional
	// +kubebuilder:validation:Pattern=`^$|^[a-z0-9]([-a-z0-9.]*[a-z0-9])?$`
	StorageClassName string `json:"storageClassName,omitempty"`
}

// SecretsSpec chooses the Secret with the encryption key and database
// password.
type SecretsSpec struct {
	// ExistingSecret names your own Secret that holds database_url,
	// encryption_key and bootstrap_secret, plus postgres_password while the
	// bundled PostgreSQL is enabled. When empty the chart creates
	// aegis-waf-secrets once, keeps it when the resource is removed and reuses
	// it afterwards.
	// +optional
	// +kubebuilder:validation:Pattern=`^$|^[a-z0-9]([-a-z0-9.]*[a-z0-9])?$`
	// +kubebuilder:validation:MaxLength=253
	ExistingSecret string `json:"existingSecret,omitempty"`
}

// AegisWAFStatus reports what the Operator did and why it stopped.
type AegisWAFStatus struct {
	// ObservedGeneration is the generation of the spec the status describes.
	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`

	// Conditions report the state of the installation. The Ready condition
	// carries one short message: what the Operator installed or why it waits.
	// +optional
	// +listType=map
	// +listMapKey=type
	Conditions []metav1.Condition `json:"conditions,omitempty"`

	// Version is the Aegis WAF image tag of the installation.
	// +optional
	Version string `json:"version,omitempty"`

	// SecretName is the Secret that holds database_url, encryption_key and
	// bootstrap_secret.
	// +optional
	SecretName string `json:"secretName,omitempty"`

	// Platform is the cluster platform the Operator detected: OpenShift for
	// OKD and OpenShift, Kubernetes otherwise.
	// +optional
	Platform string `json:"platform,omitempty"`
}

// Condition types and reasons the Operator writes into the status.
const (
	// ConditionReady is true while the installation runs and its pods report
	// ready.
	ConditionReady = "Ready"

	// ReasonProvisioned: the installation is ready.
	ReasonProvisioned = "Provisioned"
	// ReasonProgressing: the release is applied and pods are still starting.
	ReasonProgressing = "Progressing"
	// ReasonInvalidSpec: the settings cannot be installed as given.
	ReasonInvalidSpec = "InvalidSpec"
	// ReasonMultipleInstances: another AegisWAF in the namespace owns the fixed
	// resource names.
	ReasonMultipleInstances = "MultipleInstances"
	// ReasonInstallFailed: the Helm install failed.
	ReasonInstallFailed = "InstallFailed"
	// ReasonUpgradeFailed: the Helm upgrade failed.
	ReasonUpgradeFailed = "UpgradeFailed"
	// ReasonReconcileFailed: the release could not be read or reconciled.
	ReasonReconcileFailed = "ReconcileFailed"
	// ReasonUninstallFailed: removing the release failed.
	ReasonUninstallFailed = "UninstallFailed"
	// ReasonPlatformDetectionFailed: the cluster platform could not be found.
	ReasonPlatformDetectionFailed = "PlatformDetectionFailed"
)

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:shortName=aegis
// +kubebuilder:printcolumn:name="Ready",type=string,JSONPath=`.status.conditions[?(@.type=="Ready")].status`
// +kubebuilder:printcolumn:name="Version",type=string,JSONPath=`.status.version`
// +kubebuilder:printcolumn:name="Platform",type=string,JSONPath=`.status.platform`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`

// AegisWAF is one Aegis WAF installation. The Operator renders the Helm chart
// in deploy/helm/aegis-waf with the settings below, so installing this resource
// installs the same pods, Service, database and network policies as the chart.
type AegisWAF struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	// Spec is the set of settings a user chooses.
	// +optional
	Spec AegisWAFSpec `json:"spec,omitempty"`

	// Status reports what the Operator did.
	// +optional
	Status AegisWAFStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// AegisWAFList lists AegisWAF resources.
type AegisWAFList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`

	// Items are the AegisWAF resources in the list.
	Items []AegisWAF `json:"items"`
}

func init() {
	SchemeBuilder.Register(&AegisWAF{}, &AegisWAFList{})
}
