// Package v1alpha1 defines the AegisWAF custom resource.
// +kubebuilder:object:generate=true
// +groupName=aegis.nextgridit.com
package v1alpha1

import (
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/scheme"
)

var (
	// GroupVersion is the API group and version of the AegisWAF resource.
	GroupVersion = schema.GroupVersion{Group: "aegis.nextgridit.com", Version: "v1alpha1"}

	// SchemeBuilder collects the types that AddToScheme registers.
	SchemeBuilder = &scheme.Builder{GroupVersion: GroupVersion}

	// AddToScheme adds the AegisWAF types to a scheme.
	AddToScheme = SchemeBuilder.AddToScheme
)
