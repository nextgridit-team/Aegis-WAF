// Package v1alpha1 defines the AegisWAF custom resource.
// +kubebuilder:object:generate=true
// +groupName=aegis.nextgridit.com
package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

var (
	// GroupVersion is the API group and version of the AegisWAF resource.
	GroupVersion = schema.GroupVersion{Group: "aegis.nextgridit.com", Version: "v1alpha1"}

	// SchemeBuilder collects the functions that add the AegisWAF types to a scheme.
	SchemeBuilder = runtime.NewSchemeBuilder(addKnownTypes)

	// AddToScheme adds the AegisWAF types to a scheme.
	AddToScheme = SchemeBuilder.AddToScheme
)

// addKnownTypes registers the AegisWAF types of GroupVersion with scheme.
func addKnownTypes(scheme *runtime.Scheme) error {
	scheme.AddKnownTypes(GroupVersion, &AegisWAF{}, &AegisWAFList{})
	metav1.AddToGroupVersion(scheme, GroupVersion)
	return nil
}
