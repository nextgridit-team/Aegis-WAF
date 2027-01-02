package v1alpha1

import (
	"errors"
	"fmt"
	"regexp"
)

var (
	// imageTagPattern accepts latest, stable and version tags, the same values
	// the chart documents for image.tag.
	imageTagPattern = regexp.MustCompile(`^(latest|stable|v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z]+(\.[0-9A-Za-z]+)*)?)$`)
	// postgresStoragePattern matches sizes such as 10Gi or 500Mi, as the chart's
	// values schema does.
	postgresStoragePattern = regexp.MustCompile(`^[1-9][0-9]*(\.[0-9]+)?(Ki|Mi|Gi|Ti|Pi|Ei)$`)
	// namePattern matches an empty value or a DNS subdomain name, as the chart's
	// values schema does.
	namePattern = regexp.MustCompile(`^$|^[a-z0-9]([-a-z0-9.]*[a-z0-9])?$`)
)

// serviceTypes are the Service types the chart documents.
var serviceTypes = map[string]bool{
	"LoadBalancer": true,
	"NodePort":     true,
	"ClusterIP":    true,
}

// SpecError reports settings that cannot be installed as given. The message is
// written into the Ready condition of the resource and sent as an event.
type SpecError struct {
	message string
}

// Error returns the message.
func (e *SpecError) Error() string {
	return e.message
}

// NewSpecError returns a SpecError with the given message.
func NewSpecError(format string, args ...any) error {
	return &SpecError{message: fmt.Sprintf(format, args...)}
}

// WithDefaults returns a copy of the spec with every omitted setting filled in
// with the chart's default. The API server applies the same defaults through
// the CRD schema; this covers a resource that skips the schema or a value that
// was cleared.
func (s AegisWAFSpec) WithDefaults() AegisWAFSpec {
	out := s
	if out.Image.Tag == "" {
		out.Image.Tag = DefaultImageTag
	}
	if out.Service.Type == "" {
		out.Service.Type = DefaultServiceType
	}
	if out.Postgres.Enabled == nil {
		enabled := DefaultPostgresEnabled
		out.Postgres.Enabled = &enabled
	}
	if out.Postgres.Storage == "" {
		out.Postgres.Storage = DefaultPostgresStorage
	}
	return out
}

// PostgresEnabled reports whether the bundled PostgreSQL is installed.
func (s PostgresSpec) PostgresEnabled() bool {
	if s.Enabled == nil {
		return DefaultPostgresEnabled
	}
	return *s.Enabled
}

// SecretName is the Secret that holds database_url, encryption_key and
// bootstrap_secret: the named Secret, or the one the chart creates.
func (s SecretsSpec) SecretName() string {
	if s.ExistingSecret != "" {
		return s.ExistingSecret
	}
	return DefaultedSecretName
}

// Validate checks the settings against what the chart accepts and returns a
// SpecError with a message that names the field and how to fix it. The API
// server applies the same patterns through the CRD schema; this check is what
// writes the readable message into the status.
func (s AegisWAFSpec) Validate() error {
	spec := s.WithDefaults()
	if !imageTagPattern.MatchString(spec.Image.Tag) {
		return NewSpecError("spec.image.tag %q is not latest, stable or a version tag such as v1.0.0", spec.Image.Tag)
	}
	if !serviceTypes[spec.Service.Type] {
		return NewSpecError("spec.service.type %q is not LoadBalancer, NodePort or ClusterIP", spec.Service.Type)
	}
	if !postgresStoragePattern.MatchString(spec.Postgres.Storage) {
		return NewSpecError("spec.postgres.storage %q is not a size such as 10Gi or 500Mi", spec.Postgres.Storage)
	}
	if !namePattern.MatchString(spec.Postgres.StorageClassName) {
		return NewSpecError("spec.postgres.storageClassName %q is not a storage class name", spec.Postgres.StorageClassName)
	}
	if !namePattern.MatchString(spec.Secrets.ExistingSecret) {
		return NewSpecError("spec.secrets.existingSecret %q is not a Secret name", spec.Secrets.ExistingSecret)
	}
	if len(spec.Secrets.ExistingSecret) > 253 {
		return NewSpecError("spec.secrets.existingSecret is longer than 253 characters")
	}
	if !spec.Postgres.PostgresEnabled() && spec.Secrets.ExistingSecret == "" {
		return NewSpecError("spec.postgres.enabled is false and spec.secrets.existingSecret is empty: set spec.secrets.existingSecret to a Secret that holds database_url, or leave postgres.enabled true to use the bundled PostgreSQL")
	}
	return nil
}

// IsSpecError reports whether err is a SpecError, meaning a change to the
// resource is needed before trying again.
func IsSpecError(err error) bool {
	var specErr *SpecError
	return errors.As(err, &specErr)
}
