package v1alpha1

import (
	"strings"
	"testing"
)

func TestWithDefaultsFillsEveryOmittedSetting(t *testing.T) {
	spec := AegisWAFSpec{}.WithDefaults()

	if spec.Image.Tag != DefaultImageTag {
		t.Fatalf("image.tag = %q, want %q", spec.Image.Tag, DefaultImageTag)
	}
	if spec.Service.Type != DefaultServiceType {
		t.Fatalf("service.type = %q, want %q", spec.Service.Type, DefaultServiceType)
	}
	if spec.Postgres.Enabled == nil || !*spec.Postgres.Enabled {
		t.Fatalf("postgres.enabled = %v, want true", spec.Postgres.Enabled)
	}
	if spec.Postgres.Storage != DefaultPostgresStorage {
		t.Fatalf("postgres.storage = %q, want %q", spec.Postgres.Storage, DefaultPostgresStorage)
	}
	if spec.Secrets.ExistingSecret != "" {
		t.Fatalf("secrets.existingSecret = %q, want empty", spec.Secrets.ExistingSecret)
	}
}

func TestWithDefaultsKeepsChosenSettings(t *testing.T) {
	disabled := false
	spec := AegisWAFSpec{
		Image:    ImageSpec{Tag: "stable"},
		Service:  ServiceSpec{Type: "ClusterIP"},
		Postgres: PostgresSpec{Enabled: &disabled, Storage: "500Mi"},
		Secrets:  SecretsSpec{ExistingSecret: "my-secret"},
	}.WithDefaults()

	if spec.Image.Tag != "stable" || spec.Service.Type != "ClusterIP" || spec.Postgres.Storage != "500Mi" {
		t.Fatalf("chosen settings were replaced: %+v", spec)
	}
	if spec.Postgres.PostgresEnabled() {
		t.Fatal("postgres.enabled true, want the chosen false")
	}
	if spec.Secrets.SecretName() != "my-secret" {
		t.Fatalf("SecretName() = %q, want my-secret", spec.Secrets.SecretName())
	}
}

func TestSecretNameIsTheCreatedSecretByDefault(t *testing.T) {
	if got := (SecretsSpec{}).SecretName(); got != DefaultedSecretName {
		t.Fatalf("SecretName() = %q, want %q", got, DefaultedSecretName)
	}
}

func TestValidateAcceptsEveryDocumentedSetting(t *testing.T) {
	disabled := false
	valid := []AegisWAFSpec{
		{},
		{Image: ImageSpec{Tag: "latest"}},
		{Image: ImageSpec{Tag: "stable"}},
		{Image: ImageSpec{Tag: "v1.0.0"}},
		{Image: ImageSpec{Tag: "v1.2.3-rc1"}},
		{Service: ServiceSpec{Type: "LoadBalancer"}},
		{Service: ServiceSpec{Type: "NodePort"}},
		{Service: ServiceSpec{Type: "ClusterIP"}},
		{Postgres: PostgresSpec{Storage: "10Gi"}},
		{Postgres: PostgresSpec{Storage: "1.5Ti"}},
		{Postgres: PostgresSpec{StorageClassName: "fast-ssd"}},
		{Postgres: PostgresSpec{Enabled: &disabled}, Secrets: SecretsSpec{ExistingSecret: "aegis-waf-secrets"}},
		{Secrets: SecretsSpec{ExistingSecret: "my.secret-name"}},
	}
	for index, spec := range valid {
		if err := spec.Validate(); err != nil {
			t.Fatalf("case %d (%+v) was refused: %v", index, spec, err)
		}
	}
}

func TestValidateRefusesWrongSettingsWithAClearMessage(t *testing.T) {
	disabled := false
	cases := []struct {
		name string
		spec AegisWAFSpec
		want string
	}{
		{name: "image tag", spec: AegisWAFSpec{Image: ImageSpec{Tag: "nightly"}}, want: `spec.image.tag "nightly" is not latest, stable or a version tag such as v1.0.0`},
		{name: "image tag prefix", spec: AegisWAFSpec{Image: ImageSpec{Tag: "1.0.0"}}, want: `spec.image.tag "1.0.0"`},
		{name: "service type", spec: AegisWAFSpec{Service: ServiceSpec{Type: "ExternalName"}}, want: `spec.service.type "ExternalName" is not LoadBalancer, NodePort or ClusterIP`},
		{name: "storage size", spec: AegisWAFSpec{Postgres: PostgresSpec{Storage: "10 gigabytes"}}, want: `spec.postgres.storage "10 gigabytes" is not a size such as 10Gi or 500Mi`},
		{name: "storage class", spec: AegisWAFSpec{Postgres: PostgresSpec{StorageClassName: "Fast_SSD"}}, want: `spec.postgres.storageClassName "Fast_SSD" is not a storage class name`},
		{name: "secret name", spec: AegisWAFSpec{Secrets: SecretsSpec{ExistingSecret: "My Secret"}}, want: `spec.secrets.existingSecret "My Secret" is not a Secret name`},
		{name: "secret name length", spec: AegisWAFSpec{Secrets: SecretsSpec{ExistingSecret: strings.Repeat("a", 254)}}, want: "spec.secrets.existingSecret is longer than 253 characters"},
		{name: "existing database without secret", spec: AegisWAFSpec{Postgres: PostgresSpec{Enabled: &disabled}}, want: "spec.postgres.enabled is false and spec.secrets.existingSecret is empty"},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			err := testCase.spec.Validate()
			if err == nil {
				t.Fatalf("%+v was accepted", testCase.spec)
			}
			if !IsSpecError(err) {
				t.Fatalf("error is not a SpecError: %v", err)
			}
			if !strings.Contains(err.Error(), testCase.want) {
				t.Fatalf("message = %q, want it to contain %q", err.Error(), testCase.want)
			}
		})
	}
}

func TestIsSpecErrorRejectsOtherErrors(t *testing.T) {
	if IsSpecError(nil) {
		t.Fatal("IsSpecError(nil) = true")
	}
	if IsSpecError(errString("boom")) {
		t.Fatal("IsSpecError(plain error) = true")
	}
}

// errString is a plain error for the negative case above.
type errString string

func (e errString) Error() string { return string(e) }
