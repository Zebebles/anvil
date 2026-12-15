package repository

import (
	"strings"
	"testing"

	"github.com/pulumi/pulumi/sdk/v3/go/pulumi"
)

func TestResolveConfig(t *testing.T) {
	off := false
	tests := []struct {
		name    string
		args    RepositoryArgs
		want    repositoryConfig
		wantErr string
	}{
		{"defaults", RepositoryArgs{}, repositoryConfig{false, true, 10, false}, ""},
		{"opt outs", RepositoryArgs{MutableTags: true, ScanOnPush: &off, KeepImages: 3, ForceDelete: true}, repositoryConfig{true, false, 3, true}, ""},
		{"negative keep", RepositoryArgs{KeepImages: -1}, repositoryConfig{}, "keepImages must be at least 1"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := resolveConfig("app", tt.args)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("error = %v, want it to contain %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tt.want {
				t.Errorf("config = %+v, want %+v", got, tt.want)
			}
		})
	}
}

// Immutable tags, scan on push, AES256 unless a KMS key is given, no force delete.
func TestRepositoryPropsSecureDefaults(t *testing.T) {
	cfg, _ := resolveConfig("app", RepositoryArgs{})
	props := repositoryProps("dev-app-repository-abc", cfg, nil)

	if props["imageTagMutability"] != pulumi.String("IMMUTABLE") {
		t.Errorf("imageTagMutability = %v, want IMMUTABLE", props["imageTagMutability"])
	}
	if scan := props["imageScanningConfiguration"].(pulumi.Map)["scanOnPush"]; scan != pulumi.Bool(true) {
		t.Errorf("scanOnPush = %v, want true", scan)
	}
	if props["forceDelete"] != pulumi.Bool(false) {
		t.Errorf("forceDelete = %v, want false", props["forceDelete"])
	}
	enc := props["encryptionConfigurations"].(pulumi.Array)[0].(pulumi.Map)
	if enc["encryptionType"] != pulumi.String("AES256") {
		t.Errorf("encryptionType = %v, want AES256", enc["encryptionType"])
	}

	key := pulumi.String("arn:aws:kms:us-east-1:123456789012:key/abc")
	kms := repositoryProps("n", cfg, key)["encryptionConfigurations"].(pulumi.Array)[0].(pulumi.Map)
	if kms["encryptionType"] != pulumi.String("KMS") || kms["kmsKey"] != key {
		t.Errorf("encryption = %v, want KMS with the given key", kms)
	}
}

func TestLifecyclePolicyKeepsLastImages(t *testing.T) {
	got, err := lifecyclePolicy(10)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"rules":[{"action":{"type":"expire"},"description":"Keep the last 10 images","rulePriority":1,"selection":{"countNumber":10,"countType":"imageCountMoreThan","tagStatus":"any"}}]}`
	if got != want {
		t.Errorf("policy = %s\nwant     %s", got, want)
	}
}

func TestPhysicalNameIsLowercase(t *testing.T) {
	if got := physicalName("Dev", "MyApp", "abc"); got != "dev-myapp-repository-abc" {
		t.Errorf("name = %q", got)
	}
}
