package repository

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/anvil-cloud/anvil/provider/internal/hatch"
	provider "github.com/anvil-cloud/anvil/provider/internal/shared"
	"github.com/pulumi/pulumi-aws/sdk/v7/go/aws/ecr"
	p "github.com/pulumi/pulumi-go-provider"
	"github.com/pulumi/pulumi-go-provider/infer"
	"github.com/pulumi/pulumi/sdk/v3/go/pulumi"
	c "github.com/pulumi/pulumi/sdk/v3/go/pulumi/config"
)

// defaultKeepImages is how many images the lifecycle policy keeps when
// keepImages is not set. Enough to roll back a few releases, small enough
// that storage stays at cents per month for typical images.
const defaultKeepImages = 10

// RepositoryArgs defines the inputs for an Anvil-managed ECR repository.
type RepositoryArgs struct {
	// MutableTags lets a tag be pushed again to point at a different image.
	// Default: false (IMMUTABLE), so a deployed tag always means the same image.
	MutableTags bool `pulumi:"mutableTags,optional"`

	// ScanOnPush runs ECR basic vulnerability scanning on every push.
	// Default: true. Basic scanning has no charge.
	ScanOnPush *bool `pulumi:"scanOnPush,optional"`

	// KmsKeyArn encrypts images with this customer managed KMS key instead of
	// the default AES256 (S3-managed keys). Incurs KMS key and API cost.
	// Changing it replaces the repository.
	KmsKeyArn pulumi.StringInput `pulumi:"kmsKeyArn,optional"`

	// KeepImages is how many of the most recently pushed images the lifecycle
	// policy keeps; older ones are expired. Default: 10.
	KeepImages int `pulumi:"keepImages,optional"`

	// ForceDelete deletes the repository even if it still holds images.
	// Default: false, so a destroy fails rather than silently deleting images.
	ForceDelete bool `pulumi:"forceDelete,optional"`

	Hatch map[string]map[string]interface{} `pulumi:"hatch,optional"`
}

// Repository is the Anvil-managed ECR repository component resource.
type Repository struct {
	pulumi.ResourceState

	// Arn is the ARN of the repository.
	Arn pulumi.StringOutput `pulumi:"arn"`

	// RepositoryName is the physical name of the repository.
	RepositoryName pulumi.StringOutput `pulumi:"repositoryName"`

	// RepositoryUrl is the URL to tag and push images to,
	// e.g. 123456789012.dkr.ecr.us-east-1.amazonaws.com/name.
	RepositoryUrl pulumi.StringOutput `pulumi:"repositoryUrl"`

	// RegistryId is the account ID of the registry holding the repository.
	RegistryId pulumi.StringOutput `pulumi:"registryId"`

	name string
}

func (r *Repository) Name() string {
	return r.name
}

func (r *Repository) Annotate(a infer.Annotator) {
	a.SetToken("aws", "Repository")
	a.Describe(&r, "An Anvil-managed ECR repository. Immutable tags, scan on push, encryption at rest and a lifecycle policy that keeps the last 10 images are on by default at no extra cost.")
}

// repositoryConfig is the resolved, validated configuration.
type repositoryConfig struct {
	mutableTags bool
	scanOnPush  bool
	keepImages  int
	forceDelete bool
}

func resolveConfig(name string, args RepositoryArgs) (repositoryConfig, error) {
	cfg := repositoryConfig{
		mutableTags: args.MutableTags,
		scanOnPush:  args.ScanOnPush == nil || *args.ScanOnPush,
		keepImages:  defaultKeepImages,
		forceDelete: args.ForceDelete,
	}
	if args.KeepImages < 0 {
		return cfg, fmt.Errorf("repository %q: keepImages must be at least 1, got %d", name, args.KeepImages)
	}
	if args.KeepImages > 0 {
		cfg.keepImages = args.KeepImages
	}
	return cfg, nil
}

// physicalName builds the repository name. ECR names must be lowercase.
func physicalName(stage, name, stageId string) string {
	return strings.ToLower(provider.PhysicalName(stage, name, "repository", stageId))
}

// repositoryProps are the inputs for the aws:ecr/repository:Repository.
func repositoryProps(physical string, cfg repositoryConfig, kmsKeyArn pulumi.StringInput) pulumi.Map {
	mutability := "IMMUTABLE"
	if cfg.mutableTags {
		mutability = "MUTABLE"
	}

	encryption := pulumi.Map{"encryptionType": pulumi.String("AES256")}
	if kmsKeyArn != nil {
		encryption = pulumi.Map{
			"encryptionType": pulumi.String("KMS"),
			"kmsKey":         kmsKeyArn,
		}
	}

	return pulumi.Map{
		"name":               pulumi.String(physical),
		"imageTagMutability": pulumi.String(mutability),
		"imageScanningConfiguration": pulumi.Map{
			"scanOnPush": pulumi.Bool(cfg.scanOnPush),
		},
		"encryptionConfigurations": pulumi.Array{encryption},
		"forceDelete":              pulumi.Bool(cfg.forceDelete),
		"tags": pulumi.StringMap{
			"ManagedBy": pulumi.String("anvil"),
		},
	}
}

// lifecyclePolicy keeps the keepImages most recently pushed images, tagged or
// not, and expires the rest.
func lifecyclePolicy(keepImages int) (string, error) {
	doc := map[string]interface{}{
		"rules": []map[string]interface{}{{
			"rulePriority": 1,
			"description":  fmt.Sprintf("Keep the last %d images", keepImages),
			"selection": map[string]interface{}{
				"tagStatus":   "any",
				"countType":   "imageCountMoreThan",
				"countNumber": keepImages,
			},
			"action": map[string]string{"type": "expire"},
		}},
	}
	b, err := json.Marshal(doc)
	if err != nil {
		return "", fmt.Errorf("failed to marshal lifecycle policy: %w", err)
	}
	return string(b), nil
}

func NewRepository(ctx *pulumi.Context, name string, args RepositoryArgs, opts ...pulumi.ResourceOption) (*Repository, error) {
	cfg, err := resolveConfig(name, args)
	if err != nil {
		return nil, err
	}

	r := &Repository{name: name}

	provider.NewContext(ctx)

	conf := c.New(ctx, "anvil")
	stage := conf.Require("stage")
	stageId := conf.Require("stageId")

	opts = provider.WithDefault(opts, true)

	if err := ctx.RegisterComponentResource(p.GetTypeToken(ctx), name, r, opts...); err != nil {
		return nil, err
	}

	// ── 1. Repository ──────────────────────────────────
	props := hatch.Merge(args.Hatch["repository"], repositoryProps(physicalName(stage, name, stageId), cfg, args.KmsKeyArn))
	repo := &ecr.Repository{}
	if err := ctx.RegisterResource("aws:ecr/repository:Repository", name, props, repo, pulumi.Parent(r)); err != nil {
		return nil, fmt.Errorf("failed to create repository %q: %w", name, err)
	}

	// ── 2. Lifecycle policy ────────────────────────────
	policy, err := lifecyclePolicy(cfg.keepImages)
	if err != nil {
		return nil, err
	}
	if _, err := ecr.NewLifecyclePolicy(ctx, name+"-lifecycle", &ecr.LifecyclePolicyArgs{
		Repository: repo.Name,
		Policy:     pulumi.String(policy),
	}, pulumi.Parent(r)); err != nil {
		return nil, fmt.Errorf("failed to create lifecycle policy for repository %q: %w", name, err)
	}

	// ── 3. Wire outputs ────────────────────────────────
	r.Arn = repo.Arn
	r.RepositoryName = repo.Name
	r.RepositoryUrl = repo.RepositoryUrl
	r.RegistryId = repo.RegistryId

	ctx.RegisterResourceOutputs(r, pulumi.Map{
		"arn":            repo.Arn,
		"repositoryName": repo.Name,
		"repositoryUrl":  repo.RepositoryUrl,
		"registryId":     repo.RegistryId,
	})

	return r, nil
}
