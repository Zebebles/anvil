package instance

import (
	"fmt"
	"strings"

	"github.com/anvil-cloud/anvil/provider/internal/hatch"
	provider "github.com/anvil-cloud/anvil/provider/internal/shared"
	"github.com/anvil-cloud/anvil/provider/internal/vpcsg"
	"github.com/pulumi/pulumi-aws/sdk/v7/go/aws/ec2"
	"github.com/pulumi/pulumi-aws/sdk/v7/go/aws/iam"
	"github.com/pulumi/pulumi-aws/sdk/v7/go/aws/ssm"
	p "github.com/pulumi/pulumi-go-provider"
	"github.com/pulumi/pulumi-go-provider/infer"
	"github.com/pulumi/pulumi/sdk/v3/go/pulumi"
	c "github.com/pulumi/pulumi/sdk/v3/go/pulumi/config"
)

// Compile-time check: Instance must implement provider.GrantTarget
var _ provider.GrantTarget = (*Instance)(nil)

const (
	defaultInstanceType = "t4g.nano"
	ssmManagedCoreArn   = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
)

// defaultAmiParameters are the public SSM parameters for the latest Amazon
// Linux 2023 AMI, which ships with the SSM agent.
var defaultAmiParameters = map[string]string{
	"arm64":  "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-arm64",
	"x86_64": "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64",
}

// InstanceVpcCidrArgs defines a CIDR-scoped egress rule.
type InstanceVpcCidrArgs struct {
	// Range is the IPv4 CIDR block to allow outbound traffic to.
	Range string `pulumi:"range"`

	// Ports is the list of TCP ports to allow to this CIDR.
	Ports []int `pulumi:"ports"`
}

// InstanceVpcArgs places the instance in a VPC and declares its outbound
// access. Nothing can reach the instance: its security group has no
// inbound rules.
type InstanceVpcArgs struct {
	// VpcId is the ID of the VPC. Pass vpc.vpcId.
	VpcId pulumi.StringInput `pulumi:"vpcId"`

	// PrivateSubnetIds places the instance in the first of these subnets.
	// Pass vpc.privateSubnetIds. Ignored when SubnetId is set.
	PrivateSubnetIds pulumi.StringArrayInput `pulumi:"privateSubnetIds,optional"`

	// SubnetId places the instance in this subnet.
	SubnetId pulumi.StringInput `pulumi:"subnetId,optional"`

	// HasNat says the subnet routes outbound traffic through NAT. Adds
	// outbound 443 to 0.0.0.0/0, enough for SSM, ECR and package mirrors.
	HasNat bool `pulumi:"hasNat,optional"`

	// AllowAllOutbound adds the rule AWS puts on a new security group (all
	// traffic to 0.0.0.0/0). Off by default.
	AllowAllOutbound bool `pulumi:"allowAllOutbound,optional"`

	// CIDRs defines CIDR-scoped egress rules.
	CIDRs []InstanceVpcCidrArgs `pulumi:"cidrs,optional"`
}

// InstanceArgs defines the inputs for an Anvil-managed EC2 instance.
type InstanceArgs struct {
	// Vpc places the instance. Required.
	Vpc InstanceVpcArgs `pulumi:"vpc"`

	// InstanceType is the EC2 instance type. Default: "t4g.nano".
	InstanceType string `pulumi:"instanceType,optional"`

	// Ami is the AMI ID. When set, AmiParameter and Architecture are ignored.
	Ami pulumi.StringInput `pulumi:"ami,optional"`

	// AmiParameter is an SSM parameter holding an AMI ID, resolved when the
	// instance is created. Default: the latest Amazon Linux 2023 for
	// Architecture. Later changes to the parameter don't replace the
	// instance; set Ami to move to a new image.
	AmiParameter string `pulumi:"amiParameter,optional"`

	// Architecture picks the default AMI: "arm64" (default) or "x86_64".
	// It must match InstanceType.
	Architecture string `pulumi:"architecture,optional"`

	// UserData is a script run on first boot.
	UserData pulumi.StringInput `pulumi:"userData,optional"`

	// RootVolumeSize is the root volume size in GiB. Default: the AMI's size.
	RootVolumeSize int `pulumi:"rootVolumeSize,optional"`

	// PublicIp gives the instance a public IPv4 address. Needs a public
	// subnet. AWS charges for public IPv4 addresses while the instance runs.
	// Adds outbound 443 to 0.0.0.0/0. Default: false.
	PublicIp bool `pulumi:"publicIp,optional"`

	// Ssm attaches AmazonSSMManagedInstanceCore so you can connect with SSM
	// Session Manager. Default: false.
	Ssm bool `pulumi:"ssm,optional"`

	// DetailedMonitoring sends CloudWatch metrics every minute instead of
	// every five. Costs about $2.10 per instance per month. Default: false.
	DetailedMonitoring bool `pulumi:"detailedMonitoring,optional"`

	// TerminationProtection blocks terminating the instance through the API
	// or console. Default: true. Turn it off before destroying or replacing
	// the instance.
	TerminationProtection *bool `pulumi:"terminationProtection,optional"`

	Hatch map[string]map[string]interface{} `pulumi:"hatch,optional"`
}

// Instance is the Anvil-managed EC2 instance component resource.
type Instance struct {
	pulumi.ResourceState

	InstanceId      pulumi.StringOutput `pulumi:"instanceId"`
	Arn             pulumi.StringOutput `pulumi:"arn"`
	PrivateIp       pulumi.StringOutput `pulumi:"privateIp"`
	RoleArn         pulumi.StringOutput `pulumi:"roleArn"`
	RoleName        pulumi.StringOutput `pulumi:"roleName"`
	SecurityGroupID pulumi.StringOutput `pulumi:"securityGroupId"`

	name string
}

func (i *Instance) Name() string {
	return i.name
}

func (i *Instance) RoleARN() pulumi.StringOutput {
	return i.RoleArn
}

func (i *Instance) Annotate(a infer.Annotator) {
	a.SetToken("aws", "Instance")
	a.Describe(&i, "An Anvil-managed EC2 instance. IMDSv2 only, an encrypted gp3 root volume, no public IP, a security group with no inbound rules, and its own instance role with no permissions until granted.")
}

// instanceConfig is the resolved, validated configuration.
type instanceConfig struct {
	instanceType          string
	amiParameter          string
	terminationProtection bool
	egress443             bool
}

func resolveConfig(name string, args InstanceArgs) (instanceConfig, error) {
	cfg := instanceConfig{
		instanceType:          args.InstanceType,
		amiParameter:          args.AmiParameter,
		terminationProtection: args.TerminationProtection == nil || *args.TerminationProtection,
		egress443:             args.PublicIp || args.Vpc.HasNat,
	}
	if cfg.instanceType == "" {
		cfg.instanceType = defaultInstanceType
	}
	if args.Vpc.VpcId == nil {
		return cfg, fmt.Errorf("instance %q: vpc.vpcId is required", name)
	}
	if args.Vpc.SubnetId == nil && args.Vpc.PrivateSubnetIds == nil {
		return cfg, fmt.Errorf("instance %q: set vpc.subnetId or vpc.privateSubnetIds", name)
	}
	if args.RootVolumeSize < 0 {
		return cfg, fmt.Errorf("instance %q: rootVolumeSize must be positive, got %d", name, args.RootVolumeSize)
	}
	for _, rule := range args.Vpc.CIDRs {
		if len(rule.Ports) == 0 {
			return cfg, fmt.Errorf("instance %q: vpc.cidrs range %q needs at least one port", name, rule.Range)
		}
	}
	if args.Ami == nil && cfg.amiParameter == "" {
		arch := args.Architecture
		if arch == "" {
			arch = "arm64"
		}
		param, ok := defaultAmiParameters[arch]
		if !ok {
			return cfg, fmt.Errorf("instance %q: architecture must be \"arm64\" or \"x86_64\", got %q", name, arch)
		}
		cfg.amiParameter = param
	}
	return cfg, nil
}

// burstable reports whether the instance type earns CPU credits (t2, t3,
// t3a, t4g). AWS launches t3 and t4g as "unlimited", which bills for
// sustained CPU above baseline; Anvil sets "standard" so cost stays flat.
func burstable(instanceType string) bool {
	return strings.HasPrefix(instanceType, "t")
}

// instanceProps are the inputs for the aws:ec2/instance:Instance.
func instanceProps(physical string, cfg instanceConfig, args InstanceArgs, ami, subnetId, sgId, profile pulumi.StringInput) pulumi.Map {
	rootVolume := pulumi.Map{
		"encrypted":           pulumi.Bool(true),
		"volumeType":          pulumi.String("gp3"),
		"deleteOnTermination": pulumi.Bool(true),
	}
	if args.RootVolumeSize > 0 {
		rootVolume["volumeSize"] = pulumi.Int(args.RootVolumeSize)
	}

	props := pulumi.Map{
		"ami":                      ami,
		"instanceType":             pulumi.String(cfg.instanceType),
		"subnetId":                 subnetId,
		"vpcSecurityGroupIds":      pulumi.StringArray{sgId},
		"iamInstanceProfile":       profile,
		"associatePublicIpAddress": pulumi.Bool(args.PublicIp),
		"monitoring":               pulumi.Bool(args.DetailedMonitoring),
		"disableApiTermination":    pulumi.Bool(cfg.terminationProtection),
		"metadataOptions": pulumi.Map{
			"httpEndpoint":            pulumi.String("enabled"),
			"httpTokens":              pulumi.String("required"), // IMDSv2 only
			"httpPutResponseHopLimit": pulumi.Int(1),
			"instanceMetadataTags":    pulumi.String("disabled"),
		},
		"rootBlockDevice": rootVolume,
		"tags": pulumi.StringMap{
			"Name":      pulumi.String(physical),
			"ManagedBy": pulumi.String("anvil"),
		},
	}
	if burstable(cfg.instanceType) {
		props["creditSpecification"] = pulumi.Map{"cpuCredits": pulumi.String("standard")}
	}
	if args.UserData != nil {
		props["userData"] = args.UserData
	}
	return props
}

const ec2AssumeRolePolicy = `{
	"Version": "2012-10-17",
	"Statement": [{
		"Effect": "Allow",
		"Principal": { "Service": "ec2.amazonaws.com" },
		"Action": "sts:AssumeRole"
	}]
}`

func NewInstance(ctx *pulumi.Context, name string, args InstanceArgs, opts ...pulumi.ResourceOption) (*Instance, error) {
	cfg, err := resolveConfig(name, args)
	if err != nil {
		return nil, err
	}

	inst := &Instance{name: name}

	provider.NewContext(ctx)

	conf := c.New(ctx, "anvil")
	stage := conf.Require("stage")
	stageId := conf.Require("stageId")

	opts = provider.WithDefault(opts, true)

	if err := ctx.RegisterComponentResource(p.GetTypeToken(ctx), name, inst, opts...); err != nil {
		return nil, err
	}

	// ── 1. Instance role and profile ───────────────────
	// No policies: the role only gets what grants add (and SSM when ssm: true).
	role := &iam.Role{}
	if err := ctx.RegisterResource("aws:iam/role:Role", name+"-role", hatch.Merge(args.Hatch["role"], pulumi.Map{
		"name":             pulumi.String(provider.PhysicalName(stage, name, "role", stageId)),
		"assumeRolePolicy": pulumi.String(ec2AssumeRolePolicy),
		"tags": pulumi.StringMap{
			"ManagedBy": pulumi.String("anvil"),
		},
	}), role, pulumi.Parent(inst)); err != nil {
		return nil, fmt.Errorf("failed to create role for instance %q: %w", name, err)
	}

	var profileDeps []pulumi.Resource
	if args.Ssm {
		ssmAttach, err := iam.NewRolePolicyAttachment(ctx, name+"-ssm", &iam.RolePolicyAttachmentArgs{
			Role:      role.Name,
			PolicyArn: pulumi.String(ssmManagedCoreArn),
		}, pulumi.Parent(inst))
		if err != nil {
			return nil, fmt.Errorf("failed to attach SSM policy to instance %q: %w", name, err)
		}
		profileDeps = append(profileDeps, ssmAttach)
	}

	profile, err := iam.NewInstanceProfile(ctx, name+"-profile", &iam.InstanceProfileArgs{
		Name: pulumi.String(provider.PhysicalName(stage, name, "profile", stageId)),
		Role: role.Name,
		Tags: pulumi.StringMap{
			"ManagedBy": pulumi.String("anvil"),
		},
	}, pulumi.Parent(inst), pulumi.DependsOn(profileDeps))
	if err != nil {
		return nil, fmt.Errorf("failed to create instance profile for %q: %w", name, err)
	}

	// ── 2. Security group ──────────────────────────────
	// No inbound rules, ever. Outbound only as declared.
	sg, err := vpcsg.CreateSecurityGroup(ctx, name, stage, stageId, args.Vpc.VpcId, inst)
	if err != nil {
		return nil, err
	}
	sgId := sg.ID().ToStringOutput()

	if args.Vpc.AllowAllOutbound {
		if err := vpcsg.AllowAllOutbound(ctx, name, sgId, inst); err != nil {
			return nil, err
		}
	}
	if cfg.egress443 {
		if err := vpcsg.AddInternetEgressRule(ctx, name+"-https", sgId, 443, 443, inst); err != nil {
			return nil, err
		}
	}
	for _, rule := range args.Vpc.CIDRs {
		for _, port := range rule.Ports {
			ruleName := fmt.Sprintf("%s-cidr-%s-%d", name, sanitizeCIDR(rule.Range), port)
			if err := vpcsg.AddCIDREgressRule(ctx, ruleName, sgId, rule.Range, port, port, inst); err != nil {
				return nil, err
			}
		}
	}

	// ── 3. AMI ─────────────────────────────────────────
	ami := args.Ami
	var instanceOpts []pulumi.ResourceOption
	if ami == nil {
		param, err := ssm.LookupParameter(ctx, &ssm.LookupParameterArgs{Name: cfg.amiParameter}, pulumi.Parent(inst))
		if err != nil {
			return nil, fmt.Errorf("instance %q: failed to read AMI parameter %s: %w", name, cfg.amiParameter, err)
		}
		ami = pulumi.String(param.Value)
		// The parameter moves to a new AMI every few weeks; don't replace a
		// running instance because of it.
		instanceOpts = append(instanceOpts, pulumi.IgnoreChanges([]string{"ami"}))
	}

	// ── 4. Instance ────────────────────────────────────
	subnetId := args.Vpc.SubnetId
	if subnetId == nil {
		subnetId = args.Vpc.PrivateSubnetIds.ToStringArrayOutput().Index(pulumi.Int(0))
	}

	physical := provider.PhysicalName(stage, name, "instance", stageId)
	props := hatch.Merge(args.Hatch["instance"], instanceProps(physical, cfg, args, ami, subnetId, sgId, profile.Name))
	res := &ec2.Instance{}
	instanceOpts = append(instanceOpts, pulumi.Parent(inst))
	if err := ctx.RegisterResource("aws:ec2/instance:Instance", name, props, res, instanceOpts...); err != nil {
		return nil, fmt.Errorf("failed to create instance %q: %w", name, err)
	}

	// ── 5. Wire outputs ────────────────────────────────
	inst.InstanceId = res.ID().ToStringOutput()
	inst.Arn = res.Arn
	inst.PrivateIp = res.PrivateIp
	inst.RoleArn = role.Arn
	inst.RoleName = role.Name
	inst.SecurityGroupID = sgId

	ctx.RegisterResourceOutputs(inst, pulumi.Map{
		"instanceId":      inst.InstanceId,
		"arn":             res.Arn,
		"privateIp":       res.PrivateIp,
		"roleArn":         role.Arn,
		"roleName":        role.Name,
		"securityGroupId": sgId,
	})

	return inst, nil
}

func sanitizeCIDR(cidr string) string {
	return strings.NewReplacer(".", "-", "/", "-", ":", "-").Replace(cidr)
}
