package instance

import (
	"strings"
	"testing"

	"github.com/pulumi/pulumi/sdk/v3/go/pulumi"
)

func TestResolveConfig(t *testing.T) {
	vpc := InstanceVpcArgs{VpcId: pulumi.String("vpc-1"), SubnetId: pulumi.String("subnet-1")}
	off := false
	tests := []struct {
		name    string
		args    InstanceArgs
		want    instanceConfig
		wantErr string
	}{
		{"defaults", InstanceArgs{Vpc: vpc}, instanceConfig{"t4g.nano", defaultAmiParameters["arm64"], true, false}, ""},
		{"x86 default ami", InstanceArgs{Vpc: vpc, InstanceType: "t3.micro", Architecture: "x86_64"}, instanceConfig{"t3.micro", defaultAmiParameters["x86_64"], true, false}, ""},
		{"explicit ami skips the parameter", InstanceArgs{Vpc: vpc, Ami: pulumi.String("ami-1")}, instanceConfig{"t4g.nano", "", true, false}, ""},
		{"custom parameter", InstanceArgs{Vpc: vpc, AmiParameter: "/my/ami"}, instanceConfig{"t4g.nano", "/my/ami", true, false}, ""},
		{"public ip opens 443 out", InstanceArgs{Vpc: vpc, PublicIp: true}, instanceConfig{"t4g.nano", defaultAmiParameters["arm64"], true, true}, ""},
		{"nat opens 443 out", InstanceArgs{Vpc: InstanceVpcArgs{VpcId: vpc.VpcId, SubnetId: vpc.SubnetId, HasNat: true}}, instanceConfig{"t4g.nano", defaultAmiParameters["arm64"], true, true}, ""},
		{"termination protection off", InstanceArgs{Vpc: vpc, TerminationProtection: &off}, instanceConfig{"t4g.nano", defaultAmiParameters["arm64"], false, false}, ""},
		{"subnet from the vpc's list", InstanceArgs{Vpc: InstanceVpcArgs{VpcId: vpc.VpcId, PrivateSubnetIds: pulumi.StringArray{pulumi.String("subnet-a")}}}, instanceConfig{"t4g.nano", defaultAmiParameters["arm64"], true, false}, ""},
		{"no vpc id", InstanceArgs{Vpc: InstanceVpcArgs{SubnetId: vpc.SubnetId}}, instanceConfig{}, "vpc.vpcId is required"},
		{"no subnet", InstanceArgs{Vpc: InstanceVpcArgs{VpcId: vpc.VpcId}}, instanceConfig{}, "set vpc.subnetId or vpc.privateSubnetIds"},
		{"unknown architecture", InstanceArgs{Vpc: vpc, Architecture: "riscv"}, instanceConfig{}, `architecture must be "arm64" or "x86_64"`},
		{"negative volume", InstanceArgs{Vpc: vpc, RootVolumeSize: -1}, instanceConfig{}, "rootVolumeSize must be positive"},
		{"cidr without ports", InstanceArgs{Vpc: InstanceVpcArgs{VpcId: vpc.VpcId, SubnetId: vpc.SubnetId, CIDRs: []InstanceVpcCidrArgs{{Range: "10.0.0.0/8"}}}}, instanceConfig{}, "needs at least one port"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := resolveConfig("standby", tt.args)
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

// The secure defaults: IMDSv2 only with hop limit 1, encrypted gp3 root, no
// public IP, no detailed monitoring, termination protection on, and standard
// CPU credits on burstable types.
func TestInstancePropsSecureDefaults(t *testing.T) {
	args := InstanceArgs{}
	cfg := instanceConfig{instanceType: "t4g.nano", terminationProtection: true}
	s := pulumi.String("x")
	props := instanceProps("dev-standby-instance-abc", cfg, args, s, s, s, s)

	meta := props["metadataOptions"].(pulumi.Map)
	if meta["httpTokens"] != pulumi.String("required") || meta["httpPutResponseHopLimit"] != pulumi.Int(1) {
		t.Errorf("metadataOptions = %v, want IMDSv2 required with hop limit 1", meta)
	}
	root := props["rootBlockDevice"].(pulumi.Map)
	if root["encrypted"] != pulumi.Bool(true) || root["volumeType"] != pulumi.String("gp3") {
		t.Errorf("rootBlockDevice = %v, want encrypted gp3", root)
	}
	if _, ok := root["volumeSize"]; ok {
		t.Error("volumeSize must be unset so the AMI's size is used")
	}
	for key, want := range map[string]pulumi.Input{
		"associatePublicIpAddress": pulumi.Bool(false),
		"monitoring":               pulumi.Bool(false),
		"disableApiTermination":    pulumi.Bool(true),
	} {
		if props[key] != want {
			t.Errorf("%s = %v, want %v", key, props[key], want)
		}
	}
	if credits := props["creditSpecification"].(pulumi.Map)["cpuCredits"]; credits != pulumi.String("standard") {
		t.Errorf("cpuCredits = %v, want standard", credits)
	}

	nonBurstable := instanceProps("n", instanceConfig{instanceType: "m7g.large"}, args, s, s, s, s)
	if _, ok := nonBurstable["creditSpecification"]; ok {
		t.Error("creditSpecification must only be set on burstable types")
	}
}
