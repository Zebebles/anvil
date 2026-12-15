package role

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/anvil-cloud/anvil/provider/internal/hatch"
	provider "github.com/anvil-cloud/anvil/provider/internal/shared"
	"github.com/pulumi/pulumi-aws/sdk/v7/go/aws/iam"
	p "github.com/pulumi/pulumi-go-provider"
	"github.com/pulumi/pulumi-go-provider/infer"
	"github.com/pulumi/pulumi/sdk/v3/go/pulumi"
	c "github.com/pulumi/pulumi/sdk/v3/go/pulumi/config"
)

// Compile-time check: Role must implement provider.GrantTarget
var _ provider.GrantTarget = (*Role)(nil)

const (
	defaultMaxSessionSeconds = 3600  // 1 hour, the AWS minimum
	maxMaxSessionSeconds     = 43200 // 12 hours, the AWS maximum
)

// RoleTrustArgs says who may assume the role. At least one of Services or
// Principals is required: a role nobody can assume is a mistake, and a role
// anybody can assume is never created.
type RoleTrustArgs struct {
	// Services are AWS service principals, e.g. "lambda.amazonaws.com".
	Services []string `pulumi:"services,optional"`

	// Principals are AWS account IDs or IAM role/user ARNs, e.g.
	// "123456789012" or "arn:aws:iam::123456789012:role/ci".
	// "*" is rejected.
	Principals []string `pulumi:"principals,optional"`

	// ExternalId requires callers to pass this sts:ExternalId when assuming
	// the role. Use it when a third party assumes the role from its account.
	ExternalId string `pulumi:"externalId,optional"`
}

// RoleStatement is one inline policy statement.
type RoleStatement struct {
	// Actions are the IAM actions, e.g. ["s3:GetObject"]. Wildcards
	// ("*", "s3:*", "s3:Get*") are rejected unless Justification is set.
	Actions []string `pulumi:"actions"`

	// Resources are the ARNs the actions apply to. Accepts outputs. "*" and
	// ARNs with a wildcard service, region, account or resource are rejected
	// unless Justification is set. Paths like "arn:aws:s3:::bucket/*" are fine.
	Resources pulumi.StringArrayInput `pulumi:"resources"`

	// Justification allows wildcards in this statement and records why. It is
	// logged at preview and put in the name of the statement's inline policy,
	// the same way grant justifications are recorded.
	Justification string `pulumi:"justification,optional"`
}

// RoleArgs defines the inputs for an Anvil-managed IAM role.
type RoleArgs struct {
	// Trust says who may assume the role. Required.
	Trust RoleTrustArgs `pulumi:"trust"`

	// Statements are inline policy statements. Grants from other Anvil
	// resources (e.g. repository.grantPull(role)) add more.
	Statements []RoleStatement `pulumi:"statements,optional"`

	// ManagedPolicyArns attaches existing managed policies to the role.
	// Anvil does not inspect them; prefer statements or grants.
	ManagedPolicyArns []string `pulumi:"managedPolicyArns,optional"`

	// PermissionsBoundary is the ARN of a managed policy that caps what the
	// role can do, whatever its other policies allow.
	PermissionsBoundary pulumi.StringInput `pulumi:"permissionsBoundary,optional"`

	// MaxSessionDuration is the longest session, in seconds, a caller can
	// request. 3600 to 43200. Default: 3600 (1 hour).
	MaxSessionDuration int `pulumi:"maxSessionDuration,optional"`

	// Description is shown in the IAM console.
	Description string `pulumi:"description,optional"`

	Hatch map[string]map[string]interface{} `pulumi:"hatch,optional"`
}

// Role is the Anvil-managed IAM role component resource.
type Role struct {
	pulumi.ResourceState

	// Arn is the ARN of the role.
	Arn pulumi.StringOutput `pulumi:"arn"`

	// RoleName is the physical name of the role.
	RoleName pulumi.StringOutput `pulumi:"roleName"`

	name string
}

func (r *Role) Name() string {
	return r.name
}

func (r *Role) RoleARN() pulumi.StringOutput {
	return r.Arn
}

func (r *Role) Annotate(a infer.Annotator) {
	a.SetToken("aws", "Role")
	a.Describe(&r, "An Anvil-managed IAM role. The trust policy is explicit, inline statements are checked for wildcards, and sessions last at most 1 hour by default. Other Anvil resources can grant to it like they grant to a Lambda.")
}

// policyStatement is a statement in an IAM policy document.
type policyStatement struct {
	Effect    string                         `json:"Effect"`
	Principal map[string][]string            `json:"Principal,omitempty"`
	Action    []string                       `json:"Action"`
	Resource  []string                       `json:"Resource,omitempty"`
	Condition map[string]map[string][]string `json:"Condition,omitempty"`
}

type policyDocument struct {
	Version   string            `json:"Version"`
	Statement []policyStatement `json:"Statement"`
}

func marshalPolicy(statements []policyStatement) (string, error) {
	b, err := json.Marshal(policyDocument{Version: "2012-10-17", Statement: statements})
	if err != nil {
		return "", fmt.Errorf("failed to marshal IAM policy: %w", err)
	}
	return string(b), nil
}

// trustPolicy builds the assume-role policy from the trust args.
func trustPolicy(name string, trust RoleTrustArgs) (string, error) {
	if len(trust.Services) == 0 && len(trust.Principals) == 0 {
		return "", fmt.Errorf("role %q: trust needs at least one service or principal", name)
	}
	principal := map[string][]string{}
	if len(trust.Services) > 0 {
		principal["Service"] = trust.Services
	}
	for _, pr := range trust.Principals {
		if strings.Contains(pr, "*") {
			return "", fmt.Errorf("role %q: trust principal %q has a wildcard; name the account or role that may assume it", name, pr)
		}
	}
	if len(trust.Principals) > 0 {
		principal["AWS"] = trust.Principals
	}

	var conditions map[string]map[string][]string
	if trust.ExternalId != "" {
		conditions = map[string]map[string][]string{
			"StringEquals": {"sts:ExternalId": {trust.ExternalId}},
		}
	}

	return marshalPolicy([]policyStatement{{
		Effect:    "Allow",
		Principal: principal,
		Action:    []string{"sts:AssumeRole"},
		Condition: conditions,
	}})
}

// wildcardAction reports whether an action matches more than one action.
func wildcardAction(action string) bool {
	return strings.Contains(action, "*")
}

// wildcardResource reports whether a resource matches every resource of a
// type or more: "*", or an ARN with a wildcard partition, service, region or
// account, or whose resource part is just "*". Paths under a named resource
// ("arn:aws:s3:::bucket/*", "table/orders/index/*") are not wildcards.
func wildcardResource(resource string) bool {
	if resource == "*" {
		return true
	}
	parts := strings.SplitN(resource, ":", 6)
	if len(parts) < 6 {
		return strings.Contains(resource, "*")
	}
	for _, part := range parts[1:5] {
		if strings.Contains(part, "*") {
			return true
		}
	}
	res := parts[5]
	// S3 ARNs have no resource type: "bucket" or "bucket/key". Everywhere
	// else the name follows a type: "table/orders", "function:name".
	if parts[2] != "s3" {
		if i := strings.IndexAny(res, "/:"); i >= 0 {
			res = res[i+1:]
		}
	}
	return strings.HasPrefix(res, "*")
}

// validateStatement checks a statement's actions, which are plain values.
func validateStatement(name string, i int, st RoleStatement) error {
	if len(st.Actions) == 0 {
		return fmt.Errorf("role %q: statements[%d] needs at least one action", name, i)
	}
	if st.Justification != "" {
		return nil
	}
	for _, a := range st.Actions {
		if wildcardAction(a) {
			return fmt.Errorf("role %q: statements[%d] action %q is a wildcard; list the actions, or set justification to allow it", name, i, a)
		}
	}
	return nil
}

// validateResources checks a statement's resources once they resolve.
func validateResources(name string, i int, st RoleStatement, resources []string) error {
	if len(resources) == 0 {
		return fmt.Errorf("role %q: statements[%d] needs at least one resource", name, i)
	}
	if st.Justification != "" {
		return nil
	}
	for _, r := range resources {
		if wildcardResource(r) {
			return fmt.Errorf("role %q: statements[%d] resource %q is a wildcard; name the resources, or set justification to allow it", name, i, r)
		}
	}
	return nil
}

func statementJSON(st RoleStatement, resources []string) policyStatement {
	return policyStatement{Effect: "Allow", Action: st.Actions, Resource: resources}
}

// resolveMaxSession applies the default and checks the AWS range.
func resolveMaxSession(name string, seconds int) (int, error) {
	if seconds == 0 {
		return defaultMaxSessionSeconds, nil
	}
	if seconds < defaultMaxSessionSeconds || seconds > maxMaxSessionSeconds {
		return 0, fmt.Errorf("role %q: maxSessionDuration must be between %d and %d seconds, got %d", name, defaultMaxSessionSeconds, maxMaxSessionSeconds, seconds)
	}
	return seconds, nil
}

// sanitizeName cleans a justification for use in a resource name, like
// the grant engine does.
func sanitizeName(s string) string {
	s = strings.ToLower(s)
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') {
			out = append(out, ch)
		} else {
			out = append(out, '-')
		}
	}
	if len(out) > 40 {
		out = out[:40]
	}
	return string(out)
}

func NewRole(ctx *pulumi.Context, name string, args RoleArgs, opts ...pulumi.ResourceOption) (*Role, error) {
	assumeRolePolicy, err := trustPolicy(name, args.Trust)
	if err != nil {
		return nil, err
	}
	maxSession, err := resolveMaxSession(name, args.MaxSessionDuration)
	if err != nil {
		return nil, err
	}
	// Resources may be outputs, so they are checked once they resolve.
	for i, st := range args.Statements {
		if err := validateStatement(name, i, st); err != nil {
			return nil, err
		}
	}

	r := &Role{name: name}

	provider.NewContext(ctx)

	conf := c.New(ctx, "anvil")
	stage := conf.Require("stage")
	stageId := conf.Require("stageId")

	opts = provider.WithDefault(opts, true)

	if err := ctx.RegisterComponentResource(p.GetTypeToken(ctx), name, r, opts...); err != nil {
		return nil, err
	}

	// ── 1. Role ────────────────────────────────────────
	roleMap := pulumi.Map{
		"name":               pulumi.String(provider.PhysicalName(stage, name, "role", stageId)),
		"assumeRolePolicy":   pulumi.String(assumeRolePolicy),
		"maxSessionDuration": pulumi.Int(maxSession),
		"tags": pulumi.StringMap{
			"ManagedBy": pulumi.String("anvil"),
		},
	}
	if args.Description != "" {
		roleMap["description"] = pulumi.String(args.Description)
	}
	if args.PermissionsBoundary != nil {
		roleMap["permissionsBoundary"] = args.PermissionsBoundary
	}
	role := &iam.Role{}
	if err := ctx.RegisterResource("aws:iam/role:Role", name+"-role", hatch.Merge(args.Hatch["role"], roleMap), role, pulumi.Parent(r)); err != nil {
		return nil, fmt.Errorf("failed to create role %q: %w", name, err)
	}

	// ── 2. Inline statements ───────────────────────────
	// Unjustified statements share one policy. Each justified statement gets
	// its own, named after the justification, so the reason shows up in the
	// IAM console next to the wildcard it allows.
	var plain []int
	for i, st := range args.Statements {
		if st.Justification == "" {
			plain = append(plain, i)
			continue
		}
		ctx.Log.Warn(fmt.Sprintf("⚠ %s: statements[%d] may use wildcards. Justification: %q", name, i, st.Justification), &pulumi.LogArgs{Resource: r})
		if err := r.inlinePolicy(ctx, fmt.Sprintf("%s-%s", name, sanitizeName(st.Justification)), role, args.Statements, []int{i}); err != nil {
			return nil, err
		}
	}
	if len(plain) > 0 {
		if err := r.inlinePolicy(ctx, name+"-policy", role, args.Statements, plain); err != nil {
			return nil, err
		}
	}

	// ── 3. Managed policies ────────────────────────────
	for i, arn := range args.ManagedPolicyArns {
		if _, err := iam.NewRolePolicyAttachment(ctx, fmt.Sprintf("%s-managed-%d", name, i), &iam.RolePolicyAttachmentArgs{
			Role:      role.Name,
			PolicyArn: pulumi.String(arn),
		}, pulumi.Parent(r)); err != nil {
			return nil, fmt.Errorf("failed to attach %s to role %q: %w", arn, name, err)
		}
	}

	// ── 4. Wire outputs ────────────────────────────────
	r.Arn = role.Arn
	r.RoleName = role.Name

	ctx.RegisterResourceOutputs(r, pulumi.Map{
		"arn":      role.Arn,
		"roleName": role.Name,
	})

	return r, nil
}

// inlinePolicy creates one RolePolicy holding the statements at indexes,
// validating their resources once they resolve.
func (r *Role) inlinePolicy(ctx *pulumi.Context, resourceName string, role *iam.Role, statements []RoleStatement, indexes []int) error {
	resources := make([]interface{}, len(indexes))
	for j, i := range indexes {
		if statements[i].Resources == nil {
			return fmt.Errorf("role %q: statements[%d] needs at least one resource", r.name, i)
		}
		resources[j] = statements[i].Resources.ToStringArrayOutput()
	}
	policy := pulumi.All(resources...).ApplyT(func(resolved []interface{}) (string, error) {
		out := make([]policyStatement, len(indexes))
		for j, i := range indexes {
			res := resolved[j].([]string)
			if err := validateResources(r.name, i, statements[i], res); err != nil {
				return "", err
			}
			out[j] = statementJSON(statements[i], res)
		}
		return marshalPolicy(out)
	}).(pulumi.StringOutput)

	if _, err := iam.NewRolePolicy(ctx, resourceName, &iam.RolePolicyArgs{
		Role:   role.Name,
		Policy: policy,
	}, pulumi.Parent(r)); err != nil {
		return fmt.Errorf("failed to create inline policy for role %q: %w", r.name, err)
	}
	return nil
}
