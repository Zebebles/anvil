package role

import (
	"strings"
	"testing"
)

func TestTrustPolicy(t *testing.T) {
	tests := []struct {
		name    string
		trust   RoleTrustArgs
		want    string
		wantErr string
	}{
		{"service", RoleTrustArgs{Services: []string{"lambda.amazonaws.com"}},
			`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":["lambda.amazonaws.com"]},"Action":["sts:AssumeRole"]}]}`, ""},
		{"account with external id", RoleTrustArgs{Principals: []string{"123456789012"}, ExternalId: "abc"},
			`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":["123456789012"]},"Action":["sts:AssumeRole"],"Condition":{"StringEquals":{"sts:ExternalId":["abc"]}}}]}`, ""},
		{"nobody", RoleTrustArgs{}, "", "trust needs at least one service or principal"},
		{"anybody", RoleTrustArgs{Principals: []string{"*"}}, "", "has a wildcard"},
		{"any role in an account", RoleTrustArgs{Principals: []string{"arn:aws:iam::123456789012:role/*"}}, "", "has a wildcard"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := trustPolicy("ci", tt.trust)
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
				t.Errorf("policy = %s\nwant      %s", got, tt.want)
			}
		})
	}
}

// Wildcard actions and resources are rejected unless the statement carries a
// justification; paths under a named resource are not wildcards.
func TestStatementWildcards(t *testing.T) {
	tests := []struct {
		name          string
		actions       []string
		resources     []string
		justification string
		wantErr       string
	}{
		{"scoped", []string{"s3:GetObject"}, []string{"arn:aws:s3:::uploads/*"}, "", ""},
		{"named table and its indexes", []string{"dynamodb:Query"}, []string{"arn:aws:dynamodb:us-east-1:123456789012:table/orders/index/*"}, "", ""},
		{"every action", []string{"*"}, []string{"arn:aws:s3:::uploads"}, "", `action "*" is a wildcard`},
		{"every action of a service", []string{"s3:*"}, []string{"arn:aws:s3:::uploads"}, "", `action "s3:*" is a wildcard`},
		{"action prefix", []string{"s3:Get*"}, []string{"arn:aws:s3:::uploads"}, "", `action "s3:Get*" is a wildcard`},
		{"every resource", []string{"s3:GetObject"}, []string{"*"}, "", `resource "*" is a wildcard`},
		{"every bucket", []string{"s3:GetObject"}, []string{"arn:aws:s3:::*"}, "", "is a wildcard"},
		{"every table", []string{"dynamodb:Query"}, []string{"arn:aws:dynamodb:us-east-1:123456789012:table/*"}, "", "is a wildcard"},
		{"any account", []string{"sqs:SendMessage"}, []string{"arn:aws:sqs:us-east-1:*:orders"}, "", "is a wildcard"},
		{"justified", []string{"ec2:DescribeInstances"}, []string{"*"}, "describe has no resource type", ""},
		{"no actions", nil, []string{"arn:aws:s3:::uploads"}, "", "needs at least one action"},
		{"no resources", []string{"s3:GetObject"}, nil, "", "needs at least one resource"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			st := RoleStatement{Actions: tt.actions, Justification: tt.justification}
			err := validateStatement("ci", 0, st)
			if err == nil {
				err = validateResources("ci", 0, st, tt.resources)
			}
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("error = %v, want it to contain %q", err, tt.wantErr)
			}
		})
	}
}

func TestResolveMaxSession(t *testing.T) {
	tests := []struct {
		in      int
		want    int
		wantErr bool
	}{{0, 3600, false}, {7200, 7200, false}, {43200, 43200, false}, {900, 0, true}, {50000, 0, true}}
	for _, tt := range tests {
		got, err := resolveMaxSession("ci", tt.in)
		if (err != nil) != tt.wantErr || got != tt.want {
			t.Errorf("resolveMaxSession(%d) = %d, %v; want %d, err %v", tt.in, got, err, tt.want, tt.wantErr)
		}
	}
}
