# EC2, ECR and IAM roles — `anvil:aws:Instance`, `anvil:aws:Repository`, `anvil:aws:Role`

**Status:** Implemented (`provider/aws/instance`, `provider/aws/repository`,
`provider/aws/role`). Config resolution, secure defaults and grant scoping are
unit-tested; **not yet deployed to AWS**.

## What they are

Three building blocks for workloads that don't fit a Lambda: a long-running
or on-demand EC2 instance, a container registry for its images, and a
standalone IAM role for anything else that needs AWS access (CI, another
account, a service outside AWS).

```ts
const vpc = new anvil.aws.Vpc('core', {});
const net = { vpcId: vpc.vpcId, privateSubnetIds: vpc.privateSubnetIds };

const images = new anvil.aws.Repository('images', {});
const worker = new anvil.aws.Instance('worker', {
  vpc: { ...net, hasNat: true },
  ssm: true,
  userData: '#!/bin/bash\ndnf install -y docker\n',
});
images.grantPull(worker);

const ci = new anvil.aws.Role('ci', {
  trust: { principals: ['arn:aws:iam::123456789012:role/deployer'] },
});
images.grantPush(ci);
worker.grantStartStop(ci);
```

## Decisions

| Decision | Choice | Why |
|---|---|---|
| Instance placement | **`vpc: { vpcId, privateSubnetIds \| subnetId }`** | Same shape as Lambda's `vpc`, so one `net` object serves both. `subnetId` is for a specific (e.g. public) subnet |
| Instance network | **Own security group, no inbound rules, ever** | Same blank-slate model as Lambda. Outbound is only what `hasNat`, `publicIp`, `cidrs`, `allowAllOutbound` and VPC endpoint grants open |
| Instance access | **SSM Session Manager (`ssm: true`), no key pairs** | No inbound port and no long-lived key. A key pair can still be set with `hatch.instance.keyName`, but Anvil never opens port 22 |
| Instance role | **Created per instance, no permissions** | The role only gets what grants add, like a Lambda's. `ssm` attaches `AmazonSSMManagedInstanceCore`, which can read every SSM parameter in the account, so it is opt-in |
| Default AMI | **Latest Amazon Linux 2023 via its public SSM parameter**, read at creation | AL2023 ships the SSM agent. The parameter moves every few weeks, so it is in `ignoreChanges`: a new AMI never replaces a running instance. Set `ami` to move |
| Repository tags | **Immutable** | A deployed tag always means the same image |
| Repository cleanup | **Lifecycle policy keeps the last 10 images** | ECR storage is billed per GB; without a policy a repository only grows |
| Role wildcards | **Rejected unless the statement has a `justification`** | The same idea as `GrantOptions.justification`: a wildcard is allowed when someone wrote down why. The reason is logged at preview and put in the inline policy's name |
| Role trust | **Required, `"*"` principals always rejected** | A role anybody can assume is never what you want; there is no opt-out |
| Grants needing `"*"` | **A second `-unscoped` policy with just that action** | `ecr:GetAuthorizationToken` and `ec2:DescribeInstances` have no resource type. Keeping them apart keeps every other action scoped to one ARN and makes the exception easy to audit |

## `Instance` defaults (`new Instance('x', { vpc })`)

| Setting | Default | Why |
|---|---|---|
| Instance metadata | IMDSv2 only, hop limit 1, tags off | Blocks SSRF credential theft (IMDSv1) and access from containers on a bridge network. Raise the hop limit with `hatch.instance.metadataOptions` if containers need the instance role |
| Root volume | Encrypted gp3, AMI's size, deleted with the instance | Encryption at rest with the AWS-managed EBS key, at no cost. gp3 is cheaper than gp2 |
| Public IP | None | `publicIp: true` opts in; AWS charges for public IPv4 addresses (about $3.60/month while running) |
| Instance type | `t4g.nano` | Cheapest Graviton type; set `instanceType` for real workloads |
| CPU credits | `standard` on burstable types (t2, t3, t3a, t4g) | AWS launches t3/t4g as `unlimited`, which bills for sustained CPU above baseline. Override with `hatch.instance.creditSpecification` |
| Detailed monitoring | Off | `detailedMonitoring: true` costs about $2.10 per instance per month |
| Termination protection | On | Blocks terminating through the API or console. Turn it off (`terminationProtection: false`) before destroying or replacing the instance |
| Stop protection | Off | Stopping is how an idle instance stops costing compute |

## `Repository` defaults (`new Repository('x', {})`)

| Setting | Default | Notes |
|---|---|---|
| Tag mutability | Immutable | `mutableTags: true` opts out |
| Scan on push | On (basic scanning) | No charge; `scanOnPush: false` opts out |
| Encryption | AES256 | `kmsKeyArn` uses a customer managed key (KMS key and request cost). Changing it replaces the repository |
| Lifecycle | Keep the last 10 images | `keepImages` |
| Force delete | Off | A destroy fails while the repository holds images. `forceDelete: true` opts in |

## `Role` defaults (`new Role('x', { trust })`)

| Setting | Default | Notes |
|---|---|---|
| Trust | Required | `services`, `principals` (account IDs or role/user ARNs) and `externalId` |
| Statements | None | `{ actions, resources, justification? }`, always Allow. Resources accept outputs and are checked once they resolve |
| Max session | 1 hour | `maxSessionDuration`, 3600 to 43200 seconds |
| Managed policies | None | `managedPolicyArns`; Anvil does not inspect them |
| Permissions boundary | None | `permissionsBoundary` |

A resource is a wildcard when it is `"*"`, has a wildcard partition, service,
region or account, or its resource name starts with `*`
(`arn:aws:dynamodb:...:table/*`). Paths under a named resource
(`arn:aws:s3:::uploads/*`, `table/orders/index/*`) are fine.

## Grants

| Grant | Scoped actions (on the resource ARN) | Unscoped (`"*"`) |
|---|---|---|
| `repository.grantPull(target)` | `ecr:BatchCheckLayerAvailability`, `ecr:BatchGetImage`, `ecr:GetDownloadUrlForLayer` | `ecr:GetAuthorizationToken` |
| `repository.grantPush(target)` | the above minus `GetDownloadUrlForLayer`, plus `ecr:InitiateLayerUpload`, `ecr:UploadLayerPart`, `ecr:CompleteLayerUpload`, `ecr:PutImage` | `ecr:GetAuthorizationToken` |
| `instance.grantStartStop(target)` | `ec2:StartInstances`, `ec2:StopInstances` | `ec2:DescribeInstances` |

`Instance` and `Role` are grant targets, like `Lambda`: any resource grant
(`bucket.grantRead(worker)`, `queue.grantSendMessage(ci)`) attaches to the
instance role or the role itself. An instance can take grants through a VPC
endpoint (it has a security group); a role can't.

Repository grants don't take the `endpoint` option: pulling through VPC
endpoints needs `ecr.api`, `ecr.dkr` and the S3 gateway endpoint, which one
option can't express. Open the network with `grantEndpointAccess` instead.

In Go, wrap the resources with `anvil.InstanceTarget(name, inst)` and
`anvil.RoleTarget(name, role)` and pass them to `anvil.CreateGrant`.

## Resources created

| Component | Resources |
|---|---|
| `Instance` | IAM role, instance profile, security group, egress rules (as configured), SSM policy attachment (`ssm`), EC2 instance |
| `Repository` | ECR repository, lifecycle policy |
| `Role` | IAM role, one inline policy for unjustified statements, one per justified statement, managed policy attachments |

## Not yet verified on AWS

- The AL2023 parameter lookup and `ignoreChanges` on `ami` across a parameter update.
- `creditSpecification` and `disableApiTermination` on update; destroying an
  instance after turning termination protection off.
- A pull from an instance with `grantPull` only, and a push from a role with `grantPush` only.
