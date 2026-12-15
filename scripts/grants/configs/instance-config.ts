import { GrantConfig, GrantTargetConfig } from '../types';

export const INSTANCE_GRANT_CONFIG: GrantConfig = {
  tsFile: 'aws/instance.ts',
  pyFile: 'aws/instance.py',
  className: 'Instance',
  arnProperty: 'arn',
  endpointService: 'ec2',
  supportsPaths: false,
  baseArnOnly: true,
  grants: [
    {
      method: 'grantStartStop',
      actions: ['ec2:StartInstances', 'ec2:StopInstances'],
      unscopedActions: ['ec2:DescribeInstances'],
      unscopedReason:
        'ec2:DescribeInstances has no resource-level permissions, so AWS only accepts Resource "*". It is read-only and lets the caller see the instance state and IP.',
    },
  ],
};

// An Instance is also a grant target: other resources grant to its instance
// role. It always runs in a VPC, so it can take grants through VPC endpoints.
export const INSTANCE_GRANT_TARGET_CONFIG: GrantTargetConfig = {
  tsFile: 'aws/instance.ts',
  pyFile: 'aws/instance.py',
  className: 'Instance',
  roleArnProperty: 'roleArn',
  pyRoleArnProperty: 'role_arn',
  securityGroupIdProperty: 'securityGroupId',
  pySecurityGroupIdProperty: 'security_group_id',
};
