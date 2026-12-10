/* ============================================================
   Worked example: deploying with a CloudFormation stack role (developer needs only CFN + iam:PassRole)
   Topics: d6-cfn-security · d6-cfn-data-safety · d4-slr-passrole · d4-roles · d6-scp
   Source: 6. Management and Security Governance.md (CloudFormation Stack Roles, DeletionPolicy, ChangeSet, Security Features),
           7.1 Exam Quick Recap.md, 4. Identity and Access Management.md (PassRole). Placeholder account 111122223333.
   ============================================================ */
(function () {
  'use strict';
  const J = (lines) => lines.join('\n');

  // Line numbers in the notes / layers below are 1-based lines of these arrays (one array item = one line).
  const DEV_IDENTITY = J([
    '{',                                                                                    // 1
    '  "Version": "2012-10-17",',                                                           // 2
    '  "Statement": [',                                                                     // 3
    '    {',                                                                                // 4
    '      "Sid": "ManageTeamAStacks",',                                                    // 5
    '      "Effect": "Allow",',                                                             // 6
    '      "Action": [',                                                                    // 7
    '        "cloudformation:CreateStack", "cloudformation:UpdateStack",',                  // 8
    '        "cloudformation:CreateChangeSet", "cloudformation:ExecuteChangeSet",',         // 9
    '        "cloudformation:DescribeStacks", "cloudformation:DescribeStackEvents"',        // 10
    '      ],',                                                                             // 11
    '      "Resource": "arn:aws:cloudformation:eu-west-1:111122223333:stack/team-a-*/*"',   // 12
    '    },',                                                                               // 13
    '    {',                                                                                // 14
    '      "Sid": "PassOnlyTheTeamAStackRole",',                                            // 15
    '      "Effect": "Allow",',                                                             // 16
    '      "Action": "iam:PassRole",',                                                      // 17
    '      "Resource": "arn:aws:iam::111122223333:role/CfnTeamARole",',                     // 18
    '      "Condition": {',                                                                 // 19
    '        "StringEquals": { "iam:PassedToService": "cloudformation.amazonaws.com" }',    // 20
    '      }',                                                                              // 21
    '    }',                                                                                // 22
    '  ]',                                                                                  // 23
    '}',                                                                                    // 24
  ]);

  const TRUST = J([
    '{',                                                                // 1
    '  "Version": "2012-10-17",',                                       // 2
    '  "Statement": [',                                                 // 3
    '    {',                                                            // 4
    '      "Sid": "TrustCloudFormation",',                              // 5
    '      "Effect": "Allow",',                                         // 6
    '      "Principal": { "Service": "cloudformation.amazonaws.com" },', // 7
    '      "Action": "sts:AssumeRole"',                                 // 8
    '    }',                                                            // 9
    '  ]',                                                              // 10
    '}',                                                                // 11
  ]);

  const ROLE_PERMS = J([
    '{',                                                                                              // 1
    '  "Version": "2012-10-17",',                                                                     // 2
    '  "Statement": [',                                                                               // 3
    '    {',                                                                                          // 4
    '      "Sid": "TeamABucketsAndPolicies",',                                                        // 5
    '      "Effect": "Allow",',                                                                       // 6
    '      "Action": [',                                                                              // 7
    '        "s3:CreateBucket", "s3:DeleteBucket", "s3:PutBucketPolicy", "s3:DeleteBucketPolicy",',   // 8
    '        "s3:PutBucketPublicAccessBlock", "s3:PutEncryptionConfiguration", "s3:PutBucketTagging"', // 9
    '      ],',                                                                                       // 10
    '      "Resource": "arn:aws:s3:::team-a-*"',                                                      // 11
    '    },',                                                                                         // 12
    '    {',                                                                                          // 13
    '      "Sid": "TeamAFunctions",',                                                                 // 14
    '      "Effect": "Allow",',                                                                       // 15
    '      "Action": [',                                                                              // 16
    '        "lambda:CreateFunction", "lambda:UpdateFunctionCode", "lambda:UpdateFunctionConfiguration",', // 17
    '        "lambda:DeleteFunction", "lambda:GetFunction", "lambda:TagResource"',                    // 18
    '      ],',                                                                                       // 19
    '      "Resource": "arn:aws:lambda:eu-west-1:111122223333:function:team-a-*"',                    // 20
    '    },',                                                                                         // 21
    '    {',                                                                                          // 22
    '      "Sid": "PassOnlyTheFunctionRole",',                                                        // 23
    '      "Effect": "Allow",',                                                                       // 24
    '      "Action": "iam:PassRole",',                                                                // 25
    '      "Resource": "arn:aws:iam::111122223333:role/TeamAFunctionRole",',                          // 26
    '      "Condition": {',                                                                           // 27
    '        "StringEquals": { "iam:PassedToService": "lambda.amazonaws.com" }',                      // 28
    '      }',                                                                                        // 29
    '    }',                                                                                          // 30
    '  ]',                                                                                            // 31
    '}',                                                                                              // 32
  ]);

  const SCP = J([
    '{',                                                                                  // 1
    '  "Version": "2012-10-17",',                                                         // 2
    '  "Statement": [',                                                                   // 3
    '    {',                                                                              // 4
    '      "Sid": "DenyBucketPolicyChangesExceptPlatform",',                              // 5
    '      "Effect": "Deny",',                                                            // 6
    '      "Action": ["s3:PutBucketPolicy", "s3:DeleteBucketPolicy"],',                   // 7
    '      "Resource": "*",',                                                             // 8
    '      "Condition": {',                                                               // 9
    '        "ArnNotLike": { "aws:PrincipalArn": "arn:aws:iam::*:role/PlatformAdmin" }',  // 10
    '      }',                                                                            // 11
    '    }',                                                                              // 12
    '  ]',                                                                                // 13
    '}',                                                                                  // 14
  ]);

  SCS.registerExample({
    id: 'ex-cfn-stack-role',
    title: 'Deploying with a CloudFormation stack role',
    domain: 'd6',
    difficulty: 3,
    tags: ['CloudFormation', 'stack role', 'iam:PassRole', 'least privilege', 'separation of duties'],
    topics: ['d6-cfn-security', 'd6-cfn-data-safety', 'd4-slr-passrole', 'd4-roles', 'd6-scp'],
    summary: 'A developer can create `team-a-*` stacks **without holding `s3:*` or `lambda:*`**: CloudFormation uses a **stack role** instead. The developer needs only CloudFormation actions plus **`iam:PassRole` on that one role**, and the stack role is what must be allowed to create the resources.',

    scenario: 'The platform team wants developers in Team A to deploy **approved templates** (an S3 bucket with a bucket policy, and a Lambda function) in account `111122223333` **without** giving them `s3:*`, `lambda:*` or `iam:*`.\n\nSo the platform team creates a role **`CfnTeamARole`** (the **stack role**) that trusts CloudFormation and holds only the permissions the templates need. A pre-approved Lambda execution role `TeamAFunctionRole` already exists. The developer runs:\n\n`aws cloudformation create-stack --stack-name team-a-orders --template-body file://orders.yaml --role-arn arn:aws:iam::111122223333:role/CfnTeamARole`\n\nWhich checks must pass, and **where does each failure show up**? (Some are refused instantly; others only appear **while the stack is being built**, as a stack that rolls back.)',

    diagram: {
      cols: 5, rows: 3,
      groups: [
        { x: 0, y: 0, w: 5, h: 3, kind: 'account', label: 'Account 111122223333 · member of an AWS Organization' },
      ],
      nodes: [
        { id: 'dev', x: 0, y: 0, label: 'Developer', sub: 'CFN + iam:PassRole only', kind: 'actor', icon: '🧑‍💻', note: 'Holds **only** the developer identity policy: CloudFormation actions on `team-a-*` stacks plus **`iam:PassRole`** on `CfnTeamARole`. No `s3:*`, no `lambda:*`, no `iam:*`.' },
        { id: 'cfn', x: 2, y: 0, label: 'CloudFormation', sub: 'stack team-a-orders', kind: 'd6', icon: '🧱', note: 'Builds the stack from the template. It acts with the **stack role** if one was given, otherwise with a temporary session from the **caller\'s** credentials.' },
        { id: 'role', x: 2, y: 1, label: 'CfnTeamARole', sub: 'the stack role', kind: 'key', note: 'A normal IAM role (**not** service-linked) owned by the platform team. Trusts `cloudformation.amazonaws.com`; its permissions policy is the **only** thing that counts while the stack is built.' },
        { id: 'scp', x: 0, y: 1, label: 'Organizations SCP', sub: 'guardrail', kind: 'warn', note: 'An **SCP** on the account is a ceiling for **every** role in it, including the stack role. Here it denies bucket-policy changes to everyone except `PlatformAdmin`.' },
        { id: 'bucket', x: 4, y: 2, label: 'S3 bucket + policy', sub: 'team-a-orders-data', kind: 'store', shape: 'cyl', note: 'Created with the stack role\'s S3 permissions, not the developer\'s.' },
        { id: 'fn', x: 4, y: 1, label: 'Lambda function', sub: 'team-a-orders-fn', kind: 'service', icon: 'λ', note: 'Created by the stack role, which must also be allowed to **pass** `TeamAFunctionRole` to Lambda (a second `iam:PassRole`, this time held by the stack role).' },
        { id: 'rb', x: 4, y: 0, label: 'Rollback', sub: 'stack fails', kind: 'danger', note: 'If any resource call is denied, that resource goes to **CREATE_FAILED** and CloudFormation **rolls the stack back**. A failed first create ends as `ROLLBACK_COMPLETE`: the stack must be **deleted** before you reuse the name.' },
      ],
      edges: [
        { from: 'scp.r', to: 'role.l', style: 'dash' },
        { from: 'dev', to: 'cfn', n: 1, label: 'CreateStack', say: 'The developer calls **`cloudformation:CreateStack`** on `team-a-orders` and supplies `--role-arn`. Two things are checked **up front, against the developer**: an Allow for `CreateStack` on a `team-a-*` stack ARN, and **`iam:PassRole`** on `CfnTeamARole` (with `iam:PassedToService` = `cloudformation.amazonaws.com`). If either is missing the call is refused immediately.' },
        { from: 'cfn.b', to: 'role.t', n: 2, label: 'AssumeRole', say: 'CloudFormation **assumes the stack role**. That only works if the role\'s **trust policy** names `cloudformation.amazonaws.com`. (A role CloudFormation cannot assume is already rejected on the `CreateStack` call with a validation error such as "Role ... is invalid or cannot be assumed".) From here on, **only the role\'s permissions** are used to create the resources: the developer\'s own permissions no longer matter for that, however big or small they are.' },
        { from: 'role.b', to: 'bucket.l', n: 3, label: 'S3 calls', say: 'CloudFormation creates the bucket and its policy **as the stack role** (`s3:CreateBucket`, `s3:PutBucketPolicy`, ...). The role\'s identity policy must allow each call **and** no SCP or boundary may deny it. A denied call makes the stack fail **at this point**, not at step 1.' },
        { from: 'role.r', to: 'fn.l', n: 4, label: 'Lambda + PassRole', say: 'CloudFormation creates the function as the stack role: `lambda:CreateFunction`, **and** `iam:PassRole` on the function\'s execution role `TeamAFunctionRole` (passed to `lambda.amazonaws.com`). The developer never needs to touch that role.' },
        { from: 'cfn.r', to: 'rb.l', n: 5, style: 'danger', label: 'any denial', say: 'If any call in steps 3-4 is denied, the resource shows **CREATE_FAILED** and the stack **rolls back** (resources already created are deleted). If everything passes, the stack ends **CREATE_COMPLETE** instead. The developer sees the reason in the stack events, not as an immediate AccessDenied.' },
      ],
    },

    files: [
      {
        id: 'dev-identity', label: 'Developer: identity policy', lang: 'JSON',
        where: 'Attached to the **developer\'s** user or role (for example via IAM Identity Center) in account `111122223333`. (Trimmed: a real policy would also allow a few read actions for the console, and some actions, such as `ListStacks` or `ValidateTemplate`, take no stack resource and would need `"Resource": "*"`. Resource-level support differs per action: check the Service Authorization Reference for each, for example `ExecuteChangeSet`.)',
        code: DEV_IDENTITY,
        notes: [
          { lines: [4, 13], text: '**CloudFormation permissions, scoped to Team A\'s stacks.** The Resource is the **stack ARN pattern** `stack/team-a-*/*`, so the developer can create, update and preview only stacks named `team-a-...`. Change-set actions (`CreateChangeSet`, `ExecuteChangeSet`) are how updates are previewed before they are applied. Note what is **missing**: any `s3:`, `lambda:` or `iam:` action other than PassRole.' },
          { lines: [14, 18], text: '**`iam:PassRole` on exactly one role.** Passing a role to CloudFormation is the moment the developer lends the role\'s power to the service, so it is checked like any grant of privilege. The Resource is the **single role ARN**: a developer cannot name a more powerful role instead. `PassRole` does **not** let the developer use the role themselves (that would be `sts:AssumeRole`, which the role\'s trust policy would not allow anyway).' },
          { lines: [19, 21], text: '**`iam:PassedToService` = `cloudformation.amazonaws.com`.** The role may only be passed **to CloudFormation**, not to EC2, Lambda or anything else. A second guard on top of the Resource scoping: even if this role also trusted other services, the developer could hand it only to CloudFormation.' },
        ],
      },
      {
        id: 'trust', label: 'Stack role: trust policy', lang: 'JSON',
        where: 'The **trust (assume role) policy** of `CfnTeamARole`, created and owned by the platform team',
        code: TRUST,
        notes: [
          { lines: [4, 6], text: 'The only thing this statement lets anyone do is **assume** the role, and only the principal below. It says nothing about what the role can then do (that is the permissions policy).' },
          { lines: [7, 7], text: '**The Principal is the CloudFormation service**, `cloudformation.amazonaws.com`. Without it CloudFormation cannot assume the role, so the stack operation fails (typically a validation error: "Role ... is invalid or cannot be assumed"). The developer is **not** a principal here: they never assume the role, CloudFormation does. (The role is a normal service role you create, **not** a service-linked role.)' },
          { lines: [8, 8], text: '`sts:AssumeRole` is the action the service performs on the role.' },
        ],
      },
      {
        id: 'role-perms', label: 'Stack role: permissions', lang: 'JSON',
        where: 'The **permissions policy** of `CfnTeamARole`: what CloudFormation may do on behalf of Team A. (Trimmed: CloudFormation also makes read calls and **tags** the resources it creates, so a real policy usually needs a few more `Get*`/`Describe*`/tag actions. CloudTrail shows which call was denied.)',
        code: ROLE_PERMS,
        notes: [
          { lines: [4, 10], text: '**What the template\'s S3 resources need**: create and delete the bucket, set its policy, Block Public Access and default encryption, and tag it. No `s3:*`.' },
          { lines: [11, 11], text: '**Resource scoped to `team-a-*` buckets**, so a template (or a typo) cannot touch other teams\' buckets.' },
          { lines: [13, 19], text: '**What the Lambda resource needs**: create, update, delete, read and tag the function. This is the power the developers do **not** hold themselves.' },
          { lines: [20, 20], text: 'Resource scoped to `team-a-*` functions in `eu-west-1`.' },
          { lines: [22, 26], text: '**The stack role also needs `iam:PassRole`**, on the function\'s execution role. Creating a Lambda function with a role is itself a PassRole, and the caller of `CreateFunction` here is the **stack role**. Only the one pre-approved execution role can be passed: the template cannot pick a more powerful one.' },
          { lines: [27, 29], text: '`iam:PassedToService` = `lambda.amazonaws.com`: the execution role may be handed only to **Lambda**. This policy has no `iam:CreateRole`, `iam:AttachRolePolicy` or `iam:*` at all, so (as long as no other policy is attached to the role) a template **cannot create IAM users, roles or policies**, whatever it says.' },
        ],
      },
      {
        id: 'scp', label: 'SCP (optional deny layer)', lang: 'JSON',
        where: 'Service control policy on account `111122223333` or its OU. **Not part of the stack role setup**: added to show a Deny from a different layer. (SCPs do **not** apply to the management account, so the account here is a **member** account.)',
        code: SCP,
        notes: [
          { lines: [4, 8], text: '**An explicit Deny** on creating or deleting bucket policies, for everyone in the account **except** `PlatformAdmin`. SCPs never grant; they only cap what principals in the account can do, and an explicit Deny beats every Allow.' },
          { lines: [9, 11], text: '`aws:PrincipalArn` for an assumed role is the **role** ARN, so the stack role `CfnTeamARole` is **not** in the exception and the Deny matches when CloudFormation calls `s3:PutBucketPolicy`. The stack role\'s Allow for that action is irrelevant. Result: the **bucket policy resource fails**, and the whole stack rolls back.' },
        ],
      },
    ],

    sim: {
      request: 'The developer runs **`aws cloudformation create-stack --stack-name team-a-orders --role-arn arn:aws:iam::111122223333:role/CfnTeamARole`** with a template that creates a bucket with a bucket policy and a Lambda function.',
      success: '**The stack reaches `CREATE_COMPLETE`.** The developer was allowed to create a `team-a-*` stack and to pass the stack role to CloudFormation; CloudFormation assumed the role and created the bucket, the policy and the function with the **role\'s** permissions. The developer never held `s3:*`, `lambda:*` or `iam:*`.',
      layers: [
        { id: 'scp', kind: 'deny', on: false, label: 'An **SCP** denies `s3:PutBucketPolicy` to everyone except `PlatformAdmin`', file: 'scp', lines: [4, 12], node: 'scp', whyOn: 'The call is allowed by the stack role\'s policy, but an **explicit Deny** from the SCP wins. The developer\'s `CreateStack` call is accepted and the role is assumed; the **bucket policy resource** then fails with an AccessDenied from S3, so the stack **rolls back** (`ROLLBACK_COMPLETE`). Note that **nothing was denied at step 1**: the failure is only visible in the stack events.', fix: 'Have the Organizations admin exempt `CfnTeamARole` in the SCP condition, or remove the bucket policy from the template. You cannot fix it from the stack role\'s own policy: an Allow never beats a Deny.' },
        { id: 'dev-cfn', label: 'Developer may call `CreateStack` on `team-a-*` stacks', file: 'dev-identity', lines: [4, 13], node: 'dev', whyOff: '`CreateStack` is refused immediately with **AccessDenied** from CloudFormation: the developer has no Allow for that action on `stack/team-a-orders/*`. Nothing is created and no stack exists. (A stack named outside `team-a-*` fails in the same way.)', fix: 'Add the CloudFormation actions on the `stack/team-a-*/*` ARN pattern to the developer\'s identity policy.' },
        { id: 'dev-pass', label: 'Developer may **pass** `CfnTeamARole` to CloudFormation', verdict: 'Refused up front', file: 'dev-identity', lines: [14, 22], node: 'dev', whyOff: '`CreateStack` with `--role-arn` is **refused up front**: the developer is not authorised to perform `iam:PassRole` on `CfnTeamARole` (or the `iam:PassedToService` condition does not match, for example if it named a different service). CloudFormation never even tries to assume the role. This is the control that stops a developer lending a **more powerful** role to CloudFormation: the PassRole Allow names one role ARN.', fix: 'Add `iam:PassRole` on the **exact role ARN**, with `iam:PassedToService` = `cloudformation.amazonaws.com`.' },
        { id: 'trust', label: 'The stack role **trusts** `cloudformation.amazonaws.com`', verdict: 'Role invalid or cannot be assumed', file: 'trust', lines: [4, 9], node: 'role', whyOff: 'The developer\'s own permissions are fine (CloudFormation and PassRole), but CloudFormation **cannot assume** the role, so **no resource is created**. The error is a validation error along the lines of "Role ... is invalid or cannot be assumed" (AWS Knowledge Center lists it for create, update and delete). It comes from CloudFormation about the role itself, not from the role\'s permissions, and it is not an IAM AccessDenied.', fix: 'Add `cloudformation.amazonaws.com` as the Principal in the role\'s trust policy.' },
        { id: 'role-s3', label: 'The stack role may create the template\'s **S3** resources', verdict: 'Stack fails and rolls back', file: 'role-perms', lines: [4, 12], node: 'bucket', whyOff: 'The developer\'s call and the role assumption both succeed, then the bucket (or its policy) goes to **CREATE_FAILED** with an AccessDenied from S3 and the stack **rolls back** to `ROLLBACK_COMPLETE`. It does **not** help if the developer has `s3:*`: with a stack role, CloudFormation uses **only the role\'s** permissions.', fix: 'Add the missing S3 actions to the stack role\'s permissions policy (the platform team\'s job, not the developer\'s). The stack events and CloudTrail show which action was denied.' },
        { id: 'role-fn', label: 'The stack role may create the template\'s **Lambda** function', verdict: 'Stack fails and rolls back', file: 'role-perms', lines: [13, 21], node: 'fn', whyOff: 'The function resource goes to **CREATE_FAILED** (AccessDenied for `lambda:CreateFunction` or a related call) and the stack **rolls back**, including the bucket that may already have been created.', fix: 'Add the Lambda actions on `function:team-a-*` to the stack role\'s permissions policy.' },
        { id: 'role-pass', label: 'The stack role may **pass** `TeamAFunctionRole` to Lambda', verdict: 'Stack fails and rolls back', file: 'role-perms', lines: [22, 30], node: 'fn', whyOff: 'Creating a function with an execution role requires `iam:PassRole` on that role **by the caller of `CreateFunction`**, which here is the **stack role**. Without it the function resource fails with an AccessDenied about `iam:PassRole` and the stack rolls back. (The **developer\'s** PassRole does not help: it only covers handing `CfnTeamARole` to CloudFormation.)', fix: 'Allow `iam:PassRole` on `TeamAFunctionRole` in the stack role\'s policy, with `iam:PassedToService` = `lambda.amazonaws.com`.' },
      ],
    },

    twists: [
      { q: 'The developer runs `create-stack` **without `--role-arn`**.', a: 'CloudFormation uses a **temporary session from the developer\'s own credentials**. No PassRole check, no stack role: the developer would need `s3:CreateBucket`, `lambda:CreateFunction` and the rest **themselves**, otherwise the resources fail and the stack rolls back. The reverse also holds: **with** a stack role, a developer with `AdministratorAccess` is still limited to the **role\'s** permissions during the build.' },
      { q: 'The developer passes a **different, more powerful role** that also trusts CloudFormation.', a: '`CreateStack` is **refused** because `iam:PassRole` is allowed only on `CfnTeamARole`. If PassRole were `"Resource": "*"`, the developer could deploy any template with the most powerful CloudFormation-trusted role in the account: a classic **privilege escalation**. (There is also a CloudFormation condition key, `cloudformation:RoleArn`, for actions such as `CreateStack` and `CreateChangeSet`, but PassRole scoping is the control the notes and the exam use.)' },
      { q: 'Later operations: **change sets** and **`UpdateStack`**. Which permissions apply?', a: 'The developer needs the CloudFormation actions (`CreateChangeSet`, `ExecuteChangeSet`, `UpdateStack`) on the stack, as in the policy above. A **change set** only previews Add / Modify / Remove / Replacement; it does not apply anything until executed. The role stored with the stack is **reused** for later operations: per the API reference, if `UpdateStack` or `DeleteStack` gets no `RoleARN`, CloudFormation uses the role **previously associated with the stack** (the same applies when creating a change set; executing a change set takes no role parameter). Passing a role again needs `iam:PassRole` again. The CloudFormation docs warn that **anyone with permissions on the stack can use its stored role, with or without `iam:PassRole`**, so keep the stack-level permissions scoped (here `team-a-*`).' },
      { q: 'How do **DeletionPolicy**, **UpdateReplacePolicy** and **termination protection** fit in?', a: '**DeletionPolicy** (Delete / Retain / Snapshot) decides what happens to a resource when the **stack is deleted or the resource is removed from the template**: Retain keeps it (no longer managed by CloudFormation), Snapshot suits RDS, EBS and similar. **UpdateReplacePolicy** covers the case where an **update replaces** the resource; DeletionPolicy does **not** apply then. **Termination protection** stops the stack being deleted by accident. None of them stops someone deleting a resource by hand in the console. Deleting the stack still needs the stack role to allow the delete actions (here `s3:DeleteBucket`, `lambda:DeleteFunction`).' },
      { q: 'Stack role vs **stack policy** vs **drift detection** vs **service-linked role**: which does what?', a: 'A **stack role** limits what CloudFormation may **do** (least privilege, separation of duties). A **stack policy** blocks **updates** to chosen resources in a stack (for example never replace the production database). **Drift detection** only **reports** manual changes made outside CloudFormation. A stack role is **not** a service-linked role: you create it and define both its trust and permissions.' },
      { q: 'Can the **trust policy** be hardened against the **confused deputy** problem?', a: 'The general pattern is `aws:SourceAccount` plus `aws:SourceArn` conditions on the service principal in the trust policy. CloudFormation\'s own confused-deputy page documents it for the role used by **registry extensions** (principal `resources.cloudformation.amazonaws.com`), **not** for a stack role. For a stack role like `CfnTeamARole` I could not verify which condition values CloudFormation sends when it assumes the role, so test in a sandbox account before relying on them: a condition that does not match makes **every** deployment fail at the assume-role step.' },
    ],

    takeaway: 'A **stack role** lets the developer deploy what they could never create directly: they need only **CloudFormation actions on their stacks plus `iam:PassRole` on that one role** (scoped by Resource and `iam:PassedToService`). The role **trusts `cloudformation.amazonaws.com`** and, during the build, **only its permissions count**: a gap there, or an SCP Deny, shows up as a **stack that rolls back**, not as an immediate AccessDenied.',
  });
})();
