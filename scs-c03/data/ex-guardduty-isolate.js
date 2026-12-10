/* ============================================================
   Worked example: GuardDuty finding -> EventBridge -> Lambda isolates a compromised EC2 instance
   Topics: d2-automation · d2-ec2 · d1-guardduty · d1-eventbridge · d1-securityhub · d3-sg-nacl · d6-scp
   ("Why didn't my automation fire?")
   ============================================================ */
SCS.registerExample({
  id: 'ex-guardduty-isolate',
  title: 'GuardDuty finding isolates a compromised instance: why didn\'t my automation fire?',
  domain: 'd2',
  difficulty: 2,
  tags: ['GuardDuty', 'EventBridge', 'Lambda', 'incident response', 'EC2'],
  topics: ['d2-automation', 'd2-ec2', 'd1-guardduty', 'd1-eventbridge', 'd1-securityhub', 'd3-sg-nacl', 'd6-scp'],
  summary: 'A HIGH-severity GuardDuty finding must **isolate the instance by itself**. Six things must all line up (detector, rule pattern, invoke permission, role, isolation SG, no Deny), and when one is missing the instance simply stays connected.',

  scenario: 'Account `111122223333` runs a web fleet in `eu-west-1`. **GuardDuty** is meant to be the tripwire: when it reports a **HIGH** finding (severity 7 or more) on an EC2 instance, an **EventBridge rule** must invoke a **Lambda function** that swaps the instance\'s security groups for an **isolation SG** (no inbound, no outbound), tags the instance and tells the team through **SNS**.\n\nGuardDuty only **detects**: everything after the finding is glue you build yourself, and each piece has its own permission.\n\nThe instance `i-0123456789abcdef0` starts beaconing to a command-and-control domain. **Does it end up isolated?** If not, which piece is missing?',

  diagram: {
    cols: 5, rows: 3,
    groups: [
      { x: 0, y: 0, w: 5, h: 3, kind: 'region', label: 'Region eu-west-1 · account 111122223333' },
    ],
    nodes: [
      { id: 'ec2', x: 0, y: 1, label: 'i-0123456789\nabcdef0', sub: 'compromised', kind: 'danger', icon: '🖥️', note: 'Beaconing to a known C2 domain. GuardDuty sees it through **its own copy** of DNS logs and VPC Flow Logs (which one depends on the finding type): you do not have to enable them.' },
      { id: 'gd', x: 1, y: 1, label: 'GuardDuty', sub: 'regional detector', kind: 'd1', note: '**Detects only.** It is **regional**: a detector in another Region never sees this instance. It publishes each finding to the **default event bus** of the Region (and to Security Hub).' },
      { id: 'eb', x: 2, y: 1, label: 'EventBridge rule', sub: 'severity >= 7', kind: 'gate', note: 'An **event pattern rule** on the **default bus**. If the pattern does not match, nothing happens and nothing is logged as an error: the rule\'s invocation count just stays at zero.' },
      { id: 'fn', x: 3, y: 1, label: 'Lambda', sub: 'IsolateInstance', kind: 'service', note: 'Needs a **resource-based policy** that lets `events.amazonaws.com` invoke it. Lambda and SNS targets use resource policies; targets such as Step Functions use an IAM role on the rule instead.' },
      { id: 'role', x: 4, y: 1, label: 'Execution role', sub: 'IsolateInstanceRole', kind: 'd4', icon: '🔑', note: 'What the function may do **against EC2**. An SCP or permissions boundary can still cap this role even when its policy is perfect.' },
      { id: 'iso', x: 0, y: 2, label: 'Isolation SG', sub: 'no in · no out', kind: 'ok', note: 'A security group belongs to **one VPC**. You need an isolation SG **in every VPC** where instances run. A new SG allows **all outbound** by default, so delete that rule to get "no out". Open tracked connections can survive the swap: pair it with a **NACL deny**.' },
      { id: 'sns', x: 3, y: 2, label: 'SNS topic', sub: 'security-alerts', kind: 'service', note: 'Tells humans. Security services never email you directly.' },
      { id: 'human', x: 4, y: 2, label: 'Responder', sub: 'evidence next', kind: 'actor', note: 'Contain automatically, then a human **preserves evidence** (EBS snapshots, memory), investigates and rebuilds. **Do not terminate** the instance.' },
    ],
    edges: [
      { from: 'ec2', to: 'gd', n: 1, label: 'C2 traffic', say: 'The instance queries a **command-and-control domain**. GuardDuty analyses its own copy of the logs (**DNS logs** for this `!DNS` finding type) and raises a finding, e.g. `Backdoor:EC2/C&CActivity.B!DNS` (default severity High), with a **severity** (8 here).' },
      { from: 'gd', to: 'eb', n: 2, label: 'finding', say: 'GuardDuty sends the finding as an event (`source: aws.guardduty`, `detail-type: GuardDuty Finding`) to the **default event bus in this Region**. EventBridge tests it against every rule.' },
      { from: 'eb', to: 'fn', n: 3, label: 'invoke', say: 'The rule **matches** (severity 8 is >= 7) and invokes its target. EventBridge may only call the function if the function\'s **resource-based policy** allows `events.amazonaws.com`.' },
      { from: 'fn.t', to: 'ec2.t', n: 4, label: 'swap SGs + tag', mid: -50, style: 'danger', say: 'The function runs as its **execution role** and calls `ec2:ModifyInstanceAttribute` with `Groups=[isolation SG]`, which **replaces** every security group on the instance. It then tags the instance.' },
      { from: 'iso', to: 'ec2', style: 'ok', dir: '->', label: 'attached' },
      { from: 'fn', to: 'role', style: 'dash', label: 'runs as' },
      { from: 'fn', to: 'sns', n: 5, label: 'notify', say: 'The function publishes to **SNS** so the team knows the instance was quarantined and why.' },
      { from: 'sns', to: 'human', n: 6, label: 'then evidence', say: 'A human takes over: **detach from the Auto Scaling group**, add a **NACL deny** to cut open connections, **snapshot** the volumes, investigate. Isolate, do not destroy.' },
    ],
  },

  files: [
    {
      id: 'rule', label: 'Event pattern', lang: 'JSON',
      where: 'The **event pattern** of the EventBridge rule `guardduty-high-severity`, on the **default event bus** in `eu-west-1`',
      code: `{
  "source": ["aws.guardduty"],
  "detail-type": ["GuardDuty Finding"],
  "detail": {
    "severity": [{ "numeric": [">=", 7] }]
  }
}`,
      notes: [
        { lines: [2, 3], text: 'The two exact strings GuardDuty uses. A typo here (or the wrong `detail-type`) means **no event ever matches**. Different fields are AND-ed; several values in one array are OR-ed.' },
        { lines: [4, 6], text: '**Severity filter.** `detail.severity` is a **number**, so use numeric matching. `>= 7` catches High (7.0 and above) and anything higher, and ignores Low and Medium findings. Note it matches findings about **any** resource type, not only instances.' },
      ],
    },
    {
      id: 'perm', label: 'Lambda resource policy', lang: 'JSON',
      where: '**Resource-based policy** on the function `IsolateInstance` (not an IAM role policy). The console adds it for you when you pick the target; with the CLI (`put-targets`) or plain CloudFormation/Terraform you must add it yourself',
      code: `{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "AllowEventBridgeRule",
      "Effect": "Allow",
      "Principal": { "Service": "events.amazonaws.com" },
      "Action": "lambda:InvokeFunction",
      "Resource": "arn:aws:lambda:eu-west-1:111122223333:function:IsolateInstance",
      "Condition": {
        "ArnLike": { "AWS:SourceArn": "arn:aws:events:eu-west-1:111122223333:rule/guardduty-high-severity" }
      }
    }
  ]
}`,
      notes: [
        { lines: [6, 9], text: '**Who may invoke the function.** The caller is the **EventBridge service**, so the function itself says yes. Without this statement the rule matches but the invocation fails.' },
        { lines: [10, 12], text: 'Pins the permission to **this one rule**. Without it the permission would be granted to the EventBridge service as a whole, not to this rule (a confused-deputy risk). A second rule, such as a manual one, needs its own statement.' },
      ],
    },
    {
      id: 'role', label: 'Execution role policy', lang: 'JSON',
      where: 'Permissions policy of `IsolateInstanceRole`, the Lambda **execution role** (its trust policy names `lambda.amazonaws.com`; logging comes from the managed `AWSLambdaBasicExecutionRole`)',
      code: `{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "IsolateAndTag",
      "Effect": "Allow",
      "Action": ["ec2:ModifyInstanceAttribute", "ec2:CreateTags"],
      "Resource": [
        "arn:aws:ec2:eu-west-1:111122223333:instance/*",
        "arn:aws:ec2:eu-west-1:111122223333:security-group/*"
      ]
    },
    {
      "Sid": "FindIsolationSg",
      "Effect": "Allow",
      "Action": "ec2:DescribeSecurityGroups",
      "Resource": "*"
    },
    {
      "Sid": "Notify",
      "Effect": "Allow",
      "Action": "sns:Publish",
      "Resource": "arn:aws:sns:eu-west-1:111122223333:security-alerts"
    }
  ]
}`,
      notes: [
        { lines: [4, 12], text: '**The isolation itself.** Swapping security groups is `ec2:ModifyInstanceAttribute`; tagging is `ec2:CreateTags`. For `ModifyInstanceAttribute` the required resource type is the **instance**; the **security-group** ARN covers the groups you attach. Scoped to this account\'s instances and security groups in this Region, not `*`.' },
        { lines: [13, 18], text: 'Looking up the isolation SG needs `ec2:DescribeSecurityGroups`. Describe actions do not support resource-level scoping, so the Resource is `*`.' },
        { lines: [19, 24], text: 'Notification only. It runs **after** the isolation, so a missing SNS permission leaves the instance isolated but the team uninformed.' },
      ],
    },
    {
      id: 'code', label: 'Lambda code', lang: 'python',
      where: 'Handler of `IsolateInstance` (Python, boto3). `TOPIC_ARN` is an environment variable',
      code: `import os, boto3
ec2, sns = boto3.client('ec2'), boto3.client('sns')

def handler(event, context):
    detail = event['detail']
    if detail['resource']['resourceType'] != 'Instance':
        return                                # IAM/S3 findings: no instance
    inst = detail['resource']['instanceDetails']
    instance_id = inst['instanceId']
    vpc_id = inst['networkInterfaces'][0]['vpcId']

    sgs = ec2.describe_security_groups(Filters=[
        {'Name': 'vpc-id', 'Values': [vpc_id]},
        {'Name': 'group-name', 'Values': ['isolation-sg']}])['SecurityGroups']
    isolation_sg = sgs[0]['GroupId']          # SGs belong to one VPC

    ec2.modify_instance_attribute(InstanceId=instance_id, Groups=[isolation_sg])
    ec2.create_tags(Resources=[instance_id], Tags=[
        {'Key': 'Status', 'Value': 'quarantined'},
        {'Key': 'FindingId', 'Value': detail['id']}])

    sns.publish(TopicArn=os.environ['TOPIC_ARN'],
                Subject='Isolated ' + instance_id,
                Message=detail['type'] + ' severity ' + str(detail['severity']))`,
      notes: [
        { lines: [6, 7], text: 'A severity >= 7 rule also matches **non-instance** findings (IAM credentials, S3). They have no `instanceDetails`, so skip them (or add the resource type to the event pattern).' },
        { lines: [8, 10], text: 'Everything needed comes **from the finding**: the instance ID and the **VPC ID** of its network interface. Taking `networkInterfaces[0]` assumes a single-interface instance; how an instance with several interfaces should be handled is not covered here.' },
        { lines: [12, 15], text: '**The VPC gotcha.** A security group lives in **one VPC**, so the function must find the isolation SG of **this instance\'s VPC**. No `isolation-sg` there means `sgs[0]` fails and the instance keeps its old groups.' },
        { lines: [17, 17], text: '**The containment step.** `Groups` **replaces** the whole list of security groups, so the production SGs are removed in the same call.' },
        { lines: [18, 20], text: 'Tags mark the instance as quarantined and link it to the finding for the evidence trail. Not needed for isolation itself, but an error here would stop the function before the SNS step.' },
        { lines: [22, 24], text: 'Tell the humans. Contain automatically, then **preserve evidence** (snapshots) and investigate; never terminate.' },
      ],
    },
    {
      id: 'scp', label: 'SCP (guardrail)', lang: 'JSON',
      where: 'Service control policy on the account (or its OU) in AWS Organizations: a platform guardrail written to stop people tampering with instance attributes',
      code: `{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "DenyInstanceAttributeChanges",
      "Effect": "Deny",
      "Action": "ec2:ModifyInstanceAttribute",
      "Resource": "*",
      "Condition": {
        "ArnNotLike": { "aws:PrincipalArn": "arn:aws:iam::*:role/OrgSecurityAdmin" }
      }
    }
  ]
}`,
      notes: [
        { lines: [6, 8], text: 'An explicit **Deny** on exactly the API the function calls. The intent (stop people turning off termination protection or changing instance attributes) is reasonable, but it catches the **automation** too.' },
        { lines: [9, 11], text: 'Everything except `OrgSecurityAdmin` is denied, and `IsolateInstanceRole` is not exempt. The role\'s own policy is perfect and the call still fails. An explicit Deny beats every Allow.' },
      ],
    },
  ],

  sim: {
    request: 'GuardDuty raises a **severity 8** finding (`Backdoor:EC2/C&CActivity.B!DNS`) for instance `i-0123456789abcdef0` in `eu-west-1`. Does the instance end up with **only the isolation security group**?',
    success: '**Every link in the chain works and nothing denies it.** The finding reaches the rule, the rule invokes the function, the function\'s role may change the instance and finds an isolation SG in the right VPC. The instance is quarantined as soon as the finding is published. GuardDuty never did anything but detect.',
    layers: [
      { id: 'deny', kind: 'deny', on: false, label: 'An **SCP** denies `ec2:ModifyInstanceAttribute` for everyone except `OrgSecurityAdmin`', file: 'scp', lines: [4, 12], node: 'role', whyOn: 'The detector, the rule, the invoke permission and the role policy are all fine, yet `ModifyInstanceAttribute` is refused with an authorization error and the instance stays connected. An explicit Deny in an SCP (or permissions boundary) beats the role\'s Allow. Look at the function\'s logs, then at the Organizations guardrails.', fix: 'Exempt the isolation role in the SCP condition (add its ARN next to `OrgSecurityAdmin`), or run the response from a role the guardrail already trusts.' },
      { id: 'gd', label: 'GuardDuty is enabled **in this Region** (eu-west-1)', node: 'gd', verdict: 'Automation does not run', whyOff: 'GuardDuty is **regional**. If the detector is off here (or only enabled in another Region), no finding is ever created, so there is no event, no rule match and no invocation. Attackers launch resources in Regions you do not use, so enable it in **every** Region.', fix: 'Enable GuardDuty in every Region (delegated administrator with auto-enable for new accounts).' },
      { id: 'pattern', label: 'The rule\'s **event pattern matches** the finding (default bus, same Region)', file: 'rule', lines: [1, 7], node: 'eb', verdict: 'Automation does not run', whyOff: 'The event does not match the pattern: a typo in `source` or `detail-type`, a severity threshold above the finding\'s, or the rule sits on a **custom bus** or in **another Region**. EventBridge just does not invoke the target: there is **no error**, the rule\'s invocation count stays at zero.', fix: 'Fix the pattern, and create the rule on the **default bus** in the **same Region** as the detector (deploy it to every Region you use).' },
      { id: 'perm', label: 'The function\'s **resource policy** lets `events.amazonaws.com` invoke it', file: 'perm', lines: [4, 13], node: 'fn', verdict: 'Automation does not run', whyOff: 'The rule matches, but EventBridge is **not allowed to call** the function, so the invocation fails (the rule\'s `FailedInvocations` metric rises) and the function never runs. This is the classic "rule created with the CLI or plain IaC" bug: the console adds the permission for you when you create the target, the CLI and plain CloudFormation/Terraform do not.', fix: 'Add the resource-based permission (`lambda:InvokeFunction` for `events.amazonaws.com`, with `AWS:SourceArn` set to the rule).' },
      { id: 'role', label: 'The execution role allows `ec2:ModifyInstanceAttribute` (and `ec2:CreateTags`)', file: 'role', lines: [4, 12], node: 'role', whyOff: 'The function runs but its call to EC2 is refused (an `UnauthorizedOperation` error in the function\'s logs). The role\'s identity policy is the only place that grants this to the function, and the instance keeps its old security groups.', fix: 'Add the EC2 statement to the execution role\'s permissions policy, scoped to instances (and security groups) in this account and Region.' },
      { id: 'sg', label: 'An **isolation SG exists in the instance\'s VPC**', file: 'code', lines: [12, 15], node: 'iso', verdict: 'Automation fails', whyOff: 'Security groups are **VPC-scoped**. The function looks for `isolation-sg` in the instance\'s VPC and finds none (EC2 will not attach a security group from a different VPC either), so the function errors out before changing anything.', fix: 'Create the isolation SG in **every VPC**, for example with a CloudFormation StackSet, and **delete its default allow-all outbound rule** (a new SG has no inbound rules but allows all outbound).' },
    ],
  },

  twists: [
    { q: 'The rule never fires. What do you check first?', a: 'That the finding\'s **severity** reaches the threshold (a Medium finding of 5 does not match `>= 7`), that `source` and `detail-type` are spelled exactly, and that the rule is on the **default bus** in the **same Region** as GuardDuty. Findings go to the bus of the Region where they were raised.' },
    { q: 'The instance is isolated, but the attacker\'s session is still alive.', a: 'Security groups are **stateful**, and connections already tracked can survive the swap. Add a **NACL deny** (stateless, applies immediately) for the attacker\'s address, inbound and outbound. The notes for this topic pair the isolation SG with a NACL deny for exactly this reason.' },
    { q: 'The instance is in an **Auto Scaling group** behind a load balancer.', a: '**Detach it from the ASG** (and deregister it from the load balancer) as part of the response. Otherwise, if the ASG uses load-balancer health checks, the isolated instance fails them, the ASG **terminates** it and launches a replacement, and the disk evidence is gone.' },
    { q: 'GuardDuty found the C2 traffic. Has it **prevented** the breach?', a: 'No. GuardDuty **detects only**. The finding arrives **after** the activity, and the automation shortens the window rather than closing it. Prevention is separate: security groups, NACLs, DNS Firewall, Network Firewall, WAF.' },
    { q: 'The response needs several steps (detach, isolate, snapshot, wait for approval). **Lambda** or **Step Functions**?', a: 'One quick action fits a single **Lambda**. An ordered workflow with retries, branching or a human approval fits **Step Functions**. A Step Functions target needs an **IAM role on the rule** to start the execution, whereas a Lambda target uses the function\'s resource policy.' },
    { q: 'Can an analyst trigger the isolation by hand from **Security Hub**?', a: 'Yes: a Security Hub **custom action** sends the selected finding to EventBridge, where a rule on that custom action invokes the function. Security Hub events have a **different shape** (`source: aws.securityhub`, `detail-type: Security Hub Findings - Custom Action`, ASFF findings under `detail.findings`), so the GuardDuty pattern would not match them and the function code above would need to read that shape. The new rule also needs its own invoke permission: the policy above is pinned to the GuardDuty rule.' },
  ],

  takeaway: '**Detection is not response.** GuardDuty only raises the finding; isolation is a chain you build: **detector → rule pattern → invoke permission → execution role → isolation SG in the right VPC**, with **no Deny** (SCP, boundary) in the way. Contain automatically, then preserve evidence and never terminate.',
});
