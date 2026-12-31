/* ============================================================
   Depth additions: details from the owner's own notes that the dashboard topics were missing
   (found by the "Dashboard vs Notes Depth Analysis"). Each topic gets one short "Also know"
   facts block (appended before its source block with SCS.extendTopic) plus a few flashcards.
   Source: the original notes (Archive - SCS-C02 order): chapters 2, 3, 4 and 6.
   ============================================================ */
(function () {
  'use strict';
  const X = (id, items) => SCS.extendTopic(id, [{ t: 'facts', title: 'Also know (details from your notes)', items }]);

  /* ------------------------------------------------------------ D3 networking */
  X('d3-vpc-basics', [
    '**DHCP option sets:** one per VPC (one set can serve many VPCs), they **cannot be edited** (create a new one and associate it), and instances only pick up changes when their **lease renews**. The default set uses `AmazonProvidedDNS` (Route 53 Resolver at VPC +2). Custom DNS servers **bypass the Resolver**, so you lose query logging, DNS Firewall and GuardDuty DNS visibility.',
    'The **default gateway (subnet +1)** is always set by AWS; it is not an option-set setting.',
    '**VPC router:** an interface in every subnet at **+1**. Every VPC has a **main route table**; each subnet has **exactly one** route table (a custom association replaces the main one). Every table has a **`local`** route and the **most specific route wins**. A **gateway route table** (attached to the IGW) lets you send inbound traffic through a firewall endpoint first.',
    '**5 reserved addresses per subnet:** network, +1 router, +2 DNS, +3 future, broadcast. Usable = total − 5 (a /24 gives 251, a /28 gives 11). VPC CIDR must be between **/16 and /28**; add a **secondary CIDR** when you run out instead of rebuilding.',
    '**IPv6:** optional /56 per VPC and /64 per subnet; AWS-provided IPv6 is **public**. A VPC using both is **dual-stack**.',
    '`enableDnsSupport` (on) and `enableDnsHostnames` (off in VPCs you create) are **separate** VPC settings; both are needed for public DNS names, endpoint Private DNS and private hosted zones.',
    'A **dedicated-tenancy** VPC forces every instance onto dedicated hardware.',
  ]);
  X('d3-internet-paths', [
    '**NAT Gateway:** lives in a **public** subnet with an **Elastic IP** (the primary EIP cannot be changed), is **outbound-initiated only** and has **no security group** (use NACLs on its subnet and SGs on the private instances).',
    '**Resilience:** one NAT Gateway is not Region-resilient; use **one per AZ** with a **route table per AZ**. A shared gateway is cheaper but less resilient (a cost vs availability question).',
    '`ErrorPortAllocation` spiking means **port exhaustion** to one destination, not a bandwidth problem: add IPs or spread the load. Billing is **hourly plus per GB**; heavy S3/DynamoDB traffic through NAT means add a **Gateway Endpoint**.',
    '**Peered VPCs cannot use your NAT Gateway.** For shared egress use a central egress VPC behind a Transit Gateway.',
    '**NAT instance:** private instance cannot reach the internet? Check **source/destination check** first (it must be off), then routes, SGs and NACLs. Throughput is tied to instance size, HA needs scripting, and the NAT AMI is end-of-life. Its advantages: security groups, port forwarding, can double as a bastion.',
    '**Egress-only internet gateway:** **IPv6 only**, route `::/0`, no NAT performed, free, regionally resilient, attaches to the **VPC** (not a subnet). A plain IGW would also allow inbound IPv6.',
  ]);
  X('d3-vpn', [
    '**IPsec in two phases:** Phase 1 builds the IKE security association (peers authenticate, **Diffie-Hellman** gives both sides the same secret without ever sending it) and **carries no data**. Phase 2 creates the symmetric IPsec keys that protect the data. SAs are **one-way**, so a pair exists per direction, they **expire and rekey**, and **PFS** makes each rekey independent.',
    'The **pre-shared key only proves identity**; it is not the encryption key. Asymmetric cryptography only helps set up the symmetric key. **AWS Site-to-Site VPN is route-based.**',
    '**Two tunnels per connection** at about **1.25 Gbps each**. Two tunnels do not give full HA: **a second customer gateway** is needed. More bandwidth means **Transit Gateway with ECMP**.',
    '**Static routing** gives no failover or load balancing; **BGP** is required for either. A tunnel that is up but carries no traffic is most often **route propagation disabled**.',
    'VPN is ready in **under an hour** (Direct Connect takes weeks), but runs over the internet with inconsistent latency; "consistent, predictable latency" always means **Direct Connect**.',
  ]);
  X('d3-direct-connect', [
    'A **virtual private gateway (VGW) attaches to exactly one VPC**; multi-VPC designs need a Transit Gateway or Direct Connect Gateway. Its **ASN defaults to 64512 and cannot be changed** after creation.',
    'A **Private VIF on a VGW is same-Region only**; cross-Region needs a **Direct Connect Gateway**. **Route propagation** is a per-route-table setting and propagated routes cannot be edited.',
    '**Direct Connect routes are preferred over VPN**, which is why a VPN works as a backup without any failover configuration.',
    '**Direct Connect is not encrypted.** Encrypt with an **IPsec VPN over a Public VIF** or **MACsec**.',
    '**VPN CloudHub** needs **unique ASNs and non-overlapping CIDRs** per site.',
  ]);
  X('d3-multi-vpc', [
    '**Peering is not transitive:** A to B and B to C does not give A to C (use another peering or a Transit Gateway). Any **CIDR overlap** blocks creation, including secondary CIDRs.',
    'You cannot use the peer\'s **NAT gateway, internet gateway or VPN**. **Gateway endpoints do not work across peering**; interface endpoints do.',
    '**Routes are needed on both sides** (a missing return route is the classic one-way failure). **SG-to-SG references fail across Regions**; use CIDRs there.',
    '**DNS:** resolving a peer\'s public hostname to its private IP needs DNS resolution enabled on the peering connection (and `enableDnsSupport`/`enableDnsHostnames` on the VPCs).',
    '**Troubleshooting order:** peering accepted, routes both sides, SGs both sides, NACLs both directions (stateless, ephemeral ports), then **Flow Logs** for ACCEPT/REJECT.',
  ]);
  X('d3-client-vpn', [
    '**Routes and authorization rules are both required**; one without the other silently fails.',
    'A **server certificate is always needed**, even with SAML or Active Directory authentication.',
    '**Split tunnel is off by default**: leave it off to inspect all remote traffic, turn it on if everything is going through AWS and NAT costs are high.',
    '**Client CIDR** (/22 to /12) must not overlap the VPC or peered networks and **cannot be changed** after creation.',
    'An endpoint associates with **one VPC**; **HA needs subnets in multiple AZs** (billing is **per association per hour**). Client VPN gives network reach, not per-instance shell access with session logs.',
  ]);
  X('d3-endpoints', [
    '**Gateway endpoints** serve **S3 and DynamoDB only**, are **free**, work through a **route-table entry and prefix list**, have **no ENI and no security group**, no Private DNS option, and only reach buckets in the **same Region**. They are automatically highly available (no "one per AZ").',
    'On-premises, Direct Connect, VPN, peering or Transit Gateway access, and **any other service** (KMS, SSM, Secrets Manager, SQS, ECR...), need an **interface endpoint**.',
    'Lock a bucket to the endpoint with a bucket policy condition on **`aws:SourceVpce`**. SGs on the instances still need outbound 443 and NACLs still apply.',
    '"S3 traffic through the NAT Gateway is expensive" means add a **gateway endpoint**.',
  ]);
  X('d3-sg-nacl', [
    '**Security groups cannot deny**; blocking a specific IP needs a **NACL**. SGs attach to **ENIs**, are **stateful** (one rule per flow), and multiple SGs on one ENI are **additive**. A new SG allows no inbound and all outbound.',
    '**SG references** mean "anything with that SG attached" (not a subnet or IP). A **self-reference** handles intra-tier traffic with changing IPs. References do **not cross Regions**. Limits: **60 inbound and 60 outbound rules** per SG, and rules × SGs per ENI ≤ **1,000**.',
    '**NACLs** are **stateless** (two rules per flow; replies use **ephemeral ports**, typically 1024-65535), evaluated **in rule-number order, first match wins** (number in steps of 100). A **custom NACL blocks everything** by default; the **default NACL allows everything**. **Same-subnet traffic bypasses NACLs.**',
    'Order: **NACL before SG on inbound, after SG on outbound**. IPv6 needs its own rules in both. Neither has native logging: use **VPC Flow Logs**.',
    '**Removing an SG rule does not end an open session**; a NACL deny takes effect immediately ("cut off an attacker now").',
  ]);
  X('d3-admin-access', [
    '**Hardened bastion:** disable password and root login, patch aggressively, minimal software, restrict the **SG source**, ship OS logs **off the box**, and never store private keys on it (use agent forwarding or certificates). Reference the bastion by **SG ID**, not IP.',
    '**Session Manager** is the preferred answer: no inbound ports, no bastion to patch, native session logging. Private instances need **egress or VPC endpoints** for it (and the SSM agent plus an instance role).',
    '**EC2 Instance Connect** pushes **ephemeral keys**. **CloudTrail does not record SSH session contents** on a bastion.',
  ]);
  X('d3-cf-delivery-tls', [
    '**ACM is regional:** a CloudFront certificate must be in **us-east-1**; an ALB certificate must be in the ALB\'s Region. A certificate that "does not show up" is in the wrong Region.',
    'You cannot install an ACM certificate directly on **EC2**: put an **ALB or CloudFront** in front and terminate TLS there.',
    '**Auto-renewal fails** when the DNS validation CNAME was removed, email validation was not approved, or the certificate is not attached to any service. **Imported certificates do not auto-renew**: watch them with EventBridge expiry events or the Config rule.',
    'Internal TLS without a public CA means **AWS Private CA** (clients must trust its root).',
  ]);
  X('d3-cf-viewer-access', [
    '**Geo restriction** works by **country** for the **whole distribution**, with an allow list or block list, and blocked viewers get **403**. If the location is unknown it lets the request through; a **VPN or proxy** bypasses it.',
    '**One path only, or state/city level** means a **WAF** geo match rule or labels; **login or subscription based** means signed URLs/cookies.',
    '**Field-level encryption:** encrypts up to **10 individual fields** in **POST** bodies at the edge with **your RSA key pair** (you upload only the public key, the payment service holds the private key). It is **not KMS** and not whole-payload encryption.',
  ]);
  X('d3-shield-ddos', [
    '**HTTP flood (L7):** requests that look legitimate but are cheap to send and costly to serve. Answer: **WAF rate-based rules**, Bot Control, CloudFront caching, and **Shield Advanced** automatic L7 mitigation. **Shield Standard does not cover L7.**',
    '**SYN flood (L4)** and **DNS amplification / UDP reflection (L3/4)** are handled automatically by **Shield Standard**; CloudFront and ELB complete TCP handshakes so only valid connections reach your servers.',
    '**Blocking attacking IPs with NACLs does not work**: the sources are distributed and often spoofed.',
  ]);
  X('d1-waf', [
    '**L3/4** firewalls see IPs, ports and protocols (request and response are separate flows); **L5** (stateful) treats them as one session; **L7** adds the application data (HTTP headers, URLs, content, DNS names).',
    'To inspect HTTPS an L7 firewall must **decrypt**: the client\'s TLS **terminates at the firewall**, which opens a **new, separately encrypted connection** to the server.',
  ]);

  /* ------------------------------------------------------------ D4 S3 and identities */
  X('d4-s3-access', [
    'S3 is **private by default** (only the owning account). Access comes from **identity policies, bucket policies and ACLs** evaluated together; **Block Public Access** sits above all three. Explicit deny still beats everything.',
    '**ACL permissions:** READ, WRITE, READ_ACP, WRITE_ACP, FULL_CONTROL. A cross-account uploader should use the **`bucket-owner-full-control`** canned ACL, or the bucket should use **Object Ownership: bucket owner enforced** (ACLs disabled, the default for new buckets).',
    '**Identity policies** only help for identities in accounts you control; for other accounts or anonymous access you need a **bucket policy**.',
  ]);
  X('d4-s3-presigned', [
    'A presigned URL works until the **earlier of its expiry or the expiry of the credentials that signed it**.',
    '**Maximum lifetimes:** IAM user long-term credentials up to **7 days (604,800 seconds)**; assumed role or temporary credentials are capped at the **role session** (default 1 hour, maximum 12 hours). "Stopped after about an hour despite a 7-day expiry" means it was signed with role credentials.',
    'The URL carries **no permissions of its own**: S3 checks the **signer\'s permissions on every use**, so revoking the signer kills all outstanding URLs, and you can generate a URL for an object you cannot access (it simply fails).',
    'It is a **bearer credential**: keep expiry short, and audit use with CloudTrail data events and S3 access logs.',
  ]);
  X('d4-s3-lock', [
    'Object Lock needs **versioning**, locks individual **object versions**, and once enabled **cannot be turned off**. **Retention period** and **legal hold** are independent; either one blocks deletion.',
    '**Governance mode:** bypass needs `s3:BypassGovernanceRetention` **and** the `x-amz-bypass-governance-retention: true` header. **Compliance mode:** no bypass exists; retention can be **extended but never shortened** and the mode cannot go back to governance. Governance to compliance is allowed; the reverse never is.',
    'A bucket **default** applies to newly uploaded versions. A DELETE without a version ID only adds a **delete marker**; it does not remove locked versions. Legal holds need `s3:PutObjectLegalHold`.',
  ]);
  X('d4-identities', [
    '**S3 ARNs are two resources:** `arn:aws:s3:::bucket` (bucket actions such as `s3:ListBucket`) and `arn:aws:s3:::bucket/*` (object actions such as `s3:GetObject`). A policy listing only one fails for actions needing the other.',
    '**Limits:** 5,000 IAM users per account (hard limit) and each user can be in 10 groups.',
  ]);

  /* ------------------------------------------------------------ D6 / D1 */
  X('d6-scp', [
    '**SCPs do not affect** the **management account**, **service-linked roles**, or principals from other accounts accessing your resources (that is what **RCPs** are for). They **do** affect member-account users, roles and the **member root user**.',
    'Every level (root, each OU, the account) must allow an action and none may deny it; a policy on an OU **cannot be removed at a lower level**. OUs nest up to **5 levels**.',
    '**`FullAWSAccess`** is attached by default (nothing restricted). **Deny list** = keep it and add denies (common). **Allow list** = remove it and allow only what you want; removing it without another allow denies everything.',
    'Common guardrails: deny `organizations:LeaveOrganization`, protect CloudTrail and logging, restrict Regions. Use **`aws:PrincipalOrgID`** in resource policies to trust the whole organization.',
  ]);
  X('d6-org-structure', [
    'Creating an account inside the organization creates **`OrganizationAccountAccessRole`** (AdministratorAccess, trusting the management account). An **invited** account does not get it: create it yourself.',
    'The **management account** pays all bills (consolidated billing, shared volume discounts and Savings Plans) and is **not restricted by SCPs**, so keep workloads out of it.',
  ]);
  X('d1-eventbridge', [
    '**SNS security:** encryption at rest with **SSE-KMS** (publishers and services such as CloudWatch and EventBridge need key permission), HTTPS enforced with **`aws:SecureTransport`** in the topic policy, private access with an **interface VPC endpoint**, delivery status logging to CloudWatch Logs.',
    '"A CloudWatch alarm cannot publish to an encrypted topic" means the **KMS key policy** must allow `cloudwatch.amazonaws.com`; the AWS managed key **`aws/sns` cannot be used** for this, so use a customer managed key.',
    'Subscribers can be SQS, Lambda, HTTP/S, Firehose, email, SMS and mobile push.',
  ]);
  X('d1-cw-metrics', [
    'A metric is identified by **namespace + metric name + dimensions** (for example `InstanceId`, `InstanceType`, `ImageId`, `AutoScalingGroupName`); without dimensions all instances would share one metric.',
    '**Resolution:** standard = **60 seconds**; high resolution = down to **1 second** (costs more; kept for 3 hours at that granularity). Standard retention: 1-minute data 15 days, 5-minute 63 days, 1-hour 15 months.',
  ]);
  X('d6-cfn-template', [
    '**Conditions** (`Fn::Equals`, `Fn::And`, `Fn::Or`, `Fn::Not`, `Fn::If`) decide whether resources or properties are created, evaluated **at stack create/update, before resources exist** (prod-only resources, logging on/off).',
    'CloudFormation orders resources from references (`Ref`, `GetAtt`) and creates independent ones **in parallel**. **`DependsOn`** forces an order when there is no reference, for example an **Elastic IP that needs the internet gateway attachment** to exist first.',
  ]);

  /* ------------------------------------------------------------ flashcards */
  const C = (dom, cards) => SCS.extendDomain({ id: dom, flashcards: cards });
  C('d3', [
    { q: 'Can DHCP option sets be edited?', a: 'No. Create a new option set and associate it; instances pick it up at lease renewal. One set per VPC, one set can serve many VPCs.', topic: 'd3-vpc-basics' },
    { q: 'How many usable addresses in a /24 subnet, and which are reserved?', a: '251. Reserved: network, +1 router, +2 DNS, +3 future, broadcast.', topic: 'd3-vpc-basics' },
    { q: 'VPC CIDR limits, and what if you run out?', a: '/16 largest to /28 smallest. Add a secondary CIDR block; do not rebuild.', topic: 'd3-vpc-basics' },
    { q: 'Where does the NAT Gateway live and what does it not support?', a: 'In a public subnet with an Elastic IP. No security group; outbound-initiated only.', topic: 'd3-internet-paths' },
    { q: 'How do you make NAT Gateways AZ-resilient?', a: 'One NAT Gateway per AZ and a route table per AZ.', topic: 'd3-internet-paths' },
    { q: 'Private instance cannot reach the internet via a NAT instance. First check?', a: 'Source/destination check must be disabled; then routes, SGs, NACLs.', topic: 'd3-internet-paths' },
    { q: 'What is the egress-only internet gateway for?', a: 'Outbound-only IPv6 (route ::/0). No NAT performed, free, attaches to the VPC.', topic: 'd3-internet-paths' },
    { q: 'IPsec phase 1 vs phase 2?', a: 'Phase 1: authenticate peers, Diffie-Hellman, IKE SA, no data. Phase 2: symmetric IPsec keys that protect the data.', topic: 'd3-vpn' },
    { q: 'Site-to-Site VPN tunnel is up but no traffic flows. Most likely cause?', a: 'Route propagation disabled (or missing return route).', topic: 'd3-vpn' },
    { q: 'Bandwidth limit per VPN tunnel and how to exceed it?', a: 'About 1.25 Gbps. Use Transit Gateway with ECMP across tunnels.', topic: 'd3-vpn' },
    { q: 'How many VPCs can a virtual private gateway attach to?', a: 'One. Use Transit Gateway or Direct Connect Gateway for several.', topic: 'd3-direct-connect' },
    { q: 'VGW default ASN, and can it change?', a: '64512, and it cannot be changed after creation.', topic: 'd3-direct-connect' },
    { q: 'Direct Connect and VPN both advertise a prefix. Which wins?', a: 'Direct Connect. That is why VPN works as a backup.', topic: 'd3-direct-connect' },
    { q: 'Is VPC peering transitive?', a: 'No. A-B and B-C does not give A-C. CIDRs must not overlap.', topic: 'd3-multi-vpc' },
    { q: 'Can a peered VPC use my NAT gateway or IGW?', a: 'No. Use a central egress VPC with a Transit Gateway.', topic: 'd3-multi-vpc' },
    { q: 'Client VPN connects but reaches nothing. Why?', a: 'Missing authorization rule (routes and rules are both required).', topic: 'd3-client-vpn' },
    { q: 'Client VPN needs a certificate even with SAML. True?', a: 'Yes, a server certificate is always required.', topic: 'd3-client-vpn' },
    { q: 'Which services do gateway endpoints support?', a: 'S3 and DynamoDB only. Free, route-table based, no ENI or security group.', topic: 'd3-endpoints' },
    { q: 'Gateway endpoint from on-premises over Direct Connect?', a: 'Not possible. Use an interface endpoint.', topic: 'd3-endpoints' },
    { q: 'Security group rule limits?', a: '60 inbound and 60 outbound rules per SG; rules x SGs per ENI up to 1,000.', topic: 'd3-sg-nacl' },
    { q: 'Remove an SG rule vs add a NACL deny for an attacker with an open session?', a: 'Removing an SG rule does not drop open sessions; a NACL deny applies immediately.', topic: 'd3-sg-nacl' },
    { q: 'Which is evaluated first on inbound traffic, NACL or SG?', a: 'NACL on inbound, SG on inbound next; on outbound SG then NACL.', topic: 'd3-sg-nacl' },
    { q: 'Where must an ACM certificate for CloudFront be created?', a: 'us-east-1. ALB certificates must be in the ALB Region.', topic: 'd3-cf-delivery-tls' },
    { q: 'Why does ACM auto-renewal fail?', a: 'DNS validation CNAME removed, email not approved, or certificate not attached to any service. Imported certificates never auto-renew.', topic: 'd3-cf-delivery-tls' },
    { q: 'What does CloudFront geo restriction return to blocked viewers?', a: '403. It works by country for the whole distribution only.', topic: 'd3-cf-viewer-access' },
    { q: 'Field-level encryption: how many fields, which request, which key?', a: 'Up to 10 fields, POST requests, your own RSA key pair (public key uploaded to CloudFront). Not KMS.', topic: 'd3-cf-viewer-access' },
    { q: 'Session Manager prerequisites on a private instance?', a: 'SSM agent, instance role, and egress or SSM VPC endpoints. No inbound ports.', topic: 'd3-admin-access' },
    { q: 'Which DDoS type does Shield Standard NOT cover?', a: 'Layer 7 (HTTP floods). Use WAF rate-based rules or Shield Advanced.', topic: 'd3-shield-ddos' },
    { q: 'Why can NACLs not stop a DDoS?', a: 'The sources are distributed and often spoofed.', topic: 'd3-shield-ddos' },
  ]);
  C('d4', [
    { q: 'Which ACL does a cross-account uploader use so the bucket owner gets control?', a: '`bucket-owner-full-control` (or set Object Ownership to bucket owner enforced).', topic: 'd4-s3-access' },
    { q: 'Maximum presigned URL lifetime?', a: '7 days (604,800 s) with IAM user credentials. With a role it is capped at the role session (up to 12 hours).', topic: 'd4-s3-presigned' },
    { q: 'URL stopped working after ~1 hour though expiry was 7 days. Why?', a: 'It was signed with temporary (role) credentials that expired.', topic: 'd4-s3-presigned' },
    { q: 'Object Lock governance vs compliance bypass?', a: 'Governance: needs s3:BypassGovernanceRetention and the bypass header. Compliance: no bypass; retention can only be extended.', topic: 'd4-s3-lock' },
    { q: 'What does a DELETE without a version ID do on a locked bucket?', a: 'Adds a delete marker; locked versions stay.', topic: 'd4-s3-lock' },
    { q: 'ARN for bucket actions vs object actions?', a: 'arn:aws:s3:::bucket for ListBucket; arn:aws:s3:::bucket/* for GetObject/PutObject.', topic: 'd4-identities' },
  ]);
  C('d6', [
    { q: 'Who is NOT affected by SCPs?', a: 'The management account, service-linked roles, and principals from other accounts (RCPs cover those).', topic: 'd6-scp' },
    { q: 'Remove FullAWSAccess without adding an allow. Result?', a: 'Everything is denied (allow-list strategy done wrong).', topic: 'd6-scp' },
    { q: 'Role created automatically in new member accounts?', a: 'OrganizationAccountAccessRole (AdministratorAccess, trusts the management account). Not created for invited accounts.', topic: 'd6-org-structure' },
    { q: 'What does DependsOn solve?', a: 'Explicit ordering where nothing references the dependency, e.g. an Elastic IP needing the IGW attachment.', topic: 'd6-cfn-template' },
  ]);
  C('d1', [
    { q: 'L3/4 vs L5 vs L7 firewall?', a: 'L3/4 sees IPs and ports; L5 is stateful sessions; L7 adds application data (headers, URLs, content).', topic: 'd1-waf' },
    { q: 'Why must an L7 firewall terminate TLS?', a: 'It has to decrypt to inspect, then opens a new encrypted connection to the server.', topic: 'd1-waf' },
    { q: 'CloudWatch alarm cannot publish to an encrypted SNS topic. Fix?', a: 'Customer managed KMS key whose policy allows cloudwatch.amazonaws.com. The aws/sns key cannot be used.', topic: 'd1-eventbridge' },
    { q: 'CloudWatch metric resolution?', a: 'Standard 60 seconds; high resolution down to 1 second.', topic: 'd1-cw-metrics' },
    { q: 'What identifies a CloudWatch metric?', a: 'Namespace + metric name + dimensions.', topic: 'd1-cw-metrics' },
  ]);
})();
