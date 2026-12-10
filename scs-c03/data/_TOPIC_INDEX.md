# Topic index (generated)

Every existing topic id, for `needs` / `related` links in `overview` blocks. Format: `id` : title : file.
Regenerate if topics are added. Only link to ids that exist here.

## D1 Detection
- `d1-cw-metrics` : CloudWatch metrics and alarms : d1-detection.js
- `d1-cw-logs` : CloudWatch Logs: filters, subscriptions, Insights : d1-detection.js
- `d1-eventbridge` : EventBridge, S3 events and SNS : d1-detection.js
- `d1-cloudtrail` : CloudTrail: event types, trails, Lake, Insights : d1-detection.js
- `d1-trail-integrity` : Log integrity: prove it, then prevent tampering : d1-detection.js
- `d1-flowlogs` : VPC Flow Logs : d1-detection.js
- `d1-waf` : AWS WAF: web ACLs, rules and the feedback loop : d1-detection.js
- `d1-athena-glue` : Athena, Glue and Lake Formation : d1-detection.js
- `d1-lake-ocsf` : OCSF and Security Lake : d1-detection.js
- `d1-guardduty` : GuardDuty: sources, plans, findings : d1-detection.js
- `d1-securityhub` : Security Hub : d1-detection.js
- `d1-inspector-macie` : Inspector and Macie : d1-detection.js
- `d1-artifact` : AWS Artifact: whose evidence is it? : d1-detection.js

## D2 Incident Response
- `d2-lifecycle` : IR lifecycle and the two playbooks : d2-incident-response.js
- `d2-automation` : Automated response: finding → EventBridge → fix : d2-incident-response.js
- `d2-revoke` : Revoking temporary credentials : d2-incident-response.js
- `d2-ec2` : Compromised EC2: containment and evidence : d2-incident-response.js
- `d2-detective` : Amazon Detective : d2-incident-response.js
- `d2-aup` : Acceptable Use Policy and abuse reports : d2-incident-response.js

## D3 Infrastructure Security
- `d3-vpc-basics` : VPC, subnets, DHCP and the VPC router : d3-infrastructure.js
- `d3-internet-paths` : Internet paths: IGW, egress-only IGW and NAT : d3-infrastructure.js
- `d3-sg-nacl` : Security groups vs NACLs: where is it dropped? : d3-infrastructure.js
- `d3-admin-access` : Admin access: bastion, port forwarding, Session Manager : d3-infrastructure.js
- `d3-vpn` : IPsec and Site-to-Site VPN (VGW, BGP, "tunnel up but silent") : d3-infrastructure.js
- `d3-direct-connect` : Direct Connect: VIFs, DX Gateway, encryption, resilience : d3-infrastructure.js
- `d3-client-vpn` : Client VPN: routes AND authorization rules : d3-infrastructure.js
- `d3-endpoints` : VPC endpoints: gateway vs interface (PrivateLink) : d3-infrastructure.js
- `d3-endpoint-policies` : Endpoint policies and the two-direction lock : d3-infrastructure.js
- `d3-dns` : VPC DNS: Resolver endpoints and DNS Firewall : d3-infrastructure.js
- `d3-multi-vpc` : VPC peering and Transit Gateway : d3-infrastructure.js
- `d3-network-analysis` : Network analysis tools: which one answers which question : d3-infrastructure.js
- `d3-ebs-encryption` : EBS encryption, sanitisation and volume basics : d3b-edge-compute.js
- `d3-ec2-patching` : EC2 hardening and patching with Systems Manager : d3b-edge-compute.js
- `d3-s3-access-points` : S3 Access Points : d3b-edge-compute.js
- `d3-cf-delivery-tls` : CloudFront essentials, ACM and TLS/SNI : d3b-edge-compute.js
- `d3-cf-origin-protection` : Protecting origins: OAC, OAI and custom origins : d3b-edge-compute.js
- `d3-cf-viewer-access` : Viewer access: geo, signed URLs/cookies, field-level encryption : d3b-edge-compute.js
- `d3-cf-lambda-edge` : Lambda@Edge and CloudFront Functions : d3b-edge-compute.js
- `d3-shield-ddos` : DDoS 101 and AWS Shield : d3b-edge-compute.js
- `d3-network-firewall` : AWS Network Firewall : d3b-edge-compute.js
- `d3-firewall-manager` : AWS Firewall Manager : d3b-edge-compute.js
- `d3-dnssec` : DNSSEC with Route 53 : d3b-edge-compute.js

## D4 Identity and Access Management
- `d4-identities` : IAM identities: users, groups, roles : d4-iam.js
- `d4-policy-basics` : Identity policies, ARNs, managed vs inline : d4-iam.js
- `d4-policy-reading` : Reading real policies and policy variables : d4-iam.js
- `d4-roles` : Roles: trust vs permissions, assume flow, instance roles : d4-iam.js
- `d4-slr-passrole` : Service-linked roles, service roles and iam:PassRole : d4-iam.js
- `d4-sts` : STS: APIs, session lengths and role chaining : d4-iam.js
- `d4-eval-logic` : Policy evaluation logic (the big one) : d4-iam.js
- `d4-eval-cross-account` : Same-account vs cross-account evaluation : d4-iam.js
- `d4-boundaries` : Permissions boundaries and delegated administration : d4-iam.js
- `d4-external-id` : External ID and the confused deputy : d4-iam.js
- `d4-access-analyzer` : IAM Access Analyzer *(gap)* : d4-iam.js
- `d4-policy-simulator` : IAM Policy Simulator (and which analysis tool to use) *(gap)* : d4-iam.js
- `d4-dir-options` : Directory Service: Managed AD vs AD Connector : d4b-federation-s3.js
- `d4-fed-choose` : Identity federation and picking the right solution : d4b-federation-s3.js
- `d4-fed-cognito` : Cognito: user pools vs identity pools : d4b-federation-s3.js
- `d4-fed-saml` : SAML federation (API and console) : d4b-federation-s3.js
- `d4-fed-idc` : IAM Identity Center (AWS SSO) : d4b-federation-s3.js
- `d4-s3-presigned` : S3 presigned URLs and the credential trap : d4b-federation-s3.js
- `d4-s3-access` : S3 access control: policies, ACLs and Block Public Access : d4b-federation-s3.js
- `d4-s3-crossacct` : Cross-account access to S3 and object ownership : d4b-federation-s3.js
- `d4-s3-lock` : Object Lock, versioning and MFA Delete : d4b-federation-s3.js
- `d4-imds` : Instance metadata: IMDSv1 vs IMDSv2 and SSRF : d4b-federation-s3.js

## D5 Data Protection
- `d5-kms-core` : KMS: what a KMS key is and the 4 KB rule : d5-data-protection.js
- `d5-cloudhsm` : HSMs, CloudHSM and KMS vs CloudHSM : d5-data-protection.js
- `d5-s3-encryption` : S3 encryption: SSE-S3, SSE-KMS, DSSE-KMS, SSE-C, CSE : d5-data-protection.js
- `d5-envelope` : Envelope encryption: DEK vs KEK : d5-data-protection.js
- `d5-key-types` : AWS owned vs managed vs customer managed keys, rotation and deletion : d5-data-protection.js
- `d5-import-key` : Imported key material (BYOK) and key origins : d5-data-protection.js
- `d5-asymmetric` : Asymmetric keys, HMAC and digital signing : d5-data-protection.js
- `d5-fewer-kms-calls` : Cutting KMS calls: Bucket Keys, Encryption SDK, data key caching : d5-data-protection.js
- `d5-key-policy` : KMS security model: the key policy comes first : d5-data-protection.js
- `d5-grants-context` : Grants and encryption context : d5-data-protection.js
- `d5-mrk` : Multi-Region keys : d5-data-protection.js
- `d5-custom-key-stores` : Custom key stores (CloudHSM, XKS) and choosing the right option : d5-data-protection.js
- `d5-sec-secrets-manager` : Secrets Manager: rotation and access : d5b-data-services.js
- `d5-db-rds-encryption` : RDS / Aurora: encryption, snapshots, IAM auth : d5b-data-services.js
- `d5-svc-dynamodb-emr-eks-sagemaker` : DynamoDB, EMR, EKS and SageMaker encryption : d5b-data-services.js
- `d5-nitro-enclaves` : Nitro System and Nitro Enclaves : d5b-data-services.js
- `d5-mask-logs-sns` : CloudWatch Logs and SNS data protection : d5b-data-services.js
- `d5-mask-chooser` : Which sensitive-data service? (the chooser) : d5b-data-services.js
- `d5-elb-alb-nlb` : Elastic Load Balancing: design, ALB vs NLB : d5b-data-services.js
- `d5-elb-tls` : Where TLS ends: offload, bridging, pass-through, policies : d5b-data-services.js
- `d5-genai-security` : Generative AI security on AWS : d5b-data-services.js
- `d5-genai-guardrails` : Amazon Bedrock Guardrails : d5b-data-services.js

## D6 Governance
- `d6-org-structure` : Organizations: OUs, accounts, delegated admin : d6-governance.js
- `d6-scp` : Service control policies (SCPs) : d6-governance.js
- `d6-policy-types` : RCPs and other Organizations policy types : d6-governance.js
- `d6-control-tower` : Control Tower: landing zone, Account Factory, controls : d6-governance.js
- `d6-config` : AWS Config: rules, aggregators, remediation : d6-governance.js
- `d6-service-catalog` : Service Catalog: approved products, launch roles : d6-governance.js
- `d6-ram` : Resource Access Manager and AZ IDs : d6-governance.js
- `d6-trusted-advisor` : Trusted Advisor : d6-governance.js
- `d6-cfn-security` : CloudFormation: stack roles, secrets, guardrails : d6-governance.js
- `d6-cfn-data-safety` : CloudFormation: DeletionPolicy, change sets, protecting data : d6-governance.js
- `d6-cfn-template` : CloudFormation templates: parameters, functions, conditions : d6-governance.js
- `d6-cfn-stacks` : CloudFormation: signals, nested stacks, cross-stack, custom resources : d6-governance.js

