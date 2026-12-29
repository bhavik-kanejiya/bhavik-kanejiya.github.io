/* Flashcards added from the quiz gap audit (what the practice questions test that the notes lacked).
   Extends existing topics only; owning domain only decides the card id. Loaded after the gap-d*.js files. */
(function () {
  'use strict';
  SCS.extendDomain({ id: "d1", flashcards: [
    {
      "q": "Name the five Extended Threat Detection attack sequence types.",
      "a": "EC2 CompromisedInstanceGroup, ECS CompromisedCluster, EKS CompromisedCluster, IAM CompromisedCredentials, S3 CompromisedData.",
      "topic": "d1-guardduty"
    },
    {
      "q": "Which GuardDuty protection plan watches Kubernetes API activity?",
      "a": "EKS Protection (audit log monitoring), plus Runtime Monitoring for container behaviour.",
      "topic": "d1-guardduty"
    },
    {
      "q": "What are `AnomalousBehavior` findings?",
      "a": "ML-based anomaly findings on IAM/CloudTrail activity.",
      "topic": "d1-guardduty"
    },
    {
      "q": "Inspector formats for SBOM export?",
      "a": "CycloneDX and SPDX.",
      "topic": "d1-inspector-macie"
    },
    {
      "q": "What can Inspector scan besides EC2?",
      "a": "ECR container images (continuously) and Lambda functions (dependencies and code).",
      "topic": "d1-inspector-macie"
    },
    {
      "q": "Detect use of the root user in CloudTrail?",
      "a": "`userIdentity.type = Root` (alert via metric filter or EventBridge).",
      "topic": "d1-cloudtrail"
    },
    {
      "q": "Query 50 accounts of API activity with SQL without building tables?",
      "a": "CloudTrail Lake event data store.",
      "topic": "d1-cloudtrail"
    },
    {
      "q": "Stop anyone disabling CloudTrail and Config across the org?",
      "a": "SCP denying StopLogging/DeleteTrail and Stop/DeleteConfigurationRecorder.",
      "topic": "d1-cloudtrail"
    },
    {
      "q": "Cheaper Athena queries on CloudTrail/Flow Logs?",
      "a": "CTAS to Parquet, partitioning and partition projection (less data scanned).",
      "topic": "d1-athena-glue"
    },
    {
      "q": "Alarm without a fixed threshold?",
      "a": "CloudWatch Anomaly Detection (expected-value band).",
      "topic": "d1-cw-metrics"
    },
    {
      "q": "Find the top talkers in Flow Logs in CloudWatch?",
      "a": "Contributor Insights rule on the log group.",
      "topic": "d1-cw-logs"
    },
    {
      "q": "Flow Logs field that shows traffic to an AWS service?",
      "a": "`pkt-dst-aws-service` (with `flow-direction`).",
      "topic": "d1-flowlogs"
    },
    {
      "q": "Resolver query logs at very high QPS: best destination?",
      "a": "S3 or Firehose (CloudWatch Logs may throttle).",
      "topic": "d1-network-log-sources"
    },
    {
      "q": "Share a Resolver query log config across accounts?",
      "a": "AWS RAM, with `PutResolverQueryLogConfigPolicy`.",
      "topic": "d1-network-log-sources"
    },
    {
      "q": "Change the severity of matching findings automatically?",
      "a": "Security Hub automation rules.",
      "topic": "d1-securityhub"
    },
    {
      "q": "Detect your own ID format in S3 with Macie?",
      "a": "A custom data identifier (regex, keywords, proximity).",
      "topic": "d1-inspector-macie"
    },
    {
      "q": "Cut OpenSearch cost for 500 GB/day of old logs?",
      "a": "UltraWarm/cold storage with Index State Management policies.",
      "topic": "d1-opensearch-grafana"
    }
  ] });
  SCS.extendDomain({ id: "d2", flashcards: [
    {
      "q": "Four phases of the NIST 800-61 IR lifecycle?",
      "a": "Preparation; detection and analysis; containment, eradication and recovery; post-incident activity.",
      "topic": "d2-lifecycle"
    },
    {
      "q": "AWS service giving managed 24/7 incident response help?",
      "a": "AWS Security Incident Response.",
      "topic": "d2-lifecycle"
    },
    {
      "q": "Prebuilt auto-remediation for Security Hub findings?",
      "a": "Automated Security Response on AWS (a Solution).",
      "topic": "d2-automation"
    },
    {
      "q": "Incident Manager vs OpsCenter?",
      "a": "Incident Manager = live incident coordination; OpsCenter = tracked operational items.",
      "topic": "d2-lifecycle"
    },
    {
      "q": "FIS action to run a custom SSM document on targets?",
      "a": "`aws:ssm:send-command`.",
      "topic": "d2-fis-resilience"
    },
    {
      "q": "FIS action to throttle API calls from an IAM role?",
      "a": "`aws:fis:inject-api-throttle-error`.",
      "topic": "d2-fis-resilience"
    },
    {
      "q": "How do you remediate an OpsItem?",
      "a": "Run a Systems Manager Automation runbook.",
      "topic": "d2-opscenter-runbooks"
    },
    {
      "q": "Leaked IAM access key: first move?",
      "a": "Deactivate it, investigate with CloudTrail, revoke sessions, rotate, check persistence.",
      "topic": "d2-revoke"
    }
  ] });
  SCS.extendDomain({ id: "d3", flashcards: [
    {
      "q": "Which ACM validation method allows hands-off renewal?",
      "a": "DNS validation (keep the CNAME record).",
      "topic": "d3-cf-delivery-tls"
    },
    {
      "q": "Where must the ACM certificate for CloudFront live?",
      "a": "In us-east-1 (N. Virginia).",
      "topic": "d3-cf-delivery-tls"
    },
    {
      "q": "Which resources can Shield Advanced protect?",
      "a": "CloudFront, Route 53 hosted zones, Global Accelerator, Elastic IPs, ALB and CLB (and NLB via EIP).",
      "topic": "d3-shield-ddos"
    },
    {
      "q": "What is \"automatic application-layer mitigation\"?",
      "a": "Shield Advanced adds and manages WAF rules in your web ACL to counter an L7 flood.",
      "topic": "d3-shield-ddos"
    },
    {
      "q": "Does Shield Advanced cover WAF costs?",
      "a": "Yes: WAF and Firewall Manager charges are waived for Shield Advanced protected resources.",
      "topic": "d3-shield-ddos"
    },
    {
      "q": "MACsec on Direct Connect: what do you need?",
      "a": "A dedicated connection and a CAK/CKN pair. It encrypts the layer-2 link only.",
      "topic": "d3-direct-connect"
    },
    {
      "q": "More than 1.25 Gbps over Site-to-Site VPN?",
      "a": "ECMP across multiple tunnels on a Transit Gateway (or the newer large bandwidth tunnel).",
      "topic": "d3-vpn"
    },
    {
      "q": "In VPC sharing, what can a participant NOT do?",
      "a": "Modify the shared subnet or route tables, or touch other accounts' resources.",
      "topic": "d3-vpc-basics"
    },
    {
      "q": "What does Network Firewall need to inspect TLS traffic?",
      "a": "A TLS inspection configuration using ACM certificates, and clients trusting the CA.",
      "topic": "d3-network-firewall"
    },
    {
      "q": "Credential stuffing from rotating IPs: which WAF feature?",
      "a": "Account Takeover Prevention (ATP) managed rule group, plus CAPTCHA/Challenge.",
      "topic": "d3-edge-extras"
    },
    {
      "q": "Replace SSH bastions and get an audit trail?",
      "a": "Session Manager: no port 22, sessions logged to CloudWatch/S3, StartSession in CloudTrail.",
      "topic": "d3-admin-access"
    },
    {
      "q": "What does LLM10 Unbounded Consumption lead to?",
      "a": "Denial of service or \"denial of wallet\" (runaway cost). Mitigate with rate limits, quotas and budgets.",
      "topic": "d3-code-security"
    }
  ] });
  SCS.extendDomain({ id: "d4", flashcards: [
    {
      "q": "IAM policy must deny actions unless MFA was used. Which operator covers access-key calls too?",
      "a": "`BoolIfExists` on `aws:MultiFactorAuthPresent` = false. Access keys carry no MFA key, so plain `Bool` would miss them.",
      "topic": "d4-sts"
    },
    {
      "q": "Can a FIDO security key be used for MFA on CLI/API calls (`GetSessionToken`)?",
      "a": "No. The CLI/API flow needs a TOTP code. FIDO keys work for console sign-in.",
      "topic": "d4-sts"
    },
    {
      "q": "How long can a role-chained session last?",
      "a": "Maximum 1 hour. `DurationSeconds` cannot extend it.",
      "topic": "d4-sts"
    },
    {
      "q": "How many MFA devices can an IAM user register?",
      "a": "Up to 8 (also for the root user).",
      "topic": "d4-sts"
    },
    {
      "q": "`ForAllValues` vs `ForAnyValue`?",
      "a": "`ForAllValues`: every request value must match your list (true if empty). `ForAnyValue`: at least one must match.",
      "topic": "d4-policy-reading"
    },
    {
      "q": "Share a bucket with every account in one OU only. Which condition key?",
      "a": "`aws:PrincipalOrgPaths` (the OU path). `aws:PrincipalOrgID` covers the whole organization.",
      "topic": "d4-policy-reading"
    },
    {
      "q": "What does `aws:CalledVia` tell a policy?",
      "a": "Which AWS service(s) called the API on the user's behalf, for example CloudFormation. Use it to allow an action only when made through that service.",
      "topic": "d4-policy-reading"
    },
    {
      "q": "Give each Cognito user only their own S3 folder. How?",
      "a": "Identity pool role with a policy using `${cognito-identity.amazonaws.com:sub}` in the S3 prefix.",
      "topic": "d4-fed-cognito"
    },
    {
      "q": "Your own backend already authenticates users. How do they get AWS credentials via Cognito?",
      "a": "Developer-authenticated identities: backend calls `GetOpenIdTokenForDeveloperIdentity`.",
      "topic": "d4-fed-cognito"
    },
    {
      "q": "Two ways an identity pool picks a role besides the default?",
      "a": "Role from the token (preferred role claim) or rule-based mapping on claims.",
      "topic": "d4-fed-cognito"
    },
    {
      "q": "What do \"attributes for access control\" do in Identity Center?",
      "a": "Pass IdP attributes as session tags so policies can use `aws:PrincipalTag/...` (ABAC).",
      "topic": "d4-fed-idc"
    },
    {
      "q": "What does trusted identity propagation give you?",
      "a": "Services like Athena/QuickSight/Redshift see the end user's identity, so data access is per user rather than via one shared role.",
      "topic": "d4-fed-idc"
    },
    {
      "q": "Which IAM tool lists every user with MFA status and access key age?",
      "a": "The credential report (`GenerateCredentialReport` then `GetCredentialReport`).",
      "topic": "d4-identities"
    },
    {
      "q": "Standard vs Enterprise edition of Managed Microsoft AD?",
      "a": "Standard ~30,000 objects (small/midsize); Enterprise ~500,000 objects (large).",
      "topic": "d4-dir-options"
    },
    {
      "q": "Does Simple AD support trust relationships?",
      "a": "No. Use Managed Microsoft AD for trusts, MFA and schema extension.",
      "topic": "d4-dir-options"
    },
    {
      "q": "Where can the Roles Anywhere private key live besides a file?",
      "a": "OS certificate store (Keychain/Windows CNG) or a PKCS#11 hardware module (HSM/TPM).",
      "topic": "d4-roles-anywhere"
    },
    {
      "q": "Which Verified Permissions API takes the user's JWT?",
      "a": "`IsAuthorizedWithToken` (needs an identity source). `IsAuthorized` takes the principal explicitly.",
      "topic": "d4-verified-permissions"
    },
    {
      "q": "Let developers create roles but never exceed a ceiling. How?",
      "a": "Allow `iam:CreateRole` only when `iam:PermissionsBoundary` is the required boundary ARN.",
      "topic": "d4-boundaries"
    }
  ] });
  SCS.extendDomain({ id: "d5", flashcards: [
    {
      "q": "Allow a KMS key only when S3 uses it, not direct callers. Condition?",
      "a": "`kms:ViaService` set to the S3 service endpoint for the Region.",
      "topic": "d5-key-policy"
    },
    {
      "q": "Waiting period when scheduling KMS key deletion?",
      "a": "7 to 30 days (default 30). Cancel it to restore the key.",
      "topic": "d5-key-policy"
    },
    {
      "q": "Force KMS calls through your VPC endpoint?",
      "a": "Key policy Deny with `StringNotEquals aws:sourceVpce`.",
      "topic": "d5-key-policy"
    },
    {
      "q": "Imported key material expires. What happens?",
      "a": "The key goes back to `PendingImport` and is unusable until you re-import the same material.",
      "topic": "d5-import-key"
    },
    {
      "q": "Do imported keys rotate automatically?",
      "a": "No. Rotate manually (new key and alias change).",
      "topic": "d5-import-key"
    },
    {
      "q": "Multi-Region key with imported material: replicas?",
      "a": "Material is not copied. Import the same material into each replica.",
      "topic": "d5-import-key"
    },
    {
      "q": "KMS API for HMAC message authentication?",
      "a": "`GenerateMac` (and `VerifyMac`) with an HMAC key.",
      "topic": "d5-asymmetric"
    },
    {
      "q": "KMS API that derives a shared secret between two parties?",
      "a": "`DeriveSharedSecret` (ECDH, key agreement).",
      "topic": "d5-asymmetric"
    },
    {
      "q": "Which API returns an asymmetric data key pair?",
      "a": "`GenerateDataKeyPair` (or `...WithoutPlaintext`).",
      "topic": "d5-asymmetric"
    },
    {
      "q": "How do you find API clients still using old TLS?",
      "a": "CloudTrail `tlsDetails.tlsVersion` in Athena or CloudTrail Lake.",
      "topic": "d5-elb-tls"
    },
    {
      "q": "Force HTTPS-only to an S3 bucket?",
      "a": "Bucket policy Deny when `aws:SecureTransport` is false.",
      "topic": "d5-elb-tls"
    },
    {
      "q": "How does EKS envelope-encrypt Kubernetes secrets?",
      "a": "A data key encrypts the secret; your KMS key (KEK) encrypts the data key.",
      "topic": "d5-svc-dynamodb-emr-eks-sagemaker"
    },
    {
      "q": "EMR HDFS at-rest option with a KMS-backed key?",
      "a": "HDFS transparent data encryption using Hadoop KMS.",
      "topic": "d5-svc-dynamodb-emr-eks-sagemaker"
    },
    {
      "q": "How does a KMS key policy restrict use to a specific enclave?",
      "a": "Condition on the attestation document (PCR values / image hash).",
      "topic": "d5-nitro-enclaves"
    },
    {
      "q": "Metric emitted when a Logs data protection policy finds sensitive data?",
      "a": "`LogEventsWithFindings`.",
      "topic": "d5-mask-logs-sns"
    },
    {
      "q": "Permission to see unmasked log data?",
      "a": "`logs:Unmask`.",
      "topic": "d5-mask-logs-sns"
    },
    {
      "q": "What does `DataDirection` mean in an SNS data protection policy?",
      "a": "Inbound = messages being published; Outbound = messages being delivered to subscribers.",
      "topic": "d5-mask-logs-sns"
    },
    {
      "q": "Two revocation options in Private CA?",
      "a": "CRL (in S3) and OCSP (managed responder).",
      "topic": "d5-private-ca"
    },
    {
      "q": "Why use partitioned CRLs?",
      "a": "They cap CRL size when a CA issues and revokes very large numbers of certificates.",
      "topic": "d5-private-ca"
    },
    {
      "q": "Condition key to limit Object Lock retention length?",
      "a": "`s3:object-lock-remaining-retention-days`.",
      "topic": "d4-s3-lock"
    },
    {
      "q": "Which S3 Inventory fields show lock status?",
      "a": "`ObjectLockMode`, `ObjectLockRetainUntilDate`, `ObjectLockLegalHoldStatus`.",
      "topic": "d4-s3-lock"
    },
    {
      "q": "Lambda calls GetSecretValue on every invocation: fix?",
      "a": "Use the Secrets Manager caching library or Lambda extension.",
      "topic": "d5-sec-secrets-manager"
    },
    {
      "q": "Name two reasons to choose CloudHSM over KMS.",
      "a": "PKCS#11/JCE/CNG integration (for example Oracle TDE) and dedicated single-tenant FIPS 140-2 Level 3 control.",
      "topic": "d5-cloudhsm"
    },
    {
      "q": "Stop data copying to buckets in other accounts through a gateway endpoint?",
      "a": "Endpoint policy with `s3:ResourceAccount` (or `aws:PrincipalOrgID`) limits it to your buckets.",
      "topic": "d3-endpoint-policies"
    }
  ] });
  SCS.extendDomain({ id: "d6", flashcards: [
    {
      "q": "Enforce IMDSv2 and an AMI allow-list org-wide?",
      "a": "Declarative policy for EC2 (instance metadata defaults, allowed images).",
      "topic": "d6-policy-types"
    },
    {
      "q": "Stop AWS AI services using your content for improvement?",
      "a": "AI services opt-out policy.",
      "topic": "d6-policy-types"
    },
    {
      "q": "Account moves from Development OU to Production OU: which SCPs apply?",
      "a": "Only the new OU's (and its parents').",
      "topic": "d6-scp"
    },
    {
      "q": "Default OUs created by Control Tower?",
      "a": "Security (Log Archive, Audit) and optionally Sandbox.",
      "topic": "d6-control-tower"
    },
    {
      "q": "Enforce a cost-centre tag on everything launched from Service Catalog?",
      "a": "TagOptions on the portfolio/product.",
      "topic": "d6-service-catalog"
    },
    {
      "q": "Permission end users need to launch a product?",
      "a": "`servicecatalog:ProvisionProduct` (the launch role does the creating).",
      "topic": "d6-service-catalog"
    },
    {
      "q": "Config feature to query current resource inventory with SQL?",
      "a": "Advanced queries.",
      "topic": "d6-config"
    },
    {
      "q": "`UpdateReplacePolicy` vs `DeletionPolicy`?",
      "a": "UpdateReplacePolicy: old resource when an update replaces it. DeletionPolicy: when the stack is deleted.",
      "topic": "d6-cfn-data-safety"
    },
    {
      "q": "What input formats can CloudFormation Guard check?",
      "a": "CloudFormation templates, Terraform plan JSON, Kubernetes YAML.",
      "topic": "d6-iac-guardrails"
    },
    {
      "q": "Where do you accept a HIPAA BAA?",
      "a": "AWS Artifact, Agreements.",
      "topic": "d6-audit-manager"
    },
    {
      "q": "Two kinds of Well-Architected lenses?",
      "a": "AWS-provided lenses and custom lenses.",
      "topic": "d6-well-architected"
    }
  ] });
})();
