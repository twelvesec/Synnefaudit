# Checks reference

Synnefaudit runs 298 checks in 41 categories. Every audit runs all of them.

This page lists each check with its ID, title and severity. The ID is the name used in the JSON files and
in the **Check ID** column of the HTML report. The description, risk and recommendation of a check are
shown in the report; they come from the file `<Check ID>.metadata.json` in the `Metadata/AWS` folder.

Titles are worded in two ways. Some name the weakness ("RDS Deletion Protection Disabled"), others name
the desired state ("EBS Volumes Encrypted"). In both cases `FAIL` means that the weakness is present.

## Severity overview

| Severity | Checks |
|---|---|
| Critical | 10 |
| High | 73 |
| Medium | 110 |
| Low | 98 |
| Info | 7 |

## Categories

A category is a group of checks that run together and share one line in the console output.

| Category | Covers | Checks |
|---|---|---|
| [AccessKeys](#accesskeys) | IAM access keys, root access keys and KMS key settings | 9 |
| [ACMCertificates](#acmcertificates) | ACM certificates | 2 |
| [Athena](#athena) | Athena workgroups | 2 |
| [Backup](#backup) | AWS Backup plans and vaults | 4 |
| [ClassicELB](#classicelb) | Classic Load Balancers | 9 |
| [CloudFormation](#cloudformation) | CloudFormation stacks | 1 |
| [CloudFront](#cloudfront) | CloudFront distributions | 4 |
| [CloudTrail](#cloudtrail) | Trails, their coverage and integrity, and threat detection on recent events | 13 |
| [CloudWatch](#cloudwatch) | Alarms, log groups and metric filters | 18 |
| [CodeBuild](#codebuild) | CodeBuild projects and report groups | 9 |
| [DynamoDB](#dynamodb) | DynamoDB tables and DAX clusters | 10 |
| [EBS](#ebs) | EBS volumes and snapshots | 7 |
| [EC2](#ec2) | Instances, launch templates, AMIs and related resources | 18 |
| [EC2SecurityGroup](#ec2securitygroup) | Security group rules, and instances reachable from the internet | 36 |
| [ECR](#ecr) | ECR repositories and images | 3 |
| [EFS](#efs) | EFS file systems | 2 |
| [ElastiCache](#elasticache) | ElastiCache clusters, replication groups and serverless caches | 9 |
| [ELBv2](#elbv2) | Application and Network Load Balancers | 16 |
| [EnabledServices](#enabledservices) | Whether DRS, Macie and Security Hub are in use, and WAF logging | 4 |
| [EventBridge](#eventbridge) | Event buses, global endpoints and schema registries | 4 |
| [General](#general) | Account-level settings | 3 |
| [Glue](#glue) | Glue Data Catalog | 2 |
| [GuardDuty](#guardduty) | GuardDuty detectors, protection plans and findings | 9 |
| [IAMGovernance](#iamgovernance) | Access Analyzer, administrative and cross-account roles | 6 |
| [IAMPolicy](#iampolicy) | Customer managed and inline policies | 10 |
| [IAMUserSecurity](#iamusersecurity) | Password policy and user credentials | 11 |
| [Inspector2](#inspector2) | Amazon Inspector | 2 |
| [Kafka](#kafka) | Amazon MSK clusters and MSK Connect | 8 |
| [KMS](#kms) | KMS keys | 3 |
| [Lambda](#lambda) | Lambda functions | 1 |
| [MFA](#mfa) | MFA for the root account and for users | 7 |
| [NeptuneDB](#neptunedb) | Neptune clusters | 1 |
| [NetworkACLs](#networkacls) | Network ACLs | 5 |
| [RDSInstances](#rdsinstances) | RDS instances and snapshots | 12 |
| [Route53](#route53) | Route 53 hosted zones and records | 2 |
| [S3Buckets](#s3buckets) | S3 buckets and account-level S3 settings | 20 |
| [SecretsManager](#secretsmanager) | Secrets Manager secrets | 4 |
| [SNSTopics](#snstopics) | SNS topics and subscriptions | 3 |
| [SSM](#ssm) | Systems Manager documents and Incident Manager | 2 |
| [Support](#support) | Support plan and Trusted Advisor | 2 |
| [VPCs](#vpcs) | VPCs, subnets, endpoints and firewalls | 5 |

## AccessKeys

| Check ID | Title | Severity |
|---|---|---|
| `IAM_ACCESS_KEYS_NOT_ROTATED` | Access Keys not Rotated in the last 90 days | Info |
| `IAM_ACCESS_KEYS_NOT_ROTATED_PRIVILEGED` | Access Keys not rotated for users with access to services different than IAM or STS | Medium |
| `IAM_NO_ACCESS_KEYS_DURING_SETUP` | Access Keys set up during initial user setup | Low |
| `IAM_UNUSED_ACCESS_KEYS` | Unused access keys found | Info |
| `IAM_USERS_WITH_MULTIPLE_ACTIVE_ACCESS_KEYS` | IAM Users with Multiple Active Access Keys | Low |
| `KMS_DELETION_PROTECTION` | AWS KMS CMKs found scheduled for deletion | High |
| `KMS_KEY_ROTATION_ENABLED` | Rotation is not enabled for KMS CMKs | Medium |
| `KMS_MULTI_REGION` | AWS KMS CMKs found being multi-region | Low |
| `NO_ROOT_ACCOUNT_ACCESS_KEY` | Root Account Access Key found | Critical |

## ACMCertificates

| Check ID | Title | Severity |
|---|---|---|
| `ACM_CERTIFICATES_EXPIRING_SOON` | ACM Certificates about to expire | Medium |
| `ACM_CERTIFICATE_TRANSPARENCY_LOGGING_DISABLED` | ACM Certificates have Certificate Transparency logging disabled | Medium |

## Athena

| Check ID | Title | Severity |
|---|---|---|
| `ATHENA_WORKGROUPS_ENFORCE_CONFIGURATION_DISABLED` | Athena Workgroups with EnforceWorkGroupConfiguration disabled | Low |
| `ATHENA_WORKGROUPS_WITHOUT_ENCRYPTION` | Amazon Athena Workgroups with no Encryption | Low |

## Backup

| Check ID | Title | Severity |
|---|---|---|
| `BACKUP_VAULTS_ENCRYPTED_WITH_KMS` | Unencrypted Backup Vaults | Medium |
| `NO_BACKUP_PLAN_EXISTS` | No Backup Plans exists | Low |
| `NO_BACKUP_REPORT_PLAN_EXISTS` | No Backup Report Plan Exists | Low |
| `NO_BACKUP_VAULTS_EXIST` | No Backup Vaults exist | Low |

## ClassicELB

| Check ID | Title | Severity |
|---|---|---|
| `ELB_CLASSIC_ACCESS_LOGS_S3_ENABLED` | Classic Load Balancer access logs to S3 disabled | Medium |
| `ELB_CLASSIC_CONNECTION_DRAINING_ENABLED` | Classic Load Balancer connection draining disabled | Low |
| `ELB_CLASSIC_CROSS_ZONE_LOAD_BALANCING_ENABLED` | Classic Load Balancer cross-zone load balancing disabled | Low |
| `ELB_CLASSIC_DESYNC_MITIGATION_MODE` | Classic Load Balancer desync mitigation not in defensive or strictest mode | Medium |
| `ELB_CLASSIC_HTTPS_LISTENER_TLS_1_2` | Classic Load Balancer with non-secure listeners configured | Medium |
| `ELB_CLASSIC_LISTENERS_USE_ACM_CERTIFICATES` | Classic Load Balancer listeners not using ACM certificates | Medium |
| `ELB_CLASSIC_MULTIPLE_AZ_CONFIGURED` | Classic Load Balancer not configured across multi-AZ | High |
| `ELB_CLASSIC_NOT_INTERNET_FACING` | Publicly accessible Classic Load Balancer found | Medium |
| `ELB_CLASSIC_ONLY_HTTPS_OR_SSL_LISTENERS` | Classic Load Balancer using unencrypted HTTP listeners | High |

## CloudFormation

| Check ID | Title | Severity |
|---|---|---|
| `CLOUDFORMATION_STACKS_WITHOUT_TERMINATION_PROTECTION` | CloudFormation stacks with Termination Protection disabled | Low |

## CloudFront

| Check ID | Title | Severity |
|---|---|---|
| `CLOUDFRONT_DISTRIBUTIONS_FIELDLEVELENCRYPTION_DISABLED` | CloudFront Distributions with FieldLevelEncryption disabled | Low |
| `CLOUDFRONT_DISTRIBUTIONS_WITHOUT_WAF_WEB_ACL` | CloudFront Distributions not using a WAF web ACL | Low |
| `CLOUDFRONT_DISTRIBUTIONS_WITH_NO_GEO_RESTRICTIONS` | CloudFront distribution with no Geo Restrictions | Info |
| `CLOUDFRONT_NOT_CONFIGURED` | CloudFront is not Configured | Medium |

## CloudTrail

| Check ID | Title | Severity |
|---|---|---|
| `CLOUDTRAIL_CLOUDWATCH_INTEGRATION` | CloudTrail trails found not integrated with CloudWatch Logs | Low |
| `CLOUDTRAIL_ENABLED_IN_ALL_REGIONS` | CloudTrail not enabled in all regions | Medium |
| `CLOUDTRAIL_LOGGING_MANAGEMENT_EVENTS_ALL_REGIONS` | CloudTrail trails without logging management events enabled in all regions | Low |
| `CLOUDTRAIL_LOGS_ENCRYPTED_AT_REST_KMS` | CloudTrail logs are not encrypted at rest | Medium |
| `CLOUDTRAIL_LOG_FILE_VALIDATION_ENABLED` | CloudTrail log file not enabled for trail | Medium |
| `CLOUDTRAIL_LOG_GROUPS_WITH_SECRETS_IN_CLOUDWATCH_LOGS` | CloudTrail log groups found with secrets in CloudWatch logs | Medium |
| `CLOUDTRAIL_RECENT_ROOT_ACCOUNT_USAGE` | Root account usage found | Medium |
| `CLOUDTRAIL_THREAT_DETECTION_ENUMERATION` | Potential enumeration threats detected in CloudTrail | High |
| `CLOUDTRAIL_THREAT_DETECTION_LLM_JACKING` | Potential LLM jacking threats detected in CloudTrail | High |
| `CLOUDTRAIL_THREAT_DETECTION_PRIVILEGE_ESCALATION` | Potential privilege escalation threats detected in CloudTrail | Critical |
| `CLOUDTRAIL_WITH_NO_INSIGHT_SELECTORS` | Trail with no Insight selectors | Low |
| `S3_OBJECT_LEVEL_READ_LOGGING` | S3 buckets Object-level logging for read events is disabled | Low |
| `S3_OBJECT_LEVEL_WRITE_LOGGING` | S3 buckets Object-level logging for write events is disabled | Low |

## CloudWatch

| Check ID | Title | Severity |
|---|---|---|
| `CLOUDWATCH_ALARMS_FOR_SENSITIVE_OPERATIONS` | No CloudWatch Alarms for Sensitive operations | Low |
| `CLOUDWATCH_CROSS_ACCOUNT_SHARING` | CloudWatch Alarms with Cross-Account Sharing | Medium |
| `CLOUDWATCH_LOG_GROUPS_WITH_LOW_RETENTION_POLICY` | CloudWatch log groups with low retention policy | Medium |
| `CLOUDWATCH_LOG_GROUPS_WITH_NO_KMS_KEYS_ASSOCIATED` | Log Groups with no AWS KMS keys associated | Low |
| `LOG_METRIC_FILTER_AWS_CONFIG_CHANGES` | No Log Filter Metrics and Alarms found for AWS Config configuration changes | Medium |
| `LOG_METRIC_FILTER_CLOUDTRAIL_CHANGES` | No Log Filter Metrics and Alarms found for CloudTrail configuration changes | Medium |
| `LOG_METRIC_FILTER_CONSOLE_AUTH_FAILURES` | No Log Filter Metrics and Alarms found for AWS Management Console authentication failures | Medium |
| `LOG_METRIC_FILTER_CONSOLE_SIGNIN_NO_MFA` | No Log Filter Metrics and Alarms found for Management Console sign-in without MFA | Medium |
| `LOG_METRIC_FILTER_IAM_POLICY_CHANGES` | No Log Filter Metrics and Alarms found for IAM policy changes | Medium |
| `LOG_METRIC_FILTER_KMS_KEY_DELETION` | No Log Filter Metrics and Alarms found for removal of customer-created KMS CMKs | Medium |
| `LOG_METRIC_FILTER_NACL_CHANGES` | No Log Filter Metrics and Alarms found for changes to NACLs | Medium |
| `LOG_METRIC_FILTER_NETWORK_GATEWAY_CHANGES` | No Log Filter Metrics and Alarms found for changes to network gateways | Medium |
| `LOG_METRIC_FILTER_ORGANIZATIONS_CHANGES` | No Log Filter Metrics and Alarms found for AWS Organizations changes | Medium |
| `LOG_METRIC_FILTER_ROOT_ACCOUNT_USAGE` | No Log Filter Metrics and Alarms found for usage of root account | Medium |
| `LOG_METRIC_FILTER_S3_BUCKET_POLICY_CHANGES` | No Log Filter Metrics and Alarms found for S3 bucket policy changes | Medium |
| `LOG_METRIC_FILTER_SECURITY_GROUP_CHANGES` | No Log Filter Metrics and Alarms found for security group changes | Medium |
| `LOG_METRIC_FILTER_UNAUTHORIZED_API_CALLS` | No Log Filter Metrics and Alarms found for unauthorized API calls | Medium |
| `LOG_METRIC_FILTER_VPC_CHANGES` | No Log Filter Metrics and Alarms found for VPC changes | Medium |

## CodeBuild

| Check ID | Title | Severity |
|---|---|---|
| `CODEBUILD_GITHUB_ALLOWED_ORGS` | CodeBuild project connects to unapproved GitHub organizations | Medium |
| `CODEBUILD_NO_SECRETS_IN_PLAINTEXT_ENV_VARS` | CodeBuild project contains plaintext environment variables | High |
| `CODEBUILD_PROJECTS_NOT_INVOKED_90_DAYS` | Codebuild Projects not invoked in the last 90 days | Low |
| `CODEBUILD_PROJECTS_NOT_PUBLIC` | CodeBuild project with public visibility | High |
| `CODEBUILD_PROJECT_LOGGING_ENABLED` | CodeBuild project without logging enabled | Medium |
| `CODEBUILD_PROJECT_USES_CONTROLLED_BUILDSPEC` | CodeBuild project uses inline buildspec | Low |
| `CODEBUILD_REPORT_GROUP_EXPORTS_ENCRYPTED` | CodeBuild report unencrypted group export to S3 | Medium |
| `CODEBUILD_S3_LOGS_ENCRYPTED` | CodeBuild project without for S3 log encryption | Medium |
| `CODEBUILD_SOURCE_REPO_URL_NO_CREDENTIALS` | CodeBuild source repository URL contains sensitive credentials | Critical |

## DynamoDB

| Check ID | Title | Severity |
|---|---|---|
| `DAX_CLUSTERS_MULTI_AZ` | DynamoDB DAX Clusters without Multi-AZ | Low |
| `DAX_ENCRYPTION_AT_REST_ENABLED` | DynamoDB DAX Clusters without encryption at rest | Medium |
| `DAX_ENCRYPTION_IN_TRANSIT_ENABLED` | DynamoDB DAX Clusters without encryption in transit | Medium |
| `DYNAMODB_ENCRYPTION_WITH_CMK` | DynamoDB table without CMK KMS encryption at rest | Low |
| `DYNAMODB_POINT_IN_TIME_RECOVERY_DISABLED` | DynamoDB table with point-in-time recovery disabled | Medium |
| `DYNAMODB_TABLE_AUTO_SCALING_ENABLED` | DynamoDB tables without autoscaling | Low |
| `DYNAMODB_TABLE_CROSS_ACCOUNT_ACCESS` | DynamoDB tables with cross account access | Low |
| `DYNAMODB_TABLE_DEFAULT_ENCRYPTION_ENABLED` | DynamoDB table with Default Encryption enabled | Low |
| `DYNAMODB_TABLE_DELETION_PROTECTION_ENABLED` | DynamoDB tables without deletion protection | Low |
| `DYNAMODB_TABLE_IN_BACKUP_PLAN` | DynamoDB tables without backup plans | Low |

## EBS

| Check ID | Title | Severity |
|---|---|---|
| `EBS_DEFAULT_ENCRYPTION_NOT_ACTIVATED` | EBS Default Encryption is not Activated | Low |
| `EBS_SNAPSHOTS_ENCRYPTED` | EBS snapshots without encryption | Medium |
| `EBS_SNAPSHOTS_NOT_PUBLIC` | EBS Snapshots found set as Public | Critical |
| `EBS_SNAPSHOT_PUBLIC_ACCESS_DISABLED` | EBS snapshots with Public Access enabled | Medium |
| `EBS_VOLUMES_ENCRYPTED` | Unencrypted EBS volumes found | High |
| `EBS_VOLUMES_PROTECTED_BY_BACKUP_PLAN` | EBS volume is not protected by an AWS Backup plan | Medium |
| `NO_SNAPSHOTS_FOR_EBS_VOLUMES` | No Snapshots for EBS volumes | Low |

## EC2

| Check ID | Title | Severity |
|---|---|---|
| `ACCOUNT_LEVEL_IMDSV2` | IMDSv2 is not required for EC2 instances at account level | Medium |
| `EC2_IMDSV2_CONFIGURATION` | EC2 Instance Metadata Service Version 2 (IMDSv2) is disabled | Medium |
| `EC2_INSTANCES_NOT_MANAGED_BY_SYSTEM_MANAGER` | EC2 instances not managed by Systems Manager | Low |
| `EC2_INSTANCES_OLDER_THAN_180_DAYS` | EC2 Instance older than 180 days | Low |
| `EC2_INSTANCES_WITHOUT_TAGS` | EC2 instances without tags | Low |
| `EC2_INSTANCES_WITH_DETAILED_MONITORING_DISABLED` | EC2 instances with Detailed Monitoring Disabled | Low |
| `EC2_INSTANCES_WITH_MULTIPLE_ENIS` | EC2 instances found using multiple ENIs | Low |
| `EC2_INSTANCES_WTH_PUBLIC_IPS` | EC2 instances with Public IPs | Medium |
| `EC2_PARAVIRTUAL_VIRTUALIZATION_USED` | EC2 Paravirtual Virtualization type in use | Medium |
| `EC2_SSM_PATCH_COMPLIANCE` | EC2 instances non-compliant with Systems Manager patching requirements | Low |
| `EC2_USE_VPC_ENDPOINTS` | EC2 instances without configured VPC endpoints | Medium |
| `EC2_WITH_PUBLIC_AMIS` | Public EC2 AMIs found | High |
| `LAUNCH_TEMPLATES_IMDSV2_REQUIRED` | EC2 Launch Template without IMDSv2 enabled and required | Low |
| `LAUNCH_TEMPLATES_NETWORK_INTERFACES_PUBLIC_IPS` | EC2 Launch Templates assign public IPs to network interfaces | High |
| `PUBLIC_INSTANCES_WITH_IAM_PROFILES_ATTACHED` | Public EC2 Instances with Instance Profiles attached | Medium |
| `TRANSIT_GATEWAYS_AUTO_ACCEPT_VPC_ATTACH` | EC2 Transit Gateways auto-accepting VPC attachments | High |
| `UNUSED_ELASTIC_IPS_EXIST` | Elastic IPs without associated instance | Low |
| `UNUSED_NETWORK_INTERFACES_EXIST` | Unused network interfaces exist | Low |

## EC2SecurityGroup

| Check ID | Title | Severity |
|---|---|---|
| `EC2_CASSANDRA_PORTS_PUBLIC` | EC2 instances with open ingress Cassandra ports to the internet | High |
| `EC2_CIFS_PORTS_PUBLIC` | EC2 instances with open ingress CIFS ports to the internet | High |
| `EC2_ELASTICSEARCH_KIBANA_PORTS_PUBLIC` | EC2 instances with open ingress Elasticsearch and Kibana ports to the internet | High |
| `EC2_FTP_PORTS_PUBLIC` | EC2 instances with open ingress FTP ports to the internet | High |
| `EC2_KAFKA_PORT_PUBLIC` | EC2 instances with open ingress Kafka port to the internet | High |
| `EC2_KERBEROS_PORTS_PUBLIC` | EC2 instances with open ingress Kerberos ports to the internet | High |
| `EC2_LDAP_PORTS_PUBLIC` | EC2 instances with open ingress LDAP ports to the internet | High |
| `EC2_MEMCACHED_PORT_PUBLIC` | EC2 instances with open ingress Memcached ports to the internet | High |
| `EC2_MONGODB_PORTS_PUBLIC` | EC2 instances with open ingress MongoDB ports to the internet | High |
| `EC2_MYSQL_PORT_PUBLIC` | EC2 instances with open ingress MySQL port to the internet | High |
| `EC2_ORACLE_PORTS_PUBLIC` | EC2 instances with open ingress Oracle ports to the internet | High |
| `EC2_POSTGRESQL_PORT_PUBLIC` | EC2 instances with open ingress PostgreSQL port to the internet | High |
| `EC2_RDP_PORT_PUBLIC` | EC2 instances with open ingress RDP port to the internet | High |
| `EC2_REDIS_PORT_PUBLIC` | EC2 instances with open ingress Redis port to the internet | High |
| `EC2_SECURITY_GROUP_NON_RFC1918_INGRESS` | Security Group allow ingress traffic from non-RFC1918 address | Medium |
| `EC2_SSH_PORT_PUBLIC` | EC2 instances with open ingress SSH port to the internet | High |
| `EC2_TELNET_PORT_PUBLIC` | EC2 instances with open ingress Telnet port to the internet | High |
| `EC2_WINDOWS_SQL_SERVER_PORTS_PUBLIC` | EC2 instances with open ingress Windows SQL Server ports to the internet | High |
| `SECURITY_GROUPS_NOT_USED` | Security Groups Not being Used | Info |
| `SECURITY_GROUP_ALL_PORTS_PUBLIC` | Security Groups with all ports open to the internet | High |
| `SECURITY_GROUP_ANY_PORT_PUBLIC` | Security Groups with ports open to the internet | High |
| `SECURITY_GROUP_CASSANDRA_PORTS_PUBLIC` | Security Groups with Cassandra ports (7199, 9160, 8888) open to the internet | High |
| `SECURITY_GROUP_ELASTICSEARCH_PORTS_PUBLIC` | Security Groups with Elasticsearch/Kibana ports (9200, 9300, 5601) open to the internet | High |
| `SECURITY_GROUP_FTP_PORTS_PUBLIC` | Security Groups with FTP ports (20,21) open to the internet | High |
| `SECURITY_GROUP_HIGH_RISK_PORTS_PUBLIC` | Security Groups with High Risk ports (1-1024) open to the internet | High |
| `SECURITY_GROUP_KAFKA_PORT_PUBLIC` | Security Groups with Kafka port (9092) open to the internet | High |
| `SECURITY_GROUP_MEMCACHED_PORT_PUBLIC` | Security Groups with all Memcached port (11211) open to the internet | High |
| `SECURITY_GROUP_MONGODB_PORTS_PUBLIC` | Security Groups with MongoDB ports (27017, 27018) open to the internet | High |
| `SECURITY_GROUP_MYSQL_PORT_PUBLIC` | Security Groups with MySQL port (3306) open to the internet | High |
| `SECURITY_GROUP_ORACLE_PORTS_PUBLIC` | Security Groups with Oracle ports (1521, 2483) open to the internet | High |
| `SECURITY_GROUP_POSTGRES_PORT_PUBLIC` | Security Groups with Postgres port (5432) open to the internet | High |
| `SECURITY_GROUP_RDP_PORT_PUBLIC` | Security Groups with Microsoft RDP port (3389) open to the internet | High |
| `SECURITY_GROUP_REDIS_PORT_PUBLIC` | Security Groups with Redis port (6379) open to the internet | High |
| `SECURITY_GROUP_SQLSERVER_PORTS_PUBLIC` | Security Groups with SQL Server ports (1433, 1434) open to the internet | High |
| `SECURITY_GROUP_SSH_PORT_PUBLIC` | Security Groups with SSH port (22) open to the internet | High |
| `SECURITY_GROUP_TELNET_PORT_PUBLIC` | Security Groups with Telnet port (23) open to the internet | High |

## ECR

| Check ID | Title | Severity |
|---|---|---|
| `ECR_LATEST_IMAGE_WITH_FINDINGS` | ECR repositories with latest imageTag with findings found | High |
| `ECR_REGISTRY_WITHOUT_LIFECYCLE_POLICY` | ECR registries with no lifecycle policy configured | Low |
| `ECR_REGISTRY_WITHOUT_SCAN_ON_PUSH` | [DEPRECATED] ECR registry with Basic Scanning without scan on push enabled | Medium |

## EFS

| Check ID | Title | Severity |
|---|---|---|
| `EFS_FILE_SYSTEMS_WITH_BACKUP_DISABLED` | EFS file systems with Backup disabled | Low |
| `EFS_WITHOUT_POLICY` | EFS file systems with no Policy | High |

## ElastiCache

| Check ID | Title | Severity |
|---|---|---|
| `ELASTICACHE_CLUSTER_NOT_IN_PUBLIC_SUBNETS` | ElastiCache Cluster in Public Subnet | Medium |
| `ELASTICACHE_REDIS_AT_REST_ENCRYPTION_ENABLED` | ElastiCache Redis cache cluster without encryption at rest | Medium |
| `ELASTICACHE_REDIS_AUTH_ENABLED_LEGACY` | ElastiCache Replication Group has auth with Legacy Engine | Medium |
| `ELASTICACHE_REDIS_AUTOMATED_SNAPSHOTS` | ElastiCache Clusters without automated backup | High |
| `ELASTICACHE_REDIS_AUTOMATIC_FAILOVER_ENABLED` | ElastiCache replication groups without auto-failover | Medium |
| `ELASTICACHE_REDIS_AUTO_MINOR_VERSION_UPGRADES_ENABLED` | ElastiCache Cluster without auto-upgrade for minor versions | Medium |
| `ELASTICACHE_REDIS_IN_TRANSIT_ENCRYPTION_ENABLED` | ElastiCache Redis cache cluster without encryption in transit | Medium |
| `ELASTICACHE_REDIS_MULTI_AZ_ENABLED` | ElastiCache Replication Groups without Multi-AZ | Medium |
| `ELASTICACHE_SERVERLESS_NOT_IN_PUBLIC_SUBNETS` | ElastiCache Serverless with Public Subnets | Medium |

## ELBv2

| Check ID | Title | Severity |
|---|---|---|
| `ELBV2_ACCESS_LOGS_S3_ENABLED` | ELBv2 without access logs to S3 | Low |
| `ELBV2_ALBS_ACCESS_LOGGING_DISABLED` | ELBv2 ALBs with Access Logging disabled | Low |
| `ELBV2_ALBS_DEFENSIVE_MITIGATION_NOT_DROPPING_HEADERS` | ELBv2 ALB with mitigation mode defensive and not dropping invalid header fields | Info |
| `ELBV2_CROSS_ZONE_LOAD_BALANCING_ENABLED` | ELBv2 cross-zone load balancing disabled | Low |
| `ELBV2_DELETION_PROTECTION_DISABLED` | ELBv2 with Deletion Protection disabled | Low |
| `ELBV2_FIPS_TLS_SECURITY_POLICY` | ELBv2 HTTPS/TLS listeners not using a FIPS SSL policy | Medium |
| `ELBV2_LISTENER_WITHOUT_SSL` | ELBv2 Listener without SSL found | Low |
| `ELBV2_MULTIPLE_AZ_CONFIGURED` | ELBv2 not configured across multiple Availability Zones | High |
| `ELBV2_NLB_TLS_TERMINATION_ENABLED` | Network Load Balancer TLS termination disabled | Medium |
| `ELBV2_ONLY_HTTPS_OR_SSL_LISTENERS` | ELBv2 with non-secure listeners configured | Medium |
| `ELBV2_POST_QUANTUM_TLS_SECURITY_POLICY` | ELBv2 HTTPS/TLS listeners not using a Post-Quantum TLS policies | Low |
| `ELBV2_SECURE_SSL_POLICIES` | ELBv2 without TLS minimum 1.2 or higher security policies | Medium |
| `ELBV2_WITHOUT_LISTENERS` | ELBv2 without listeners configured | Low |
| `ELBV2_WITHOUT_WAF_ACL_ATTACHED` | ELBv2 with no WAF ACL attached | Low |
| `PUBLICLY_ACCESSIBLE_LOAD_BALANCERS_V2` | Publicly Accessible Load Balancers v2 found | Medium |
| `UNUSED_ELASTIC_LOAD_BALANCERS_V2_EXIST` | Unused ELBv2 without healthy targets found | Low |

## EnabledServices

| Check ID | Title | Severity |
|---|---|---|
| `DRS_NOT_ENABLED` | DRS not Enabled | Medium |
| `MACIE_NOT_ENABLED` | Macie is not enabled | Low |
| `SECURITY_HUB_NOT_ENABLED` | Security Hub is not enabled | Low |
| `WAFV2_WEB_ACL_LOGGING_ENABLED` | AWS WAFv2 WebACL logging not enabled | Medium |

## EventBridge

| Check ID | Title | Severity |
|---|---|---|
| `EVENTBRIDGE_BUS_CROSS_ACCOUNT_ACCESS` | EventBridge event allows cross-account access | Medium |
| `EVENTBRIDGE_BUS_PUBLIC_ACCESS` | EventBridge event bus policy permits public access | High |
| `EVENTBRIDGE_GLOBAL_ENDPOINT_REPLICATION_ENABLED` | EventBridge global endpoint without replication enabled | Medium |
| `EVENTBRIDGE_SCHEMA_REGISTRY_CROSS_ACCOUNT_ACCESS` | EventBridge schema registry allows cross-account access | Medium |

## General

| Check ID | Title | Severity |
|---|---|---|
| `ACCOUNT_IS_NOT_PART_OF_ORGANIZATIONS` | Account is not part of AWS Organization | Low |
| `NO_ALTERNATE_CONTACTS_FOUND` | No Alternate Contacts Found | Low |
| `RESOURCE_EXPLORER_NO_INDEXES_FOUND` | No Resource Explorer Indexes found | Low |

## Glue

| Check ID | Title | Severity |
|---|---|---|
| `GLUE_DATA_CATALOG_UNENCRYPTED_PASSWORDS` | Glue Data catalogue with connection password not encrypted | Low |
| `GLUE_METADATA_NOT_ENCRYPTED` | Glue Data Catalog's Metadata not Encrypted | Low |

## GuardDuty

| Check ID | Title | Severity |
|---|---|---|
| `GUARDDUTY_DETECTOR_NOT_CENTRALLY_MANAGED` | GuardDuty detector is not centrally managed | Low |
| `GUARDDUTY_EC2_MALWARE_PROTECTION_ENABLED` | GuardDuty Detector without EC2 Malware Protection | High |
| `GUARDDUTY_EKS_AUDIT_LOGS_ENABLED` | GuardDuty EKS Audit Log Monitoring disabled | Medium |
| `GUARDDUTY_EKS_RUNTIME_MONITORING_ENABLED` | GuardDuty EKS Runtime Monitoring disabled | Medium |
| `GUARDDUTY_LAMBDA_PROTECTION_ENABLED` | GuardDuty Lambda Protection disabled | Medium |
| `GUARDDUTY_NOT_ENABLED` | GuardDuty is not enabled | Medium |
| `GUARDDUTY_NO_HIGH_SEVERITY_FINDINGS` | GuardDuty Detector with High severity findings | High |
| `GUARDDUTY_RDS_PROTECTION_ENABLED` | GuardDuty RDS Protection disabled | Medium |
| `GUARDDUTY_S3_PROTECTION_ENABLED` | GuardDuty S3 Protection disabled | Medium |

## IAMGovernance

| Check ID | Title | Severity |
|---|---|---|
| `IAM_ACCESS_ANALYZER_DISABLED` | IAM Access Analyzer Disabled | Low |
| `IAM_ACCESS_ANALYZER_WITH_FINDINGS` | IAM Access Analyzer with Findings | Low |
| `IAM_CROSS_ACCOUNT_READ_ONLY_ROLES` | IAM Role gives cross account read-only access | High |
| `IAM_ROLES_WITH_ADMINISTRATORACCESS_POLICY_ATTACHED` | IAM Roles with AdministratorAccess policy attached | Medium |
| `SECURITY_AUDIT_ROLE_NOT_FOUND` | Security Audit role not found | Low |
| `SUPPORT_ROLE_NOT_FOUND` | No support role has been found. | Low |

## IAMPolicy

| Check ID | Title | Severity |
|---|---|---|
| `IAM_CUSTOMER_MANAGED_POLICY_ADMIN_ACCESS` | IAM Policies provide full Admin Privileges | High |
| `IAM_CUSTOMER_MANAGED_POLICY_CLOUDTRAIL_FULL_ACCESS` | IAM Policies provide full CloudTrail access | Medium |
| `IAM_CUSTOMER_MANAGED_POLICY_KMS_FULL_ACCESS` | IAM Policies provide full KMS access | Medium |
| `IAM_CUSTOMER_MANAGED_POLICY_PERMISSIVE_ROLE_ASSUMPTION` | IAM Policies grant permissive role assumption | Medium |
| `IAM_INLINE_POLICY_ADMIN_ACCESS` | Inline Policies allow full admin access | High |
| `IAM_INLINE_POLICY_ALLOWS_PRIVILEGE_ESCALATION` | Inline Policies allow Privilege Escalation | High |
| `IAM_INLINE_POLICY_CLOUDTRAIL_FULL_ACCESS` | Inline Policies allow full access to CloudTrail | Low |
| `IAM_INLINE_POLICY_KMS_FULL_ACCESS` | Inline Policies allow full access to KMS | Low |
| `IAM_OVERLY_PERMISSIVE_MANAGED_POLICIES` | Overly Permissive Managed Policies | Medium |
| `IAM_POLICY_ALLOWS_PRIVILEGE_ESCALATION` | IAM Policy Allows Privilege Escalation | High |

## IAMUserSecurity

| Check ID | Title | Severity |
|---|---|---|
| `IAM_PASSWORD_POLICY_MAX_AGE` | Passwords expiration not set to 90 days or less | Medium |
| `IAM_PASSWORD_POLICY_MINIMUM_LENGTH` | Password Policy does not require a minimum length 14 characters | Medium |
| `IAM_PASSWORD_POLICY_NOT_SET` | IAM Password Policy is not set | High |
| `IAM_PASSWORD_POLICY_REQUIRE_LOWERCASE` | Password Policy does not require lowercase | Medium |
| `IAM_PASSWORD_POLICY_REQUIRE_NUMBER` | Password Policy does not require numbers | Medium |
| `IAM_PASSWORD_POLICY_REQUIRE_SYMBOL` | Password Policy does not require symbols | Medium |
| `IAM_PASSWORD_POLICY_REQUIRE_UPPERCASE` | Password Policy does not require uppercase characters | Medium |
| `IAM_SHORT_PASSWORD_POLICY_REUSE` | Short IAM Password Policy Reuse | Low |
| `IAM_USERS_WITH_ATTACHED_POLICIES` | Users with Policies attached to them found | Low |
| `IAM_USERS_WITH_LONG_TERM_CREDENTIALS` | Users having long-term credentials | Low |
| `UNUSED_CONSOLE_ACCESS_ENABLED` | Users with unused console access found | Low |

## Inspector2

| Check ID | Title | Severity |
|---|---|---|
| `INSPECTOR2_FINDINGS_FOUND` | Inspector2 with findings found | Medium |
| `INSPECTOR2_NOT_ENABLED` | Inspector2 not enabled | Medium |

## Kafka

| Check ID | Title | Severity |
|---|---|---|
| `KAFKA_BROKERS_WITHOUT_ENHANCED_MONITORING` | MSK (Kafka) Brokers with enhanced monitoring disabled | Low |
| `KAFKA_CLUSTERS_EXPOSED_TO_PUBLIC` | Publicly Accessible Kafka Clusters | High |
| `KAFKA_CLUSTERS_UNRESTRICTED_ACCESS` | Kafka Clusters allow Unauthenticated Access | Critical |
| `KAFKA_CLUSTERS_USING_OUTDATED_VERSION` | MSK (Kafka) Clusters using outdated version | Low |
| `KAFKA_CLUSTERS_WITHOUT_CMK_ENCRYPTION_AT_REST` | Kafka Clusters without CMK KMS | Medium |
| `KAFKA_CLUSTERS_WITHOUT_IN_TRANSIT_ENCRYPTION` | Kafka Clusters without encryption in transit. | High |
| `KAFKA_CLUSTERS_WITHOUT_MTLS` | MSK (Kafka) clusters with mutual TLS Authentication disabled | Low |
| `MSK_CONNECT_WITHOUT_ENCRYPTION_IN_TRANSIT` | MSK Connect Cluster without Encryption in transit | Medium |

## KMS

| Check ID | Title | Severity |
|---|---|---|
| `KMS_KEYS_NOT_ROTATED` | KMS Keys not rotated | Low |
| `KMS_UNUSED_CMK_KEYS` | Unused CMK KMS keys found | Low |
| `PUBLICLY_EXPOSED_KMS_KEYS` | Publicly exposed KMS keys | Medium |

## Lambda

| Check ID | Title | Severity |
|---|---|---|
| `LAMBDA_FUNCTIONS_WITH_POTENTIAL_SECRETS` | Secrets found in Lambda function config | Critical |

## MFA

| Check ID | Title | Severity |
|---|---|---|
| `ADMIN_GROUP_USERS_WITHOUT_MFA` | Users in groups with AdministratorAccess found without MFA | High |
| `CONSOLE_USERS_WITHOUT_MFA` | Users with console access found without MFA enabled | High |
| `ROOT_ACCOUNT_WITHOUT_HARDWARE_MFA` | Root Account without Hardware MFA | Medium |
| `ROOT_ACCOUNT_WITHOUT_MFA` | MFA has not been enabled for root | Critical |
| `ROOT_ACCOUNT_WITH_VIRTUAL_MFA` | Root Account with Virtual MFA | Medium |
| `USERS_WITHOUT_HARDWARE_MFA` | Users without Hardware MFA | Low |
| `USERS_WITH_NO_MFA` | Users with no MFA | Medium |

## NeptuneDB

| Check ID | Title | Severity |
|---|---|---|
| `NEPTUNE_STORAGE_ENCRYPTION_ENABLED` | Neptune Cluster storage without encryption at rest | Medium |

## NetworkACLs

| Check ID | Title | Severity |
|---|---|---|
| `NETWORK_ACL_WITH_ALL_PORTS_OPEN_TO_INTERNET` | Network ACL with every port open to the Internet | High |
| `NETWORK_ACL_WITH_RDP_OPEN_TO_INTERNET` | Network ACLs allow access to Microsoft RDP port (3389) from the internet | Medium |
| `NETWORK_ACL_WITH_SOME_PORTS_OPEN_TO_INTERNET` | Network ACL Allow Ingress from the Internet | Medium |
| `NETWORK_ACL_WITH_SSH_OPEN_TO_INTERNET` | Network ACLs allow access to SSH port (22) from the internet | Medium |
| `UNUSED_NETWORK_ACLS_EXIST` | Unused Network ACLs found | Low |

## RDSInstances

| Check ID | Title | Severity |
|---|---|---|
| `RDS_AUTOMATED_BACKUPS_DISABLED` | RDS instances with automated Backups disabled | Low |
| `RDS_CLIENT_CONNECTION_ENCRYPTION` | RDS Instances client connections not encrypted | High |
| `RDS_CLOUDWATCH_LOGS_INTEGRATION` | RDS instances not integrated with CloudWatch Logs | Low |
| `RDS_CLUSTER_SNAPSHOTS_ENCRYPTION` | RDS Cluster Snapshots not encrypted | Medium |
| `RDS_DELETION_PROTECTION_DISABLED` | RDS instances with deletion protection disabled | Low |
| `RDS_DEPRECATED_ENGINE_VERSIONS` | Deprecated Engine Version used by RDS instances | Medium |
| `RDS_ENHANCED_MONITORING_DISABLED` | RDS instances with enhanced monitoring disabled | Low |
| `RDS_EVENT_SUBSCRIPTIONS_MISSING_CATEGORIES` | Amazon RDS event notifications not subscribed | Low |
| `RDS_IAM_AUTHENTICATION_DISABLED` | RDS instances with IAM authentication disabled | Low |
| `RDS_INSTANCES_USING_DEFAULT_MASTER_USERNAME` | RDS instances using default master username | Info |
| `RDS_MULTI_AZ_DISABLED` | RDS instances with Multi-AZ disabled | Low |
| `RDS_SNAPSHOTS_ENCRYPTION` | RDS Snapshots not encrypted | Medium |

## Route53

| Check ID | Title | Severity |
|---|---|---|
| `ROUTE53_PUBLIC_HOSTED_ZONES_QUERY_LOGGING_DISABLED` | Route53 Public Hosted Zones with query logging disabled | Low |
| `ROUTE53_RECORDS_WITH_DANGLING_IPS` | Route53 Records containing dangling IPs | High |

## S3Buckets

| Check ID | Title | Severity |
|---|---|---|
| `BLOCK_PUBLIC_ACCESS_S3_DISABLED` | Block Public Access for S3 not Enabled | Low |
| `S3_ACCOUNT_LEVEL_PUBLIC_ACCESS_BLOCK` | Account Level Public Access Block not enabled | High |
| `S3_BUCKETS_CROSS_REGION_REPLICATION_ENABLED` | Ensure S3 Buckets Have Cross-Region Replication Enabled | Low |
| `S3_BUCKETS_ENCRYPTED_WITHOUT_SSE_KMS` | S3 Buckets encrypted without SSE-KMS | Medium |
| `S3_BUCKETS_EVENT_NOTIFICATIONS_ENABLED` | Ensure S3 Buckets Have Event Notifications Enabled | Low |
| `S3_BUCKETS_LIFECYCLE_CONFIGURATION_ENABLED` | Ensure S3 Buckets Have Lifecycle Configuration Enabled | Low |
| `S3_BUCKETS_LISTABLE_BY_PUBLIC` | S3 buckets listable by the public | Critical |
| `S3_BUCKETS_MFA_DELETE_DISABLED` | S3 Buckets with MFA Delete Disabled | Medium |
| `S3_BUCKETS_OPEN_TO_PUBLIC` | S3 buckets open to the public | Critical |
| `S3_BUCKETS_POLICY_ALLOWS_WRITE_ACCESS` | Ensure S3 Bucket Policy Does Not Allow Public or Anonymous Write Access | High |
| `S3_BUCKETS_POLICY_RESTRICT_EXTERNAL_ACCOUNTS` | S3 Bucket Policy Grants Access to External Accounts | High |
| `S3_BUCKETS_VULNERABLE_TO_SHADOW_RESOURCE_HIJACKING` | Ensure S3 Buckets Do Not Use Predictable AWS Service Default Naming Patterns | High |
| `S3_BUCKETS_WITH_ACL_ENABLED` | S3 Buckets with ACL enabled | Low |
| `S3_BUCKETS_WITH_BUCKET_VERSIONING_DISABLED` | S3 Buckets with Bucket Versioning disabled | Low |
| `S3_BUCKETS_WITH_DEFAULT_ENCRYPTION_DISABLED` | S3 Buckets with Default Encryption disabled | Medium |
| `S3_BUCKETS_WITH_NO_SECURE_TRANSPORT_POLICY_SET` | S3 Buckets with no Secure Transport policy set | Medium |
| `S3_BUCKETS_WITH_OBJECT_LOCK_DISABLED` | S3 Buckets with Object Lock disabled | Low |
| `S3_BUCKETS_WITH_SERVER_ACCESS_LOGGING_DISABLED` | S3 Buckets with Server Access Logging disabled | Low |
| `S3_BUCKETS_WITH_WRITE_ACCESS_ALLOWED` | S3 Buckets with Write Access allowed | High |
| `S3_BUCKETS_WRITABLE_BY_PUBLIC` | S3 buckets writable by the public | Critical |

## SecretsManager

| Check ID | Title | Severity |
|---|---|---|
| `SECRETS_MANAGER_SECRETS_NOT_ROTATED_PERIODICALLY` | Secrets Manager secret not rotated periodically | Medium |
| `SECRETS_MANAGER_SECRETS_PUBLICLY_ACCESSIBLE` | Secrets Manager secret is publicly accessible | High |
| `SECRETS_MANAGER_SECRETS_ROTATION_DISABLED` | Secret Manager secrets with rotation disabled | Medium |
| `SECRETS_MANAGER_SECRETS_UNUSED` | Unused Secrets Manager secret found | Low |

## SNSTopics

| Check ID | Title | Severity |
|---|---|---|
| `SNS_ENCRYPTION_WITHOUT_AWS_KMS` | SNS Topics Encrypted without AWS KMS | High |
| `SNS_HTTP_SUBSCRIPTIONS` | SNS Subscriptions using HTTP endpoints | Medium |
| `SNS_PUBLIC_TOPIC_POLICY` | SNS Topics with public policy found | Medium |

## SSM

| Check ID | Title | Severity |
|---|---|---|
| `PUBLIC_SSM_DOCUMENTS` | Public SSM Documents found | High |
| `SSM_INCIDENTS_WITHOUT_RESPONSE_PLANS` | SSM incidents found without response plans. | Medium |

## Support

| Check ID | Title | Severity |
|---|---|---|
| `TRUSTED_ADVISOR_WARNINGS` | Trusted Advisor checks in warning state | Info |
| `WEB_SERVICES_PREMIUM_SUPPORT_PLAN_NOT_SUBSCRIBED` | Amazon Web Services Premium Support Plan is not subscribed | Low |

## VPCs

| Check ID | Title | Severity |
|---|---|---|
| `VPCS_WITH_ONLY_PUBLIC_SUBNETS` | VPCs with only Public subnets found | Low |
| `VPC_ENDPOINTS_ALLOW_FULL_ACCESS` | VPC Endpoints Allow Full Access | Low |
| `VPC_FIREWALL_DISABLED` | VPCs without Network Firewall enabled | Medium |
| `VPC_FLOW_LOGGING_DISABLED` | VPCs with Flow Logging disabled | Low |
| `VPC_SUBNETS_PUBLIC_IP_ON_LAUNCH` | VPC Subnets Assign Public IPs by default | Low |
