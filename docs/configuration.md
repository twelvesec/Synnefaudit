# Configuration

Values that checks compare against, such as port numbers, thresholds and keyword lists, live in
`config.yaml`. Editing the file changes what the checks flag without changing any code.

## Where the file is read from

| How you run the tool | File used |
|---|---|
| Packaged build | `config.yaml` at the top level of the extracted folder |
| From source or with `java -jar` | `config.yaml` in the current working directory, if there is one; otherwise the copy built into the jar |

Edits apply on the next run. If the packaged build cannot find its `config.yaml`, it prints a warning and
uses the built-in copy. If the file cannot be parsed, a warning is printed and the checks that need a
setting end with `FAIL_EXCEPTION`. Keep a copy of the original file.

Rules for editing:

- Change values, not key names. Key names are case-sensitive, and a check that does not find its key
  behaves as if the list were empty.
- Keep every section, even if you do not use the service.
- Everything is under the top-level key `aws`.

## `aws.acmCertificates`

| Key | Shipped value | Description |
|---|---|---|
| `cert_expiration_in_days` | `15` | A certificate that expires within this number of days fails `ACM_CERTIFICATES_EXPIRING_SOON` |

## `aws.cloudtrail`

| Key | Shipped value | Description |
|---|---|---|
| `sensitive_keywords` | list | Words searched for in CloudWatch log groups to detect leaked secrets |
| `threat_detect_hours` | `24` | How far back the three threat detection checks look in the CloudTrail event history |
| `enumeration_actions` | list | Event names that count as reconnaissance |
| `threshold_enumeration_ratio` | `0.3` | An actor who called at least this share of the `enumeration_actions` is flagged |
| `llm_jacking_actions` | list | Event names that relate to the use of Amazon Bedrock models |
| `threshold_llm` | `2` | An actor who called at least this many different `llm_jacking_actions` is flagged |
| `priv_esc_actions` | list | Event names that can be used to escalate privileges |
| `threshold_privesc` | `2` | An actor who called at least this many different `priv_esc_actions` is flagged |

The thresholds count different event names for one actor, not the number of calls. With the shipped
values, one actor must have used about 30 of the listed enumeration actions within 24 hours to be flagged.

Event names must match CloudTrail exactly, including upper and lower case. To make the detection stricter
or looser, change a threshold; to watch for an additional API call, add its event name to the list:

```yaml
aws:
  cloudtrail:
    threat_detect_hours: 72
    threshold_privesc: 3
    priv_esc_actions:
      [
        "AttachUserPolicy",
        "CreateAccessKey",
        "PassRole"
      ]
```

Automation in your account, such as deployment pipelines or security scanners, may legitimately exceed
these thresholds. An audit with Synnefaudit itself makes many list and describe calls and can show up in
the enumeration check of a later audit.

## `aws.codebuild`

| Key | Shipped value | Description |
|---|---|---|
| `allowed_github_organizations` | empty | GitHub organizations that CodeBuild projects may take their source from. Fill this in for `CODEBUILD_GITHUB_ALLOWED_ORGS` to be meaningful |
| `sensitive_keywords` | list | A plain-text environment variable whose name contains one of these words is reported as a possible secret |

```yaml
aws:
  codebuild:
    allowed_github_organizations:
      [
        "my-company", "my-company-labs"
      ]
```

## `aws.ec2securitygroup`

| Key | Shipped value | Description |
|---|---|---|
| `CIDR` | The three RFC 1918 ranges | Address ranges that count as private. Ingress from anywhere else is reported by `EC2_SECURITY_GROUP_NON_RFC1918_INGRESS` |
| `IPv4_default_route`, `IPv6_default_route` | `0.0.0.0/0`, `::/0` | The sources that mean "open to the internet" |
| `total_well_known_ports` | `1024` | Upper end of the range treated as high-risk ports |
| `total_ports` | `65535` | Upper end of the full port range |
| `CassandraPorts`, `KibanaPorts`, `FTPPorts`, `KafkaPorts`, `MemcachedPorts`, `MongoDBPorts`, `MySQLPort`, `OraclePorts`, `RDPPorts`, `PostgreSQLPorts`, `RedisPorts`, `SSHPorts`, `TelnetPorts`, `SQLServerPorts`, `CIFSPorts`, `MicrosoftSQLServerPorts`, `LDAPPorts`, `KerberosPorts` | lists of port numbers | The ports that belong to each service, for the checks on security groups and on instances open to the internet |

If a service listens on a non-standard port in your environment, add the port to its list:

```yaml
aws:
  ec2securitygroup:
    SSHPorts:
      [ 22, 2222 ]
```

Add your own public address ranges to `CIDR` only if you really want ingress from them to be treated like
ingress from a private network.

## `aws.elb`

| Key | Description |
|---|---|
| `tls_1_2_or_higher_policies` | The names of the AWS security policies that are accepted as TLS 1.2 or newer, in three groups: `classic_standard_tls_1_2_policies`, `tls_1_3_&_1_2_policies` and `tls_1_3_policies` |

A listener that uses a policy missing from these lists fails the TLS checks of Classic and v2 load
balancers. Add new policy names here when AWS publishes them.

## `aws.general`

| Key | Shipped value | Description |
|---|---|---|
| `contact_types` | `BILLING`, `OPERATIONS`, `SECURITY` | The alternate contacts an account should have |

## `aws.iamPolicy`

| Key | Description |
|---|---|
| `dangerous_actions` | IAM actions that allow privilege escalation. A policy that allows one of them is reported by the privilege escalation checks. Write the actions in lower case |

## `aws.rds`

| Key | Description |
|---|---|
| `engine_default_usernames` | The default master username of each database engine. An instance that still uses it fails `RDS_INSTANCES_USING_DEFAULT_MASTER_USERNAME` |
| `engines_to_check` | The engines for which encryption of client connections is checked |

## `aws.s3`

| Key | Description |
|---|---|
| `list_actions`, `read_actions`, `write_actions` | The S3 actions that count as listing, reading and writing when bucket policies are examined. Write them in lower case |
| `write_action_prefixes` | Prefixes that mark any further action as a write action |
| `predictable_bucket_prefixes`, `predictable_bucket_substrings` | Name patterns of buckets that AWS services create automatically, used by `S3_BUCKETS_VULNERABLE_TO_SHADOW_RESOURCE_HIJACKING` |

## What cannot be configured

- Which checks run: every audit runs all of them.
- The severity, title and texts of a check. These are in the `Metadata` folder; see
  [Adding and changing checks](development/extending.md#metadata).
- Some time limits that are part of a check's definition, such as 90 days for access key rotation or 180
  days for the age of an instance.
