# Synnefaudit

**AWS security audits from the command line: one command, one report.**

```
                      ________  
                     | ______o| 
     _______________ ||__---_||                       ____
    |  ___________  || ______ |    Cloud            (`    ).
    | |           | |||______||     Infrastructure (       ).
    | | #         | ||--------|  Auditing        _(          '`.
    | |           | ||      O |   Tool       .=(`(        .     )
    | |           | ||      | |<------------->(     (.____.:-`-_.'
    | '-----------' ||      | |             `(       )   )
    |_____________-_||      | |               ` __.:'     )
     ___/_______\____|::::::::|                     `-__-'
    / _______________\-.__
    /:::::::::':::'::\ .\\\---.
   /::======::: .:.:::\ \\_)   \
   `""""""""""""""""""`  '-----'
```

Synnefaudit is a command-line tool that audits the configuration of an AWS account. It reads the account
with read-only API calls, runs close to 300 checks against it, and writes a report that shows for every
check what was found, why it matters, how to fix it and where to read more. Nothing is uploaded anywhere:
the results stay on the machine that ran the audit.

## What it checks

| Area | Examples of what is checked |
|---|---|
| Identity and access | Root account and user MFA, access key age and use, password policy, policies that allow privilege escalation, Access Analyzer |
| Logging and monitoring | CloudTrail coverage and integrity, CloudWatch alarms and metric filters, log retention and encryption |
| Threat detection | Recent root account activity, secrets in log groups, and signs of enumeration, privilege escalation and LLM jacking in CloudTrail |
| Network | Security groups and network ACLs open to the internet, VPC flow logs, endpoints, load balancers and their TLS policies |
| Compute and containers | EC2 instance metadata service, public IPs and AMIs, patch compliance, EBS, ECR, Lambda |
| Data and storage | S3 public access, encryption and logging; RDS, DynamoDB, ElastiCache, Neptune, EFS, Backup |
| Secrets and keys | KMS key rotation and exposure, Secrets Manager rotation and access, ACM certificates |
| Security services | GuardDuty, Security Hub, Inspector, Macie, Trusted Advisor |

The complete list, with the severity of every check, is in the [Checks reference](docs/checks-reference.md).

## Features

- **One command**: audit an account and get the report.
- **Three outputs**: a searchable HTML report, a detailed JSON file with the raw data behind every result,
  and a short JSON summary for scripts.
- **Guidance with every check**: description, risk, recommendation and links to the AWS documentation.
- **Tunable**: ports, thresholds, keyword lists and similar values are set in `config.yaml`.
- **Reports can be rebuilt**: create the HTML report again from a saved JSON file, without AWS access.
- **Nothing lost on interruption**: results are written to disk while the audit runs.
- **No Java installation needed** for the packaged builds (Windows and Linux).

## Quick start

1. Get a packaged build for your operating system (from the repository's Releases page if one is published
   there, or [build it yourself](docs/development/building.md)) and extract it.
2. Set up an AWS CLI profile that can read the account. See [Getting started](docs/getting-started.md).
3. Run the audit:

   ```
   synnefaudit --region eu-west-1 --outdir ./results --profile audit
   ```

4. Open the HTML file that was written to `./results` in your browser.

`--outdir` must be a folder that already exists. Run `synnefaudit --help` for all options.

## Example output

The console shows the result of each group of checks, followed by a summary:

![Checks Summary Table](images/console_output_1.png)

![Final Report Table](images/console_output_2.png)

The HTML report lists every check with its status, severity, guidance and the affected resources:

![Example HTML file preview](images/HTML_file_preview.png)

## Documentation

**Using Synnefaudit**

| Document | Contents |
|---|---|
| [Getting started](docs/getting-started.md) | Installation, AWS credentials and permissions, the first audit |
| [Running an audit](docs/running-an-audit.md) | What is audited, output formats, rebuilding reports, interrupted audits |
| [Reading the results](docs/reading-the-results.md) | The console output and the HTML report |
| [Command-line reference](docs/cli-reference.md) | Every option, and the exit codes |
| [Configuration](docs/configuration.md) | `config.yaml` settings |
| [Checks reference](docs/checks-reference.md) | Every check, with its title and severity |
| [Output reference](docs/output-reference.md) | The files an audit writes and the layout of the JSON |
| [Troubleshooting](docs/troubleshooting.md) | Common errors and what to do about them |

**Developing Synnefaudit**

| Document | Contents |
|---|---|
| [Architecture](docs/development/architecture.md) | How the code is organised and how an audit runs |
| [Building and releasing](docs/development/building.md) | Requirements, running from source, packaging, versioning |
| [Adding and changing checks](docs/development/extending.md) | How a check is written, described and wired in |

## Handling the results

The output files describe the security weaknesses of an AWS account, and the detailed JSON file holds the
raw API responses behind them. These can include the environment variables of Lambda functions, the IAM
credential report and fragments of log lines that look like secrets. Treat the files as confidential: store
them on an encrypted disk, limit who can read them, and do not attach them to tickets or issues.

## Related project

[Synnefiris](https://github.com/twelvesec/Synnefiris) is built on [Synnefaudit](https://github.com/twelvesec/Synnefaudit) and covers incident response:
it collects evidence from an AWS account and lets you explore it locally.

## Contributing and security

Contributions are welcome: see [CONTRIBUTING.md](CONTRIBUTING.md). To report a vulnerability in Synnefaudit
itself, follow [SECURITY.md](SECURITY.md) and do not open a public issue.
