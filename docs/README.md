# Synnefaudit documentation

Synnefaudit audits the configuration of an AWS account with read-only API calls and writes the results as
an HTML report and JSON files. For a short overview of the project, see the [main README](../README.md).

## User manual

Read these in order if you are new to the tool.

1. [Getting started](getting-started.md): installation, AWS credentials and permissions, the first audit.
2. [Running an audit](running-an-audit.md): what is audited, the output formats, rebuilding a report from
   a saved JSON file, and what happens when an audit is interrupted.
3. [Reading the results](reading-the-results.md): the console output and the HTML report.

Reference material:

- [Command-line reference](cli-reference.md): every option, and the exit codes.
- [Configuration](configuration.md): the settings in `config.yaml`.
- [Checks reference](checks-reference.md): every check, with its title and severity.
- [Output reference](output-reference.md): the files an audit writes and the layout of the JSON.
- [Troubleshooting](troubleshooting.md): common errors and what to do about them.

## Developer documentation

- [Architecture](development/architecture.md): how the code is organised and how an audit runs.
- [Building and releasing](development/building.md): requirements, running from source, packaging,
  versioning.
- [Adding and changing checks](development/extending.md): how a check is written, described and wired in.

## Terms used in these documents

| Term | Meaning |
|---|---|
| Audit | One run that reads an AWS account and writes the output files |
| Check | One named test with one result, for example `S3_BUCKETS_OPEN_TO_PUBLIC`. Its name is the check ID |
| Category | A group of related checks that run together, for example `S3Buckets`. One line in the console output |
| Status | The result of a check: `PASS`, `FAIL`, `FAIL_EXCEPTION` or `NOT_APPLICABLE` |
| Severity | How serious a failed check is: Critical, High, Medium, Low or Info |
| Metadata | The file that describes a check: title, severity, description, risk and recommendation |
| Report | The HTML file that an audit produces |
| Profile | A named set of credentials in the AWS CLI configuration files |
