# Troubleshooting

## Starting an audit

| Message | Cause and fix |
|---|---|
| `Live security scans require BOTH --region and --outdir specifications` | An audit needs both. To build a report from a JSON file, use `--from-json` instead |
| `You must specify exactly ONE authentication method` | Add `--profile <name>` |
| `The path specified in --outdir does not exist or is not a directory` | Create the folder first. The tool does not create it |
| `The path specified in --outdir is structurally invalid` | The path contains characters that are not allowed in a path |
| `Please provide a valid AWS region` | Give a region such as `eu-west-1` |
| `Profile not found: <name>` | The profile is not in `~/.aws/config` or `~/.aws/credentials`. List yours with `aws configure list-profiles` |
| `Unrecognized option: ...` | Check the spelling against `synnefaudit --help` |
| `Warning: config file not found at ... Using built-in defaults` | `config.yaml` is missing from the extracted folder. Restore it from the archive if you need your own settings |
| `Warning: Unable to parse configuration file` | `config.yaml` is not valid YAML. Compare it with the original, and check the indentation of the lines you changed |

**The region is spelled wrongly, but the audit starts.** The tool cannot tell a mistyped region from a new
one. The audit then runs, and the regional checks end with `FAIL_EXCEPTION` because the endpoints cannot
be reached. Check the spelling and run it again.

## Credentials

**The audit asks for an MFA code.** The profile has an `mfa_serial`. Type the current code from your
device and press `Enter`.

**The MFA code is rejected.** A code can be used once. Wait for the next code and start the audit again.

**Temporary credentials expire during a long audit.** The checks that had not finished end with
`FAIL_EXCEPTION`. Use a role with a longer maximum session duration and run the audit again.

**Every check fails with an exception.** The credentials do not work at all. Test them with
`aws sts get-caller-identity --profile <name>`.

## During and after an audit

**A category shows `[!]`, or a check has the status `FAIL_EXCEPTION`.** The check could not be completed.
The error text is stored with the check: look at the last column of the HTML report, or run

```
jq 'with_entries(select(.value.status == "FAIL_EXCEPTION")) | map_values(.data)' synnefaudit-output-<timestamp>.json
```

Common causes:

| Error text contains | Cause |
|---|---|
| `AccessDenied`, `not authorized to perform` | A permission is missing. The message names the action. Attach **SecurityAudit** and **ViewOnlyAccess**, and see [Getting started](getting-started.md#permissions) |
| `SubscriptionRequiredException` | The Support checks need a Business, Enterprise On-Ramp or Enterprise support plan. Without one, these checks cannot run |
| `OptInRequired`, `is not subscribed`, `not enabled` | The service is not activated in the account or region |
| `UnknownHostException`, `Unable to execute HTTP request` | The service has no endpoint in the audited region, the region is mistyped, or the network blocks the connection |
| `Throttling`, `Rate exceeded` | AWS limited the number of calls. Run the audit again when the account is less busy |

An exception is a gap in the audit, not a finding about the account. Fix the cause and audit again.

**Many checks are `NOT_APPLICABLE`.** There were no resources of that kind in the audited region. If you
expected some, check that `--region` is the region the resources are in.

**Error lines and stack traces appear between the lines of the console output.** They belong to single
checks. The audit continues, and the checks concerned are reported with `FAIL_EXCEPTION`.

**All checks are titled `Missing Metadata` and have the severity `UNKNOWN`.** The tool did not find the
`Metadata` folder. In a packaged build, the folder must be next to the program, as it is in the archive.
When running from source with `java -jar`, start the tool from the root of the repository, where the
`Metadata` folder is. The statuses and data are not affected; build the report again with `--from-json`
once the folder is in place.

**The audit takes very long.** Accounts with many S3 buckets, IAM entities or log groups take longer,
because several checks make one or more calls for each resource. The line of a category only appears when
all its checks are done. The results of the completed categories are already in the JSON files.

**The audit was interrupted.** The partial JSON files are kept and a report ending in
`-INTERRUPTED.html` is created. Run the audit again for a complete result. See
[Running an audit](running-an-audit.md#if-an-audit-is-interrupted).

**The threat detection checks flag the auditor.** An audit makes many list and describe calls, which is
what the enumeration check looks for. If the audit identity is flagged in a later audit, that is expected.

## Reports

**`Detailed JSON file not found or empty for HTML compilation`.** The path given to `--from-json` is wrong,
or the file is empty.

**The report built with `--from-json` shows no resources.** You gave it the `-summary.json` file. Use the
detailed JSON file, the one without `-summary` in its name.

**There are no JSON files after the audit.** The audit ran with `--format html`, which removes them. Use
the default format if you need them.

**The colours in the console are shown as codes like `[38;5;157m`.** The terminal does not support ANSI
colours. Use Windows Terminal or a current PowerShell on Windows.

**The report is slow to open.** In large accounts the report holds a lot of data. Give the browser a
moment, and use the filters to reduce what is shown.

## Reporting a problem

Open an issue in the project repository with:

- The output of `synnefaudit --version`.
- Your operating system.
- The command you ran, without secrets.
- The console output around the error.

Do not attach output files or screenshots of real results. They contain sensitive data about the audited
account.
