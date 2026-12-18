# Running an audit

Synnefaudit has two modes:

- **Audit**: read an AWS account and write the results.
- **Report**: build the HTML report again from a JSON file that an earlier audit wrote.

## New audit

```
synnefaudit --region eu-west-1 --outdir ./results --profile audit
```

All three options are required. The tool:

1. Loads `config.yaml` and reads the profile. If the profile needs MFA, it asks for the code.
2. Runs all categories of checks at the same time.
3. Prints a line for each category when it completes, and writes its results to disk.
4. Prints the final summary, creates the HTML report and prints the runtime.

Every audit runs every check. There is no option to select checks; use the filters of the HTML report, or
the JSON files, to focus on a part of the results.

## What is audited

One audit covers **one AWS account** and **one region**.

| Kind of resource | Coverage |
|---|---|
| Regional services such as EC2, RDS, Lambda, VPC, ELB | The region given with `--region` |
| Global services such as IAM, CloudFront, Route 53, Organizations | Always covered, whatever the region |
| S3 buckets | All buckets of the account. Each bucket is examined in its own region |
| CloudTrail | The trails visible from the region, plus a check of whether logging is on in every region |

To audit several regions, run the tool once for each region. The results of the global services are then
repeated in each run. To audit several accounts, run it once for each profile. Give each run its own output
folder, or rely on the timestamp in the file names to tell them apart.

A few checks look at recent activity instead of configuration. They work on the CloudTrail event history
of the audited region:

| Check | Period |
|---|---|
| Recent root account activity | The last 24 hours |
| Enumeration, privilege escalation and LLM jacking | The last `threat_detect_hours` hours, 24 in the shipped `config.yaml` |

## Choosing the output format

| `--format` | Files written |
|---|---|
| `all` (default) | HTML report, detailed JSON, JSON summary |
| `json` | Detailed JSON and JSON summary |
| `html` | HTML report only |

```
synnefaudit --region eu-west-1 --outdir ./results --profile audit --format json
```

The files are named `synnefaudit-output-<timestamp>` with the local time at which the audit started, so
that later audits never overwrite earlier ones. See [Output reference](output-reference.md) for their
content.

With `--format html` the two JSON files are deleted once the report has been written. Choose `all` if you
may want to build the report again later.

## Building a report from a JSON file

```
synnefaudit --from-json ./results/synnefaudit-output-20261218093000.json
```

This creates `synnefaudit-output-20261218093000-compiled.html` next to the JSON file. Add `--outdir` to
write it to another existing folder. No AWS access is needed.

Use this to:

- get a report for an audit that was run with `--format json`,
- pick up changed descriptions or recommendations after an update of the tool,
- produce the report on another machine than the one that ran the audit.

Give it the detailed JSON file, not the `-summary.json` file. Titles, descriptions and recommendations are
taken from the `Metadata` folder of the tool at the time the report is built, not from the JSON file.

## If an audit is interrupted

Results are written to disk each time a category completes. If you stop the audit with `Ctrl+C`, or it is
terminated in another way, the tool writes what it has and creates a report from it:

```
Process interrupted. Flushing partial audit data to disk...
Partial emergency report generated at: ...\synnefaudit-output-20261218093000-INTERRUPTED.html
```

The partial files only contain the categories that had completed. An audit cannot be resumed; run it again
for a complete result.

## Comparing audits

The JSON summary is meant for this. It holds one small entry per check, so two summaries can be compared
with any diff tool to see which checks changed status between two audits. See
[Output reference](output-reference.md#json-summary).
