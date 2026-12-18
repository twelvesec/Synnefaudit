# Output reference

This page describes the files an audit writes and the layout of the JSON, for anyone who wants to process
the results with their own tools.

## Files

All files are written to the folder given with `--outdir`. `<timestamp>` is the local time at which the
audit started, as `yyyyMMddHHmmss`.

| File | Written when | Content |
|---|---|---|
| `synnefaudit-output-<timestamp>.json` | `--format all` or `json` | Detailed JSON: every check with its status, severity and data |
| `synnefaudit-output-<timestamp>-summary.json` | `--format all` or `json` | JSON summary: status and severity of every check |
| `synnefaudit-output-<timestamp>.html` | `--format all` or `html` | The HTML report |
| `synnefaudit-output-<timestamp>-INTERRUPTED.html` | The audit was interrupted | A report of the checks that had completed |
| `<name>-compiled.html` | `--from-json` | A report built from the detailed JSON file `<name>.json` |

The JSON files are updated each time a category of checks completes, so they exist and are valid JSON
while the audit is still running. Each update replaces the file in one step; a file named `...json.tmp`
may appear for a moment.

## Detailed JSON

The file is one JSON object. Each key is a check ID, and the order of the keys is not fixed.

```json
{
  "SNS_HTTP_SUBSCRIPTIONS": {
    "check-name": "SNS Subscriptions using HTTP endpoints",
    "severity": "MEDIUM",
    "status": "FAIL",
    "data": [
      {
        "arn:aws:sns:eu-west-1:111122223333:alerts": {
          "status": "FAIL",
          "result": { "...": "..." }
        }
      },
      {
        "arn:aws:sns:eu-west-1:111122223333:billing": {
          "status": "PASS",
          "result": { "...": "..." }
        }
      }
    ]
  },
  "NEPTUNE_STORAGE_ENCRYPTION_ENABLED": {
    "check-name": "Neptune Cluster storage without encryption at rest",
    "severity": "MEDIUM",
    "status": "NOT_APPLICABLE",
    "data": [ "No Neptune Clusters found." ]
  }
}
```

| Field | Type | Content |
|---|---|---|
| `check-name` | string | The title of the check |
| `severity` | string | `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFO` or `UNKNOWN` |
| `status` | string | `PASS`, `FAIL`, `FAIL_EXCEPTION` or `NOT_APPLICABLE` |
| `data` | array | What the check examined and found. Always an array |

`UNKNOWN` is used when no metadata could be loaded for the check; see
[Troubleshooting](troubleshooting.md#during-and-after-an-audit).

### The `data` array

The elements of `data` take one of two forms.

**A resource entry** is an object with a single key, the identifier of the resource (an ARN, a name or an
ID, depending on the check):

| Field | Content |
|---|---|
| `status` | The status of this resource for this check |
| `result` | The details. Most often the AWS API response for the resource, sometimes with fields that the check added, such as an age in days or the rule that matched. If the resource could not be examined, an `error` field with the error text |

The status of the check is the worst status among its resources.

**A text entry** is a plain string. Checks use it when there is nothing to list, for example
"No EC2 instances found.", for account-wide results that have no resource, and for error messages that
start with `Exception : `.

The content of `result` is not a fixed format. It follows the AWS SDK model of the service concerned and
differs from check to check. Field names of AWS responses are written in camel case, for example
`dbInstanceIdentifier`. Dates are ISO-8601 strings.

A check whose data contains the text `AccessDeniedException` always gets the status `FAIL_EXCEPTION`.

## JSON summary

The summary has the same keys as the detailed file and only two fields per check.

```json
{
  "SNS_HTTP_SUBSCRIPTIONS": {
    "severity": "MEDIUM",
    "status": "FAIL"
  },
  "NEPTUNE_STORAGE_ENCRYPTION_ENABLED": {
    "severity": "MEDIUM",
    "status": "NOT_APPLICABLE"
  }
}
```

It is small, stable and free of resource details, which makes it the right file for scripts, for
comparing two audits, and for sharing a status overview without the underlying data.

## Examples with jq

List the failed checks, most serious first:

```
jq -r 'to_entries
       | map(select(.value.status == "FAIL"))
       | sort_by({"CRITICAL":0,"HIGH":1,"MEDIUM":2,"LOW":3,"INFO":4,"UNKNOWN":5}[.value.severity])
       | .[] | "\(.value.severity)\t\(.key)"' synnefaudit-output-<timestamp>-summary.json
```

Count the checks by status:

```
jq 'map(.status) | group_by(.) | map({(.[0]): length}) | add' synnefaudit-output-<timestamp>-summary.json
```

Fail a pipeline when a Critical or High check failed:

```
jq -e 'any(.[]; .status == "FAIL" and (.severity == "CRITICAL" or .severity == "HIGH")) | not' \
   synnefaudit-output-<timestamp>-summary.json
```

List the resources that failed one check:

```
jq -r '.S3_BUCKETS_OPEN_TO_PUBLIC.data[]
       | objects | to_entries[]
       | select(.value.status == "FAIL") | .key' synnefaudit-output-<timestamp>.json
```

Show the checks that could not be completed, with their error text:

```
jq 'with_entries(select(.value.status == "FAIL_EXCEPTION")) | map_values(.data)' \
   synnefaudit-output-<timestamp>.json
```

Compare two audits:

```
diff <(jq -S . older-summary.json) <(jq -S . newer-summary.json)
```

## HTML report

The report is a single file with its styles and scripts included. It loads nothing from the network. The
check results are part of the page; the titles, descriptions and recommendations are taken from the
`Metadata` folder when the report is built. See [Reading the results](reading-the-results.md#html-report).

## Sensitive content

The detailed JSON file and the HTML report contain raw API responses. Among other things these can hold:

- the configuration and environment variables of Lambda functions,
- the IAM users, roles, policies and access key IDs of the account,
- resource policies, network rules and public addresses,
- short fragments of log lines that matched a keyword for secrets.

The JSON summary contains none of this. See "Handling the results" in the
[README](../README.md#handling-the-results).
