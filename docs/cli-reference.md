# Command-line reference

```
synnefaudit --region <region> --outdir <folder> --profile <name>    New audit
synnefaudit --from-json <json file>                                 Build a report
synnefaudit --version                                               Show the version
```

`synnefaudit --help` prints a summary of the same information.

## Audit an AWS account

| Option | Argument | Description |
|---|---|---|
| `--region` | region | AWS region to audit, for example `eu-west-1`. Required |
| `--outdir` | folder | Existing folder to save the results in. Required |
| `--profile` | name | AWS CLI profile to use. Required |
| `--format` | `json` \| `html` \| `all` | Files to create. Default `all`. See below |

| `--format` | Files written |
|---|---|
| `all` | HTML report, detailed JSON, JSON summary |
| `json` | Detailed JSON and JSON summary |
| `html` | HTML report only |

The value of `--format` is not case-sensitive. A value other than the three above is treated like `json`.

## Build a report from a JSON file

| Option | Argument | Description |
|---|---|---|
| `--from-json` | file | Detailed JSON file of an earlier audit. Creates `<name>-compiled.html` next to it. No AWS access is used |
| `--outdir` | folder | Optional. Existing folder to write the report to instead |

With `--from-json`, the options `--region`, `--profile` and `--format` are ignored.

## Other

| Option | Description |
|---|---|
| `-h`, `--help` | Show the help text |
| `-v`, `--version` | Show the version and build time, for example `synnefaudit 1.0.1 (built 2026-12-18T13:14:56Z)` |

The same version line is printed below the banner at the start of every run. The build time is in UTC.

## Examples

Audit an account and create all output files:

```
synnefaudit --region eu-west-1 --outdir ./results --profile audit
```

Create only the JSON files:

```
synnefaudit --region eu-west-1 --outdir ./results --profile audit --format json
```

Build the report for that audit later:

```
synnefaudit --from-json ./results/synnefaudit-output-20261218093000.json
```

Build it into another folder:

```
synnefaudit --from-json ./results/synnefaudit-output-20261218093000.json --outdir ./reports
```

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Success. Also returned after `--help`, `--version` and `--from-json` |
| 1 | An unknown option, a missing `--region` or `--outdir`, or an error that stopped the audit |
| 2 | No profile was given |
| 3 | The region value is not usable |
| 4 | The `--outdir` path does not exist or is not a folder |
| 5 | The `--outdir` path is not a valid path |

Failed checks do not change the exit code. An audit that completes returns 0 whatever it found; read the
[JSON summary](output-reference.md#json-summary) to act on the results in a script.
