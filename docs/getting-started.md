# Getting started

This page takes you from nothing to a first audit report.

## 1. Install

Synnefaudit is distributed as a self-contained folder. It includes its own Java runtime, so you do not need
to install Java.

| Operating system | Archive | Program to run |
|---|---|---|
| Windows | `synnefaudit-<version>-windows.zip` | `synnefaudit\synnefaudit.exe` |
| Linux | `synnefaudit-<version>-linux.tar.gz` | `synnefaudit/bin/synnefaudit` |

1. Extract the archive to a folder of your choice.
2. Optionally add the folder that holds the program to your `PATH`, so that you can type `synnefaudit`
   anywhere. The examples in this manual assume that you did.
3. Check that it runs:

   ```
   synnefaudit --version
   ```

   This prints the version and the time of the build. `synnefaudit --help` lists all options.

The extracted folder also holds `config.yaml`, the settings file (see [Configuration](configuration.md)),
and the `Metadata` folder with the descriptions of all checks. Keep both next to the program.

There is no packaged build for macOS. On macOS, or to run the latest source, see
[Building and releasing](development/building.md).

## 2. Set up AWS access

Synnefaudit uses the same credentials as the AWS CLI, through a named profile.

### Permissions

The identity you audit with needs read-only access. Attach the AWS managed policies **SecurityAudit** and
**ViewOnlyAccess**.

A few checks need more than that, depending on the account:

- The Trusted Advisor and support plan checks use the AWS Support API, which is only available with a
  Business, Enterprise On-Ramp or Enterprise support plan.
- The search for secrets in log groups uses `logs:FilterLogEvents`.

If a call is denied, the audit still finishes. The check concerned gets the status `FAIL_EXCEPTION`, and
everything else is checked as usual.

Synnefaudit only reads. It never changes anything in the AWS account. The one call that is not a plain
read is `iam:GenerateCredentialReport`, which asks IAM to prepare the credential report that several checks
use.

### A named profile

Install the [AWS CLI](https://docs.aws.amazon.com/cli/latest/userguide/getting-started-install.html) and
configure a profile with `aws configure`, or edit the files in the `.aws` folder of your home directory.
A typical setup with an access key and a role that requires MFA looks like this:

`~/.aws/credentials`

```
[default]
aws_access_key_id = {YOUR_KEY_ID}
aws_secret_access_key = {YOUR_SECRET_KEY}
```

`~/.aws/config`

```
[default]
region = {YOUR_REGION}
output = json

[profile audit]
role_arn = arn:aws:iam::{TARGET_ACCOUNT_ID}:role/{ROLE_NAME}
source_profile = default
mfa_serial = arn:aws:iam::{YOUR_ACCOUNT_ID}:mfa/{YOUR_LOGIN_NAME}
```

Synnefaudit understands these profile settings: `role_arn`, `source_profile`, `mfa_serial`, `external_id`
and `role_session_name`. If the profile has an `mfa_serial`, you are asked for the MFA code in the console
when the audit starts.

Test the profile before you audit:

```
aws sts get-caller-identity --profile audit
```

## 3. Run the first audit

Create a folder for the results, then start the audit. `--outdir` must already exist.

```
mkdir results
synnefaudit --region eu-west-1 --outdir ./results --profile audit
```

| Option | Meaning |
|---|---|
| `--region` | The AWS region to audit |
| `--outdir` | Where to save the results |
| `--profile` | The AWS CLI profile to use |

While the audit runs, the console shows each category of checks as it completes, followed by a summary and
the runtime. An audit usually takes a few minutes; large accounts take longer.

When it finishes, the results folder holds three files:

```
synnefaudit-output-20261218093000.html            The report
synnefaudit-output-20261218093000.json            All results with the data behind them
synnefaudit-output-20261218093000-summary.json    Status and severity of every check
```

## 4. Look at the results

Open the `.html` file in your browser. It works offline and needs no server.

Continue with [Reading the results](reading-the-results.md) to learn how to read the report, or with
[Running an audit](running-an-audit.md) for the output formats and other ways to run the tool.
