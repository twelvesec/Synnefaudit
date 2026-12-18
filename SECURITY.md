# Security policy

## Reporting a vulnerability

Please report security problems in Synnefaudit privately. **Do not open a public issue.**

Use GitHub's private vulnerability reporting: on the repository page, open the **Security** tab and choose
**Report a vulnerability**.

Include, as far as you can:

- The affected version (`synnefaudit --version`).
- What the problem is and what an attacker could achieve.
- Steps to reproduce it. Use invented data, never real audit results.

We will confirm that we received the report, keep you informed while we look into it, and credit you in
the fix unless you prefer otherwise. Please give us reasonable time to release a fix before you publish
details.

## Supported versions

Fixes are made on the latest release. Please check that the problem still exists there.

## What counts as a vulnerability

Synnefaudit handles data that someone else may have shaped (resource names, tags, policy documents, log
lines), and it produces files that describe the weaknesses of an AWS account. Examples of what we want to
hear about:

- Content from collected data that executes in the HTML report.
- A crafted JSON file that makes `--from-json` read or write files other than the report it was asked for.
- A crafted metadata file or `config.yaml` that leads to more than a wrong report, for example code
  execution.
- Collected data that leaves the machine without the user asking for it.
- Any call that changes the audited AWS account.
- Credentials or MFA codes that are written to an output file or to the console.

## Not in scope

- Findings about an AWS account that you audited with Synnefaudit. Report those to the owner of the
  account.
- The sensitivity of the output files themselves. They contain details of the account by design;
  protecting them is up to the user. See "Handling the results" in the
  [README](README.md#handling-the-results).
- A check that gives a wrong result. That is a bug: open a normal issue, without real data.
