# Contributing to Synnefaudit

Thank you for your interest in improving Synnefaudit. Bug reports, ideas and pull requests are welcome.

## Before you start

- For a **security vulnerability** in Synnefaudit, do not open an issue. Follow [SECURITY.md](SECURITY.md).
- For a larger change, open an issue first and describe what you want to do. It saves you from working on
  something that does not fit the direction of the project.
- **Never share real audit results.** JSON files, reports and screenshots contain sensitive data about an
  AWS account: identities, policies, network rules and sometimes secrets. Use invented values in issues,
  pull requests and test files.

## Reporting a bug

Include:

- The output of `synnefaudit --version` and your operating system.
- The command you ran, without secrets.
- What you expected and what happened, with the console output around the error.

For a check that gives a wrong result, add the check ID and a description of the resource configuration
that it misjudges.

## Development setup

You need JDK 24 and Maven. Build and run from the root of the repository:

```
mvn clean package
java -jar target/synnefaudit.jar --help
```

The developer documentation explains the rest:

- [Architecture](docs/development/architecture.md)
- [Building and releasing](docs/development/building.md)
- [Adding and changing checks](docs/development/extending.md)

## Guidelines for changes

- **Read-only.** Synnefaudit must never change the AWS account it audits. Use only list, describe and get
  calls.
- **Fail soft.** One denied API call or one broken resource must not stop an audit.
- **Keep the evidence.** Store the API response next to the verdict, so that a result can be verified.
- **Local only.** Nothing may leave the machine except the API calls to AWS. The HTML report must not load
  external assets.
- **Treat collected values as hostile.** Resource names, tags and policy documents are controlled by
  whoever created the resource. Escape them when building HTML.
- **Every check has metadata.** A new check comes with its `.metadata.json` file: title, severity,
  description, risk, recommendation and a link to the AWS documentation.
- **Keep the documentation in step.** A change to options, settings, checks or output needs the matching
  change in `docs/`. The table in
  [Building and releasing](docs/development/building.md#keeping-things-in-sync) lists what belongs together.
- Follow the style of the surrounding code, and keep a change focused on one thing.

## Pull requests

1. Create a branch from `main`.
2. Make the change. Check it by hand as described in
   [Adding and changing checks](docs/development/extending.md#testing-a-change); there is no automated test
   suite yet, and tests are a welcome contribution.
3. Describe in the pull request what changed and why, and how you checked it.
4. Do not commit build output (`target/`, `dist/`) or audit results.

## License

By contributing, you agree that your contribution is licensed under the
[GNU General Public License v3.0](LICENSE), like the rest of the project.
