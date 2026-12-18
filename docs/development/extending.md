# Adding and changing checks

This page explains how a check is built and what to touch when you add one. Read
[Architecture](architecture.md) first.

## Cheapest change: configuration or metadata only

Many needs are met without Java code:

- **What a check compares against**, such as ports, thresholds, keyword lists or policy names, is in
  `config.yaml`. To change the defaults for everyone, edit `src/main/resources/config.yaml`. See
  [Configuration](../configuration.md).
- **How a check is presented**, meaning its title, severity, description, risk, recommendation and links,
  is in its metadata file. See [Metadata](#metadata) below.

## Anatomy of a check

A check class implements `CloudCheck` and holds the sub-checks of one category:

```java
public class ExampleCheck implements CloudCheck {
    private List<Thing> allThings;
    private final DataWriter writer;
    private final SharedDataProvider sharedDataProvider;

    public ExampleCheck(DataWriter writer, SharedDataProvider sharedDataProvider) {
        this.writer = writer;
        this.sharedDataProvider = sharedDataProvider;
    }

    @Override
    public CompletableFuture<Void> runAllChecksAsync() {
        // 1. Load shared data. Never let a failed list call fail the whole category.
        CompletableFuture<List<Thing>> things = sharedDataProvider.getAllThings()
                .exceptionally(ex -> null);

        return things.thenCompose(t -> {
            this.allThings = t;

            // 2. Declare the sub-checks, each tied to one finding.
            List<Supplier<CheckResult>> checksList = List.of(
                    wrapCheck(this::checkThingEncrypted, AWSFinding.EXAMPLE_THING_ENCRYPTED, this::reportError)
            );
            // 3. Run them.
            return runChecksInList(checksList, writer);
        });
    }

    @Override
    public void reportError(CloudCheck.ErrorReport report) {
        writer.addToBuffer(report.finding(), report.message(), report.status());
    }

    private Status checkThingEncrypted() {
        AWSFinding finding = AWSFinding.EXAMPLE_THING_ENCRYPTED;

        // Nothing to examine: say so, and return NOT_APPLICABLE.
        if (allThings == null || allThings.isEmpty()) {
            writer.addToBuffer(finding, Text.NO_THINGS_FOUND.toString(), Status.NOT_APPLICABLE);
            return Status.NOT_APPLICABLE;
        }

        // One single-entry map per resource: { "<id>": { "status": ..., "result": ... } }
        List<Map<String, Object>> result = allThings.stream()
                .map(thing -> {
                    Status s = Boolean.TRUE.equals(thing.encrypted()) ? Status.PASS : Status.FAIL;
                    Map<String, Object> inner = new HashMap<>();
                    inner.put(Text.STATUS.toString(), s);
                    inner.put(Text.RESULT.toString(), MAPPER.valueToTree(thing.toBuilder()));
                    return Map.<String, Object>of(thing.arn(), inner);
                })
                .toList();

        Status status = getOverallStatus(result);
        writer.addToBuffer(finding, result, status);
        return status;
    }
}
```

`NeptuneDBCheck` is the shortest real example. `SSMCheck` shows a sub-check that makes its own call for
each resource and records an error for a single resource.

### Conventions

- **One finding per sub-check.** Call `writer.addToBuffer` exactly once per finding and run. A second call
  for the same finding replaces the first.
- **Status of the whole check.** `PASS` and `FAIL` must describe the account: `FAIL` means the weakness is
  present. Use `NOT_APPLICABLE` when there is nothing to examine and `FAIL_EXCEPTION` only when the check
  could not be done.
- **Result shape.** For per-resource results, use a list of single-entry maps as shown above.
  `getOverallStatus` and the HTML report rely on this shape. Use an identifier that a reader can search
  for: an ARN where there is one, otherwise the name or ID.
- **Keep the API response.** Store the SDK object with `MAPPER.valueToTree(x.toBuilder())` next to the
  verdict. Add the values that the verdict rests on, such as an age in days or the matching rule, as
  separate fields.
- **Fail soft.** Catch errors for a single resource inside the loop and record them in that resource with
  the status `FAIL_EXCEPTION` and an `error` field, so that one denied resource does not hide the rest.
  Errors that escape are caught by `wrapCheck` and fail the whole sub-check.
- **Read-only calls only.** The tool must never change the audited account.
- **Texts and field names** go into `messages/Text.java`, not into the check.
- **No fixed values in code** that a user may reasonably want to change. Put them into `config.yaml`.
- The category name in the console output is the class name without the `Check` suffix.

## Steps to add a check to an existing category

1. **Finding identifier.** Add a constant to `AWS/AWSFinding.java`. Name it after the resource and the
   condition, in upper case with underscores. The name is the check ID that users see.
2. **Metadata.** Create `Metadata/AWS/<Category>/<CHECK_ID>.metadata.json`. See [Metadata](#metadata).
3. **The sub-check.** Add a method to the check class and a `wrapCheck(...)` line to the list in
   `runAllChecksAsync`.
4. **Shared data.** If you need a list call that other checks could reuse, add a method to
   `SharedDataProvider` that goes through `getCachedData`. Use `PaginatorHelper.collectPaginatedItems` for
   paginated APIs.
5. **Settings.** If the check has tunable values, add them to the subtree of the category in
   `src/main/resources/config.yaml` and read them with `getStringList` and its siblings.
6. **Documentation.** Add the check to [Checks reference](../checks-reference.md) and update the counts
   there. Document new settings in [Configuration](../configuration.md).

## Steps to add a category

Do the steps above, and in addition:

1. **Client.** If the service client is new, add its dependency to `pom.xml` (the SDK BOM manages the
   version), register the builder in `AWSDependencyFactory.BUILDERS`, and create the client in
   `App.setAWSClients`. If `SharedDataProvider` needs it, add it to its constructor.
2. **The check class** in `AWS/Checks/`, named `<Category>Check`.
3. **Wire it in.** Add the instance to `App.getAWSChecks`. Pass `config.path("aws").path("<name>")` if the
   class has settings.
4. **Metadata folder.** Create `Metadata/AWS/<Category>/`.
5. **Documentation.** Add the category to the table in [Checks reference](../checks-reference.md).

## Metadata

Every finding has one metadata file. Without it, the check still runs, but the report shows the title
`Missing Metadata`, the severity `UNKNOWN` and no guidance.

### Location and name

```
Metadata/AWS/<Category>/<CHECK_ID>.metadata.json
```

- The file name must be the name of the `AWSFinding` constant, exactly, followed by `.metadata.json`.
- The file must be in `Metadata/AWS` or in a folder directly below it. The folder name is free; by
  convention it is the category.

### Format

```json
{
  "Provider": "aws",
  "CheckID": "SNS_HTTP_SUBSCRIPTIONS",
  "CheckTitle": "SNS Subscriptions using HTTP endpoints",
  "Severity": "Medium",
  "Description": "SNS Subscriptions found using unencrypted endpoints.",
  "Risk": "Using HTTP could result in information disclosure, as part of a man-in-the-middle attack.",
  "RelatedUrls": "https://docs.aws.amazon.com/sns/latest/dg/sns-security-best-practices.html",
  "Remediation": {
    "Code": {
      "CLI": "",
      "NativeIaC": "",
      "Other": "",
      "Terraform": ""
    },
    "Recommendation": {
      "Text": "Ensure all data in transit and at rest are encrypted, and make sure all topics use HTTPS.",
      "Urls": "https://docs.aws.amazon.com/sns/latest/dg/sns-security-best-practices.html"
    }
  },
  "Notes": ""
}
```

| Field | Shown in the report | Notes |
|---|---|---|
| `Provider` | No | `aws` |
| `CheckID` | No | Same as the file name. The file name is what counts |
| `CheckTitle` | Check Name | Also written to the JSON as `check-name` |
| `Severity` | Severity | `Critical`, `High`, `Medium`, `Low` or `Info`, in any case. Anything else becomes `UNKNOWN` |
| `Description` | Description & Risks | What the check looks for |
| `Risk` | Description & Risks | What can happen if the check fails |
| `RelatedUrls` | Description & Risks, as References | One URL, or several in one string or a list |
| `Remediation.Recommendation.Text` | Remediation Guide | What to do |
| `Remediation.Recommendation.Urls` | Remediation Guide | Same forms as `RelatedUrls` |
| `Remediation.Code.CLI`, `Terraform`, `NativeIaC`, `Other` | Remediation Guide, when not empty | Example commands or templates |
| `Notes` | No | For maintainers |

Unknown fields make the file unreadable, so keep to the fields above.

### Writing good metadata

- Decide whether the title names the weakness or the desired state, and make the description agree with
  it. `FAIL` always means that the weakness is present.
- Choose the severity by what an attacker gains or what is lost if the check fails, not by how often it
  fails.
- Link to AWS documentation that stays valid, not to blog posts.

### Checking that every finding has metadata

Before a release, compare the finding names with the file names. In a POSIX shell, from the root of the
repository:

```
grep -oE '^\s+[A-Z0-9_]+,?$' src/main/java/com/twelvesec/synnefaudit/AWS/AWSFinding.java | tr -d ' ,' | sort > /tmp/findings.txt
find Metadata -name '*.metadata.json' | sed -E 's:.*/::; s/\.metadata\.json$//' | sort > /tmp/metadata.txt
comm -3 /tmp/findings.txt /tmp/metadata.txt
```

Names in the first column have no metadata file; names in the second column are files without a finding.
`ERROR_WITH_FINDING` is an internal placeholder and needs no file.

## Changing the report

The report is built by `HtmlReportGenerator` from the detailed JSON file. The page, with its styles and
script, is the text block in `getHtmlTemplate`.

- Escape every value that comes from the JSON or from metadata with `escapeHtml`.
- Do not load fonts, scripts or styles from the network. The report must work offline.
- Keep `--from-json` working with JSON files of earlier versions where you can.

## Testing a change

There are no automated tests yet. Until there are, check a change by hand:

1. `mvn clean package`
2. An audit of a test account: `java -jar target/synnefaudit.jar --region <region> --outdir <folder> --profile <profile>`
3. Look at the check in the report: title, severity and guidance are shown, the status is right, and the
   resources are grouped by status.
4. Look at the check in the detailed JSON file and confirm the result shape.
5. If you can, test the three outcomes: a resource that passes, one that fails, and an account or region
   with no such resources.
6. Run the audit once with an identity that lacks the permission for the new call, and confirm that the
   check ends with `FAIL_EXCEPTION` and the audit completes.

Contributions of unit tests are welcome, especially for `CloudCheck.getOverallStatus`, `DataWriter`,
`MetadataLoader` and `HtmlReportGenerator`, which have no AWS dependency.
