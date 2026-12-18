# Reading the results

An audit reports in two places: the console while it runs, and the HTML report afterwards. Both use the
same statuses and severities.

## Status and severity

Every check ends with one status:

| Status | Meaning |
|---|---|
| `PASS` | Everything that was examined meets the check |
| `FAIL` | At least one resource does not meet the check |
| `FAIL_EXCEPTION` | The check could not be completed, in most cases because a permission is missing. It says nothing about the account |
| `NOT_APPLICABLE` | There was nothing to examine, for example no RDS instances in the region |

A check that examines several resources gives each of them its own status and takes the worst one as its
own: an exception outranks a fail, and a fail outranks a pass.

Every check also has a fixed severity, which tells you how much a failure matters: **Critical**, **High**,
**Medium**, **Low** or **Info**. The severity belongs to the check, not to the result: a passed check still
shows its severity. The [Checks reference](checks-reference.md) lists the severity of every check.

Read the two together. A failed Critical or High check is where to start; a `FAIL_EXCEPTION` is a gap in
the audit that you close by fixing the permission and auditing again.

## Console output

### Checks summary

One line appears for each category as soon as its checks have completed, so the order differs from run to
run.

![Checks Summary Table](../images/console_output_1.png)

| Column | Meaning |
|---|---|
| Icon | `[!]` at least one check could not be completed, `[X]` at least one check failed, `[V]` no failures |
| Check Name | The category |
| `PASS`, `FAIL`, `EXCE`, `NAPPL` | Number of checks in the category with each status |
| `CRIT`, `HIGH`, `MED`, `LOW`, `INFO` | Number of checks in the category with each severity, leaving out the checks that were not applicable |

The severity columns count all checks that were examined, passed or failed. They show how the category is
weighted, not how many problems were found; for that, look at `FAIL`.

### Final report

![Final Report Table](../images/console_output_2.png)

The final report gives the totals over all categories, a bar for each status, and the share of passed,
failed and incomplete checks among those that were applicable. The runtime follows on the last line.

Error messages that appear between the lines come from single checks. They are also stored with the check
concerned, so nothing is lost if they scroll away.

## HTML report

Open the `.html` file in any current browser. The file is self-contained: it loads nothing from the
internet and can be moved or sent on its own.

![Example HTML file preview](../images/HTML_file_preview.png)

### Header

The cards at the top show the number of checks in total and for each status, and the time at which the
report was generated.

### Search and filters

- **Search box**: type any text to keep only the checks that contain it. The search covers everything in a
  row, including the description, the recommendation and the names of the affected resources. Searching
  for a bucket name or an instance ID therefore shows every check that mentions it.
- **Status chips** and **severity chips**: click a chip to hide or show the checks with that value. All
  chips are on at the start.

Search and chips work together. To see what needs attention first, switch off `PASS` and `NOT APPLICABLE`
and leave only `CRITICAL` and `HIGH` on.

### The table

Each row is one check. Click a column heading to sort by it; click again to reverse the order. Sorting by
**Severity** orders by seriousness, not by alphabet.

| Column | Content |
|---|---|
| Check Name | The title of the check |
| Check ID | The identifier, as used in the JSON files and the [Checks reference](checks-reference.md) |
| Status | The status of the check |
| Severity | The severity of the check |
| Description & Risks | What the check looks for, why it matters, and links to further reading |
| Remediation Guide | The recommendation, with links and, where available, example commands or templates |
| Affected Resources / Output | What was examined and what was found |

### Affected resources

The last column groups the examined resources by their own status, failed ones first. Each group shows a
count; open **View Tracked Resources** to list the resources in it. A check that produced a message
instead of a list of resources, such as "No EC2 instances found", shows the message.

**Toggle Structural JSON Code** shows the complete data that the check stored, including the API responses
for each resource. This is the same data as in the detailed JSON file.

## Working with the results

- **Triage**: filter to `FAIL`, sort by severity, and work down.
- **Incomplete checks**: filter to `FAIL EXCEPTION` and read the error text in the last column. It names
  the denied action or the failing call. See [Troubleshooting](troubleshooting.md#during-and-after-an-audit).
- **One resource**: search for its name, ID or ARN.
- **Sharing**: the report holds sensitive details about the account. See "Handling the results" in the
  [README](../README.md#handling-the-results) before you send it to anyone.
- **Automation**: use the JSON files instead of the report. See [Output reference](output-reference.md).
