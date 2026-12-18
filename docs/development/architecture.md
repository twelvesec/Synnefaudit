# Architecture

Synnefaudit is a single Java 24 application built with Maven into one shaded jar. It reads an AWS account
through the AWS SDK for Java 2.x, evaluates the checks in memory, and writes JSON and HTML files. It has no
database and no server.

```
                 AWS APIs
                    |
        +-----------v------------+
        |  AWSDependencyFactory  |   credentials, one async client per service
        +-----------+------------+
                    |
        +-----------v------------+
        |  SharedDataProvider    |   cached list/describe results shared by checks
        +-----------+------------+
                    |
        +-----------v------------+        +------------------+
        |  Checks (CloudCheck)   |<-------|  config.yaml     |  values to compare against
        +-----------+------------+        +------------------+
                    |  addToBuffer(finding, data, status)
        +-----------v------------+        +------------------+
        |  DataWriter            |<-------|  MetadataLoader  |  title and severity per check
        +-----+------------+-----+        +---------+--------+
              |            |                        |
        detailed JSON   JSON summary                |
              |                                     |
        +-----v------------------+                  |
        |  HtmlReportGenerator   |<-----------------+  descriptions, risks, recommendations
        +-----------+------------+
                    |
               HTML report

        ReportPrinter  ---> console (per-category lines, final summary)
```

## Source layout

```
pom.xml                       Maven build; the project version lives here
build.ps1, build.sh           Packaging scripts (jpackage)
Metadata/AWS/<Category>/      One <CHECK_ID>.metadata.json per check
images/                       Screenshots used in the documentation
src/main/resources/
  config.yaml                 Default settings, also shipped next to the packaged app
  synnefaudit-version.properties  Receives the version and build time from Maven
src/main/java/com/twelvesec/synnefaudit/
  App.java                    Entry point: options, client setup, orchestration
  AuditConfig.java            Loads YAML from a file or the classpath
  Version.java                Version and build time from filtered properties
  CloudCheck.java             Interface and shared helpers for all checks; Status and Severity
  SharedDataProvider.java     Cached AWS list/describe calls shared by checks
  PaginatorHelper.java        Collects an SDK paginator into a list
  DataWriter.java             Receives results; owns the two JSON files
  MetadataLoader.java         Finds and caches the metadata file of a check
  CheckMetadata.java          Model of a metadata file
  HtmlReportGenerator.java    Builds the HTML report from the detailed JSON file
  ReportPrinter.java          Console output
  messages/Text.java          All fixed texts and JSON field names
  AWS/
    AWSDependencyFactory.java Credentials and SDK clients
    AWSFinding.java           The identifiers of all checks
    Checks/                   One class per category, for example S3BucketsCheck
```

## Main dependencies

| Dependency | Used for |
|---|---|
| AWS SDK for Java 2.x (BOM) | One async client per AWS service |
| AWS CRT HTTP client | The shared asynchronous HTTP client of all SDK clients |
| Jackson (databind, YAML, JSR-310, JDK 8, parameter names) | JSON output, `config.yaml`, metadata files |
| Apache Commons CLI | Command-line options |
| SLF4J Simple | Logging output of the SDK |

Versions are set in the `<properties>` of `pom.xml`. The SDK modules take theirs from the SDK BOM.

## How a run proceeds

`App.main` does the following:

1. `retrieveUserParameters` parses and validates the options and exits with a specific code on an error.
   `--help` and `--version` print their text and exit here.
2. `AuditConfig.load` reads `config.yaml` (see [Configuration and metadata](#configuration-and-metadata)).
3. With `--from-json`: `HtmlReportGenerator.generate` builds the report and the program exits. Nothing
   below runs.
4. A `DataWriter` is created for the output folder, and a shutdown hook is registered.
5. `setAWSClients` creates the `AWSDependencyFactory` and one client for each service.
6. A `SharedDataProvider` is created with the clients it needs.
7. `getAWSChecks` creates one instance of every check class.
8. `runAllChecksAsync` is called on every check. When one completes, its line is printed and the writer is
   flushed.
9. When all have completed, the final summary is printed.
10. Unless the format is `json`, the report is generated from the detailed JSON file. With the format
    `html`, the JSON files are then deleted.
11. The clients are closed, the runtime is printed and the program exits.

### Concurrency

All SDK clients are asynchronous and share one CRT HTTP client. Every check class starts at once; inside a
class, the sub-checks are submitted with `CompletableFuture.supplyAsync`, and most of them block on
`join()` for the calls they make themselves. `App.main` waits for all of them with `allOf(...).join()`.

`SharedDataProvider.getCachedData` stores the future of a list call under a key, so that checks which ask
for the same data at the same time share one call. A future that failed is removed from the cache, so that
the next caller tries again.

There is no rate limiting besides the retry behaviour of the SDK.

### Interruption

The shutdown hook runs when the process ends before `completedNormally` is set. It flushes the writer and
generates `...-INTERRUPTED.html` from the JSON file as it is at that moment.

## Checks and findings

Two terms are used in the code:

- A **check class** implements `CloudCheck` and covers one category. Its name without the `Check` suffix
  is the category name in the console output.
- A **finding** is a constant of `AWSFinding`. It identifies one sub-check and is what the documentation
  for users calls a check, and its name the check ID.

A check class runs its sub-checks through the helpers of `CloudCheck`:

| Helper | Purpose |
|---|---|
| `wrapCheck` | Runs a sub-check, turns an exception into `FAIL_EXCEPTION` and reports it through `reportError` |
| `runChecksInList` | Runs the sub-checks asynchronously and collects their results for the console summary |
| `getOverallStatus` | Derives one status from per-resource statuses: any exception wins, then any fail, otherwise pass; an empty list is `NOT_APPLICABLE` |
| `summary` | Counts the results of a category by status and by severity |
| `getStringList`, `getIntList`, `getStringMap`, `getLowercaseStringSet` | Read typed values from the check's `config.yaml` subtree |

The results of all sub-checks are collected in one list, `CloudCheck.subCheckResults`, that every check
class shares because it is a field of the interface. `summary` filters it by category name.

See [Adding and changing checks](extending.md) for the conventions.

## Output

`DataWriter.addToBuffer(finding, data, status)` is the only way results leave a check. It:

1. Converts the data to JSON and wraps it in an array if it is not one.
2. Changes the status to `FAIL_EXCEPTION` if the data contains the text `AccessDeniedException`.
3. Looks up the metadata of the finding for the title and the severity.
4. Stores an entry for the detailed file and one for the summary in two buffers, keyed by the finding
   name. A second call for the same finding replaces the first.

`flush` merges the buffers into the files: it reads the existing file, sets the buffered entries, writes a
`.tmp` file and moves it over the original in one step. A lock makes sure that only one flush runs at a
time. If writing fails, the entries go back into the buffer for the next flush.

The file names are fixed when the `DataWriter` is created. The layout of the files is described in the
[Output reference](../output-reference.md).

### HTML report

`HtmlReportGenerator` does not see the checks. It reads the detailed JSON file, looks up the metadata of
every key, and fills a template that is a text block in the class. The page contains its own styles and
script; searching, filtering and sorting run in the browser on the rows of the table.

All values from the JSON and from metadata are escaped with `escapeHtml` before they are put into the
page. Keep it that way: resource names, tags and policy documents are controlled by whoever created the
resource.

Because the report only depends on the JSON file and the metadata, `--from-json` and the normal path use
the same code.

## Configuration and metadata

Both are files outside the jar that are looked up at run time:

| What | Looked up | Set by packaged builds |
|---|---|---|
| `config.yaml` | The path in the system property `synnefaudit.config`; otherwise `config.yaml` in the working directory; otherwise the copy in the jar | `-Dsynnefaudit.config=$ROOTDIR/config.yaml` |
| Metadata | The folder in the system property `synnefaudit.metadata`; otherwise `Metadata` in the working directory | `-Dsynnefaudit.metadata=$ROOTDIR/Metadata` |

`App.getAWSChecks` passes each check its own subtree, for example `config.path("aws").path("s3")`.

`MetadataLoader.get(checkId)` looks for `<checkId>.metadata.json` in `Metadata/AWS` and in each of its
direct subfolders, and caches the result. The subfolder names are only for people; the loader does not
depend on them. If no file is found, it returns a placeholder with the title `Missing Metadata`, which
leads to the severity `UNKNOWN`. Metadata is not built into the jar.

## Credentials and clients

`AWSDependencyFactory` builds the credentials provider from the profile:

- A profile without `role_arn` is used as it is.
- A profile with `role_arn` is turned into an assume-role provider. The base credentials come from
  `source_profile`, or from the default chain if there is none. `external_id`, `role_session_name` and
  `mfa_serial` are passed on; with `mfa_serial`, the code is read from the console.

Clients are created on first use from the `BUILDERS` map, with the shared HTTP client, the credentials
provider and the region. For global services the SDK selects the global endpoint itself.

S3 is the exception to "one region": `getCorrectRegionClient` asks for the location of a bucket and
returns a client for that region, which `S3BucketsCheck` uses for the calls on the bucket.

## Design rules

- **Read-only.** The tool must never change the audited account. Use only list, describe and get calls.
- **Fail soft.** A denied call or a broken resource ends in a `FAIL_EXCEPTION` for that resource or that
  check, never in a stopped audit.
- **Keep the evidence.** A check stores the API response next to its verdict, so that a result can be
  verified without calling AWS again.
- **Local only.** Nothing is sent anywhere except the API calls to AWS, and the report loads no external
  resources.
