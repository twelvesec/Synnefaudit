# Building and releasing

## Requirements

| Tool | Version | Needed for |
|---|---|---|
| JDK | 24 | Compiling and running. Must include `jpackage` for packaging |
| Maven | A current 3.x release | Building |
| AWS CLI | any | Optional; convenient for setting up and testing profiles |

Check your setup:

```
java -version
mvn -v
```

## Build the jar

```
mvn clean package
```

This produces `target/synnefaudit.jar`, a single jar that contains all dependencies (built with the Maven
Shade plugin). `target/synnefaudit-<version>.jar` is the same code without the dependencies and is not
used.

## Run from source

Run the jar from the root of the repository:

```
java -jar target/synnefaudit.jar --region eu-west-1 --outdir ./results --profile audit
```

Notes for development runs:

- **Working directory.** The `Metadata` folder is looked up in the current working directory. Started from
  anywhere else, the tool reports every check as `Missing Metadata`. To run from another folder, point to
  it: `java -Dsynnefaudit.metadata=/path/to/Metadata -jar ...`.
- **Settings.** `config.yaml` is read from the current working directory if present, otherwise the copy
  from `src/main/resources` that is inside the jar is used. To test settings, copy the file to the root of
  the repository and edit the copy, or pass `-Dsynnefaudit.config=/path/to/config.yaml`. Do not commit the
  copy.
- **IDE.** Running `App` from an IDE works the same way. Set the working directory of the run
  configuration to the root of the repository. The version is then reported as `dev` if the IDE copies
  resources without Maven filtering, because the version properties are only filled in by a Maven build.
- **Working on the report.** To change `HtmlReportGenerator` without auditing again, keep a detailed JSON
  file and use `--from-json` on it after each build.

## Package the self-contained builds

The packaged builds bundle a Java runtime with `jpackage`, so users need no Java installation. `jpackage`
cannot build for another operating system, so run each script on its own platform:

```
.\build.ps1        # Windows -> dist/synnefaudit-<version>-windows.zip
bash build.sh      # Linux   -> dist/synnefaudit-<version>-linux.tar.gz
```

Both scripts:

1. Read the version from `pom.xml`.
2. Run `mvn clean package`.
3. Run `jpackage --type app-image` with the jar as the only input, and with the Java options
   `-Dsynnefaudit.config=$ROOTDIR/config.yaml` and `-Dsynnefaudit.metadata=$ROOTDIR/Metadata`, so that the
   app reads the files next to it wherever it is started from.
4. Copy `src/main/resources/config.yaml` and the `Metadata` folder to the top level of the app folder.
5. Create the archive in `dist/`.

Things to know:

- `build.ps1` deletes the existing `dist` folder first. Build Linux before Windows, or copy the Linux
  archive back afterwards, if you collect both archives in the same folder.
- `build.sh` assembles in a temporary folder on the local file system, because the bundled runtime contains
  symbolic links that shared folders of virtual machines often do not support.
- `jpackage` only accepts numeric versions. A suffix such as `-SNAPSHOT` is stripped for the app version,
  but kept in the archive name and in `--version`.
- `dist/` and `target/` are ignored by git.

Resulting layout:

```
Windows                         Linux
synnefaudit/                    synnefaudit/
  synnefaudit.exe                 bin/synnefaudit
  config.yaml                     config.yaml
  Metadata/                       Metadata/
  app/synnefaudit.jar             lib/app/synnefaudit.jar
  runtime/                        lib/runtime/
```

## Versioning

The version has one source: `<version>` in `pom.xml`. Maven writes it, together with the build time (UTC),
into `synnefaudit-version.properties` in the jar; this is the only resource file that Maven filters. From
there it reaches:

- `synnefaudit --version` (or `-v`), which prints for example
  `synnefaudit 1.0.1 (built 2026-12-18T13:14:56Z)`,
- the line below the banner at the start of every run.

The packaging scripts read the same `<version>` for the name of the archive.

To change it, edit `pom.xml` or run:

```
mvn versions:set -DnewVersion=1.1.0
```

Releases are tagged `v<version>`, for example `v1.0.0`.

## Release checklist

1. Update the version in `pom.xml`.
2. Check that the help text in `App.printGroupedHelp` and the documentation match the options (see below).
3. Check that every finding has a metadata file (see [Adding and changing checks](extending.md#metadata)).
4. Build and package on Linux and on Windows.
5. Smoke-test each package from a folder other than the app folder: `--version`, an audit of a test account,
   and `--from-json` on the JSON file of that audit. In the report, check that titles and descriptions are
   shown.
6. Tag the commit and publish the two archives.

## Keeping things in sync

A few facts are stated in more than one place. When you change one, change the others:

| Change | Also update |
|---|---|
| A command-line option | `App.retrieveUserParameters`, `App.printGroupedHelp`, [Command-line reference](../cli-reference.md) |
| The version | Only `<version>` in `pom.xml`. Do not edit `synnefaudit-version.properties` |
| A `config.yaml` key | `src/main/resources/config.yaml`, [Configuration](../configuration.md) |
| A check added, removed or renamed | `AWSFinding`, its metadata file, [Checks reference](../checks-reference.md) and the number of checks stated there |
| The title or severity of a check | Its metadata file, [Checks reference](../checks-reference.md) |
| The layout of the JSON files | `DataWriter`, `HtmlReportGenerator`, [Output reference](../output-reference.md) |
| What the report shows | [Reading the results](../reading-the-results.md), and the screenshot in `images/` |
| The files that belong next to the app | `build.ps1`, `build.sh`, the layout above |
