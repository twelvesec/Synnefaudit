# Builds dist/synnefaudit (self-contained app) and dist/synnefaudit-<version>-windows.zip
$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot

$version = ([xml](Get-Content pom.xml -Raw)).project.version
$appVersion = $version -replace '-.*$'   # jpackage only accepts numeric versions

mvn clean package
if ($LASTEXITCODE) { exit $LASTEXITCODE }

if (Test-Path dist) { Remove-Item dist -Recurse -Force }
New-Item -ItemType Directory target/staging | Out-Null
Copy-Item target/synnefaudit.jar target/staging

# Single quotes matter: the launcher expands $ROOTDIR at runtime, not PowerShell.
jpackage --type app-image --name synnefaudit --app-version $appVersion `
    --input target/staging --main-jar synnefaudit.jar --main-class com.twelvesec.synnefaudit.App `
    --dest dist --win-console `
    --java-options '-Dsynnefaudit.config=$ROOTDIR/config.yaml' `
    --java-options '-Dsynnefaudit.metadata=$ROOTDIR/Metadata'
if ($LASTEXITCODE) { exit $LASTEXITCODE }

Copy-Item src/main/resources/config.yaml dist/synnefaudit
Copy-Item Metadata dist/synnefaudit -Recurse
Compress-Archive dist/synnefaudit "dist/synnefaudit-$version-windows.zip"
Write-Host "Created dist/synnefaudit-$version-windows.zip"
