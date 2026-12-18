#!/usr/bin/env bash
# Builds dist/synnefaudit-<version>-linux.tar.gz (self-contained app)
set -euo pipefail
cd "$(dirname "$0")"

# The project's own <version> is the first one in pom.xml
version=$(sed -n 's:.*<version>\(.*\)</version>.*:\1:p' pom.xml | head -n 1)

mvn clean package

# Assemble on a local filesystem: the bundled runtime contains symlinks, which
# VM shared folders (e.g. /mnt/hgfs) do not support.
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir "$work/input"
cp target/synnefaudit.jar "$work/input/"

# Single quotes matter: the launcher expands $ROOTDIR at runtime, not the shell.
jpackage --type app-image --name synnefaudit --app-version "${version%%-*}" \
    --input "$work/input" --main-jar synnefaudit.jar --main-class com.twelvesec.synnefaudit.App \
    --dest "$work/out" \
    --java-options '-Dsynnefaudit.config=$ROOTDIR/config.yaml' \
    --java-options '-Dsynnefaudit.metadata=$ROOTDIR/Metadata'

cp src/main/resources/config.yaml "$work/out/synnefaudit/"
cp -r Metadata "$work/out/synnefaudit/"
mkdir -p dist
tar -czf "dist/synnefaudit-$version-linux.tar.gz" -C "$work/out" synnefaudit
echo "Created dist/synnefaudit-$version-linux.tar.gz"
