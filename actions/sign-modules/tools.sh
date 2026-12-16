#!/usr/bin/env bash
set -euo pipefail
here=$(dirname "$(realpath "$0")")
cd "$1"
curl -fsSL --retry 3 https://nexus.inductiveautomation.com/repository/public/com/inductiveautomation/ignitionsdk/module-signer/0.0.1.ia/module-signer-0.0.1.ia.jar -o signer.jar
curl -fsSL --retry 3 https://repo.maven.apache.org/maven2/commons-io/commons-io/2.20.0/commons-io-2.20.0.jar -o io.jar
sha256sum --check <<'HASHES'
bbe32cedfa912ff2cafd308f0fe971f0efac9cf45b77941aaefdc19eccede8ce  signer.jar
df90bba0fe3cb586b7f164e78fe8f8f4da3f2dd5c27fa645f888100ccc25dd72  io.jar
HASHES
javac -cp signer.jar:io.jar -d . "$here/SignModules.java"
