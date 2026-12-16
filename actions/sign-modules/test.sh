#!/usr/bin/env bash
set -euo pipefail
here=$(dirname "$(realpath "$0")")
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
bash "$here/tools.sh" "$work"
cd "$work"
keytool -genkeypair -alias test -storetype PKCS12 -keystore test.p12 -storepass test-only \
  -keyalg RSA -keysize 2048 -validity 1 -dname CN=Test
keytool -exportcert -alias test -keystore test.p12 -storepass test-only -rfc |
  openssl crl2pkcs7 -nocrl -certfile /dev/stdin -outform DER -out test.p7b
javac -cp .:signer.jar:io.jar -d . "$here/SignModulesTest.java"
python3 -B "$here/test.py"
java -cp .:signer.jar:io.jar SignModulesTest *.unsigned.modl

# A retry can verify a preserved file without a key, but cannot substitute a different build.
cp test.p7b chain.p7b
java -cp .:signer.jar:io.jar SignModules --verify test-8.1.unsigned.modl test-8.1.modl
if java -cp .:signer.jar:io.jar SignModules --verify test-8.1.unsigned.modl test-8.3.modl 2> mismatch.log; then
  echo "Accepted a signed module for another input" >&2
  exit 1
fi
grep -qF 'Invalid signed content for module.xml' mismatch.log
