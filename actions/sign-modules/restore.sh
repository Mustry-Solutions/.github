#!/usr/bin/env bash
set -euo pipefail
cd "$1"
mapfile -t modules < modules.txt
for input in "${modules[@]}"; do
  output="${input%.unsigned.modl}.modl"
  saved="verified/${output##*/}"
  unzip -p "$saved" certificates.p7b > chain.p7b
  openssl pkcs7 -inform DER -in chain.p7b -print_certs -out chain.pem
  bash "$GITHUB_ACTION_PATH/verify-chain.sh" chain.pem
  java -cp .:signer.jar:io.jar SignModules --verify "$input" "$saved"
  cp -- "$saved" "$output"
done
