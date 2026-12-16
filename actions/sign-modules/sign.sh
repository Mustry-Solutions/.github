#!/usr/bin/env bash
set -euo pipefail
umask 077
cd "$1"
for name in SM_HOST SM_API_KEY SM_CLIENT_CERT_FILE_B64 SM_CLIENT_CERT_PASSWORD SM_KEYPAIR_ALIAS PKCS11_CONFIG; do
  if [[ -z ${!name:-} ]]; then echo "::error::Missing $name"; exit 1; fi
done
export SM_CLIENT_CERT_FILE="$PWD/client.p12"
trap 'rm -f "$SM_CLIENT_CERT_FILE"' EXIT
printf '%s' "$SM_CLIENT_CERT_FILE_B64" | base64 -d > "$SM_CLIENT_CERT_FILE"
unset SM_CLIENT_CERT_FILE_B64
mkdir chain
smctl certificate download --keypair-alias="$SM_KEYPAIR_ALIAS" --chain --format=pem --out="$PWD/chain"
shopt -s nullglob
pem=(chain/*.pem)
[[ ${#pem[@]} == 1 ]]
bash "$GITHUB_ACTION_PATH/verify-chain.sh" "${pem[0]}"
openssl crl2pkcs7 -nocrl -certfile "${pem[0]}" -outform DER -out chain.p7b
mapfile -t modules < modules.txt
(cd "$(dirname "${modules[0]}")" && sha256sum -c "$OLDPWD/inputs.sha256")
java -cp .:signer.jar:io.jar SignModules chain.p7b "${modules[@]}"
mkdir verified
for input in "${modules[@]}"; do
  cp -- "${input%.unsigned.modl}.modl" verified/
done
