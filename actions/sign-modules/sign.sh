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
# Verify the leaf against the trusted DigiCert root before spending a signature.
openssl verify -trusted /etc/ssl/certs/DigiCert_Trusted_Root_G4.pem -untrusted "${pem[0]}" "${pem[0]}"
openssl x509 -in "${pem[0]}" -noout -subject -nameopt RFC2253 | grep -Eq '(^|,)O=Mustry Solutions BV(,|$)'
openssl x509 -in "${pem[0]}" -noout -ext extendedKeyUsage | grep -F 'Code Signing'
openssl crl2pkcs7 -nocrl -certfile "${pem[0]}" -outform DER -out chain.p7b
sha256sum -c inputs.sha256
mapfile -t modules < modules.txt
java -cp .:signer.jar:io.jar SignModules chain.p7b "${modules[@]}"
