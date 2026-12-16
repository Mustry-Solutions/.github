#!/usr/bin/env bash
set -euo pipefail
# Verify the leaf against the trusted DigiCert root.
openssl verify -trusted /etc/ssl/certs/DigiCert_Trusted_Root_G4.pem -untrusted "$1" "$1"
openssl x509 -in "$1" -noout -subject -nameopt RFC2253 | grep -Eq '(^|,)O=Mustry Solutions BV(,|$)'
openssl x509 -in "$1" -noout -ext extendedKeyUsage | grep -F 'Code Signing'
