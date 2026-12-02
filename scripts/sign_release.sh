#!/usr/bin/env bash
set -euo pipefail
: "${FAEDRA_SIGNING_KEY:?Set FAEDRA_SIGNING_KEY to your private Ed25519 PEM key}"
: "${FAEDRA_VERIFY_KEY:?Set FAEDRA_VERIFY_KEY to the matching public PEM key}"
INPUT="${1:-SHA256SUMS}"
openssl pkeyutl -sign -inkey "$FAEDRA_SIGNING_KEY" -rawin -in "$INPUT" -out "$INPUT.sig"
openssl pkeyutl -verify -pubin -inkey "$FAEDRA_VERIFY_KEY" -rawin -in "$INPUT" -sigfile "$INPUT.sig"
echo "Signature created and verified: $INPUT.sig"
