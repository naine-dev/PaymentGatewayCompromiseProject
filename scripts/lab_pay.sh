#!/usr/bin/env bash
# Run a test checkout from the client namespace.
#   sudo bash scripts/lab_pay.sh            # plain HTTP (Phases 1-3a)
#   sudo TLS=1 bash scripts/lab_pay.sh      # HTTPS with cert validation (Phase 3b)
#   sudo bash scripts/lab_pay.sh 99.99      # custom amount
set -euo pipefail

AMT="${1:-12.50}"
cd "$(dirname "$0")/.."

if [ "${TLS:-0}" = "1" ]; then
  URL="https://192.168.10.20:5443/checkout?format=json"
  CA=(--cacert demo_payment_app/certs/cert.pem)
else
  URL="http://192.168.10.20:5000/checkout?format=json"
  CA=()
fi

ip netns exec client curl -s "${CA[@]}" -X POST "$URL" \
  -d "cardholder=Nain Khan" \
  -d "card_number=4111111111111111" \
  -d "amount=$AMT" \
  -d "currency=USD"
echo
