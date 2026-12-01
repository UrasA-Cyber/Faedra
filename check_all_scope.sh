#!/bin/bash

SCOPE="config/scope.yaml"
OUTPUT="scope-results.txt"

TARGETS=(
    "www.playstation.com"
    "wallets.api.playstation.com"
    "web.np.playstation.com"
    "transact.playstation.com"
    "store.playstation.com"
    "social.playstation.com"
    "session-share.playstation.com"
    "ps5.np.playstation.net"
    "profile.playstation.com"
    "my.playstation.com"
    "my.account.sony.com"
    "direct.playstation.com"
    "compete.playstation.com"
    "checkout.playstation.com"
    "ca.account.sony.com"
    "api.direct.playstation.com"
)

echo "FAEDRA - SCOPE VALIDATION" | tee "$OUTPUT"
echo "========================================" | tee -a "$OUTPUT"

for target in "${TARGETS[@]}"; do
    echo "" | tee -a "$OUTPUT"
    echo "[CHECK] $target" | tee -a "$OUTPUT"

    python3 faedra.py scope-check "$target" \
        --scope-file "$SCOPE" 2>&1 | tee -a "$OUTPUT"

done

echo "" | tee -a "$OUTPUT"
echo "========================================" | tee -a "$OUTPUT"
echo "Kontrol tamamlandı: $OUTPUT" | tee -a "$OUTPUT"
